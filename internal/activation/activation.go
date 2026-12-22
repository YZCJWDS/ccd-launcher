// Package activation implements CCD activation codes: short, single-use,
// time-limited credentials with which a new device registers its own SSH key
// on the server, without the administrator's computer being online.
//
// A code is never stored anywhere. Both sides derive the same Ed25519 key from
// it: the administrator's tool derives the public half and installs it, with an
// expiry and a forced command, on the dedicated enrollment account; the device
// derives the private half for the length of one SSH connection. OpenSSH itself
// decides whether a code is valid (present, not expired) when that key is
// offered, so no daemon, database or extra port is involved.
//
// Everything here is standard library only.
package activation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// CodeLength is the number of symbols in an activation code: 16 symbols
	// of 5 bits, 80 bits of entropy.
	CodeLength = 16
	// DefaultEnrollUser is the dedicated server account that accepts codes.
	DefaultEnrollUser = "ccd-enroll"

	keyType = "ssh-ed25519"
	// The first 19 bytes of every Ed25519 SSH public key blob are fixed (the
	// type name and the key length); their base64 prefix is a cheap
	// structural check before anything is written to authorized_keys.
	blobPrefix = "AAAAC3NzaC1lZDI1NTE5AAAAI"
	blobLen    = 68 // base64 of the 51-byte Ed25519 public key blob
)

// enrollTimeout bounds one enrollment attempt, connection and remote script
// together. It is a variable so a test can shorten it.
var enrollTimeout = 90 * time.Second

// codeAlphabet is Crockford base32 in lower case: no i, l, o or u, so a code
// read from a screen cannot be misread.
const codeAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"

// codeFold maps the characters a user may type instead of the right symbol.
var codeFold = map[byte]byte{'o': '0', 'i': '1', 'l': '1'}

var (
	// Names start with a letter, digit or underscore so they can never be
	// mistaken for an option, on a command line or in authorized_keys.
	reDeviceName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@-]{0,63}$`)
	reRemark     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@-]{0,63}$`)
	reHelperPath = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,128}$`)
	// reCodeLine mirrors, in Go, the lines the enrollment script accepts. The
	// expiry-time text is in the server's time zone (sshd reads it that way and
	// OpenSSH 8.9 accepts no UTC marker); the instant itself is in the comment
	// as exp=<unix>, which is what every check reads.
	reCodeLine = regexp.MustCompile(`^restrict,(?:expiry-time="([0-9]{14})",)?command="sudo -n ([A-Za-z0-9._/-]{1,128}) ([0-9a-f]{16})" ssh-ed25519 ([A-Za-z0-9+/]{68}) ccd-code-([0-9a-f]{16}) ([0-9]{10}) exp=(never|[0-9]{10})(?: ([A-Za-z0-9_][A-Za-z0-9._@-]{0,63}))?$`)
	reExpiry   = regexp.MustCompile(`^[0-9]{14}$`)
)

// ErrCodeRejected means OpenSSH refused the key derived from the code. A code
// that is unknown, already used, expired, or issued for a server where
// self-enrollment is not enabled all look the same from the outside.
var ErrCodeRejected = errors.New("activation code rejected by the server")

// ErrHostKeyUnverified means OpenSSH could not verify the server's host key
// because this machine does not trust it yet. Nothing is accepted on the
// user's behalf: the pinned key has to be in known_hosts before Enroll runs.
var ErrHostKeyUnverified = errors.New("server SSH host key is not trusted by this machine")

// ServerError reports a refusal of the enrollment script itself.
type ServerError struct{ Reason string }

func (e *ServerError) Error() string { return "enrollment refused: " + e.Reason }

// GenerateCode returns a new random activation code in canonical form.
func GenerateCode() (string, error) {
	var raw [CodeLength * 5 / 8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	var bits uint64
	var n uint
	var b strings.Builder
	for _, by := range raw {
		bits = bits<<8 | uint64(by)
		n += 8
		for n >= 5 {
			n -= 5
			b.WriteByte(codeAlphabet[(bits>>n)&31])
		}
	}
	return b.String(), nil
}

// NormalizeCode accepts what a user typed (any case, optional dashes or
// spaces, o for 0, i or l for 1) and returns the canonical code.
func NormalizeCode(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '-' || c == ' ' || c == '\t':
			continue
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		}
		if f, ok := codeFold[c]; ok {
			c = f
		}
		if !strings.ContainsRune(codeAlphabet, rune(c)) {
			return "", fmt.Errorf("activation code contains an invalid character %q", string(rune(s[i])))
		}
		b.WriteByte(c)
	}
	if b.Len() != CodeLength {
		return "", fmt.Errorf("activation code must have %d characters, got %d", CodeLength, b.Len())
	}
	return b.String(), nil
}

// FormatCode renders a canonical code for display.
func FormatCode(code string) string {
	return code[:4] + "-" + code[4:8] + "-" + code[8:12] + "-" + code[12:16]
}

// CodeID is the public 16-hex handle of a code. It identifies a code in lists
// and logs without revealing it.
func CodeID(code string) string {
	sum := sha256.Sum256([]byte("ccd-activation-id-v1\x00" + code))
	return hex.EncodeToString(sum[:8])
}

// DeriveKey returns the Ed25519 key a code authenticates with.
func DeriveKey(code string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("ccd-activation-key-v1\x00" + code))
	return ed25519.NewKeyFromSeed(seed[:])
}

func sshString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// PublicKeyBlob returns the SSH wire format of an Ed25519 public key.
func PublicKeyBlob(pub ed25519.PublicKey) []byte {
	var b []byte
	b = sshString(b, []byte(keyType))
	return sshString(b, pub)
}

// PublicKeyLine renders pub as a public key line.
func PublicKeyLine(pub ed25519.PublicKey, comment string) string {
	line := keyType + " " + base64.StdEncoding.EncodeToString(PublicKeyBlob(pub))
	if comment != "" {
		line += " " + comment
	}
	return line
}

// KeyHexFP returns the SHA256 of an SSH public key blob in hex, the form the
// enrollment script reports back.
func KeyHexFP(blob []byte) string {
	sum := sha256.Sum256(blob)
	return hex.EncodeToString(sum[:])
}

// OpenSSHPrivateKey renders priv as an unencrypted OpenSSH private key file
// (the "openssh-key-v1" format, cipher none). It is written with mode 0600 to
// a private temporary directory and removed again by Enroll.
func OpenSSHPrivateKey(priv ed25519.PrivateKey, comment string) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("not an Ed25519 private key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	var check [4]byte
	if _, err := rand.Read(check[:]); err != nil {
		return nil, err
	}
	var blk []byte
	// PROTOCOL.key: two equal uint32 check values, then the key fields as
	// SSH strings.
	blk = binary.BigEndian.AppendUint32(blk, binary.BigEndian.Uint32(check[:]))
	blk = binary.BigEndian.AppendUint32(blk, binary.BigEndian.Uint32(check[:]))
	blk = sshString(blk, []byte(keyType))
	blk = sshString(blk, pub)
	blk = sshString(blk, append(append([]byte{}, priv.Seed()...), pub...))
	blk = sshString(blk, []byte(comment))
	for pad := byte(1); len(blk)%8 != 0 || pad == 1; pad++ {
		blk = append(blk, pad)
	}
	var out []byte
	out = append(out, "openssh-key-v1\x00"...)
	out = sshString(out, []byte("none"))
	out = sshString(out, []byte("none"))
	out = sshString(out, nil)
	out = binary.BigEndian.AppendUint32(out, 1)
	out = sshString(out, PublicKeyBlob(pub))
	out = sshString(out, blk)

	enc := base64.StdEncoding.EncodeToString(out)
	var pem strings.Builder
	pem.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for len(enc) > 70 {
		pem.WriteString(enc[:70])
		pem.WriteByte('\n')
		enc = enc[70:]
	}
	if enc != "" {
		pem.WriteString(enc)
		pem.WriteByte('\n')
	}
	pem.WriteString("-----END OPENSSH PRIVATE KEY-----\n")
	return []byte(pem.String()), nil
}

// CodeSpec describes one issued activation code.
type CodeSpec struct {
	ID      string    // CodeID of the code
	Issued  time.Time // UTC
	Expires time.Time // UTC; zero means the code never expires
	Remark  string    // optional, ValidRemark
}

// ValidRemark reports whether s may be stored in a code line.
func ValidRemark(s string) bool { return s == "" || reRemark.MatchString(s) }

// ExpiryPlaceholder stands in for the expiry time of a code line template.
// sshd reads expiry-time in the server's time zone, so the issue script
// replaces it on the server, rendering the instant stored in the comment.
const ExpiryPlaceholder = "@EXPIRY@"

// CodeLine renders the enrollment account's authorized_keys line for one code:
// restricted, expiring, and able to run nothing but the enrollment script with
// the code's own id. For a code that expires, the expiry time is left as
// ExpiryPlaceholder for the issue script to fill in on the server; the comment
// carries the same instant as exp=<unix>.
func CodeLine(pub ed25519.PublicKey, spec CodeSpec, helperPath string) (string, error) {
	if !reHelperPath.MatchString(helperPath) {
		return "", fmt.Errorf("invalid enrollment helper path %q", helperPath)
	}
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(spec.ID) {
		return "", fmt.Errorf("invalid code id %q", spec.ID)
	}
	if !ValidRemark(spec.Remark) {
		return "", fmt.Errorf("invalid remark %q", spec.Remark)
	}
	line := "restrict,"
	if !spec.Expires.IsZero() {
		line += `expiry-time="` + ExpiryPlaceholder + `",`
	}
	line += `command="sudo -n ` + helperPath + ` ` + spec.ID + `" `
	comment := "ccd-code-" + spec.ID + " " + strconv.FormatInt(spec.Issued.Unix(), 10) + " exp="
	if spec.Expires.IsZero() {
		comment += "never"
	} else {
		comment += strconv.FormatInt(spec.Expires.Unix(), 10)
	}
	line += PublicKeyLine(pub, comment)
	if spec.Remark != "" {
		line += " " + spec.Remark
	}
	return line, nil
}

// FillExpiry replaces the placeholder of a code line template with expiry,
// the same instant as YYYYMMDDHHMMSS in the server's time zone.
func FillExpiry(line, expiry string) (string, error) {
	if !reExpiry.MatchString(expiry) {
		return "", fmt.Errorf("invalid expiry time %q", expiry)
	}
	if strings.Count(line, ExpiryPlaceholder) != 1 {
		return "", errors.New("code line does not hold exactly one expiry placeholder")
	}
	return strings.Replace(line, ExpiryPlaceholder, expiry, 1), nil
}

// CodeInfo is a parsed code line.
type CodeInfo struct {
	ID      string
	Helper  string
	KeyBlob string
	Issued  time.Time
	Expires time.Time // zero for a permanent code
	Expiry  string    // the expiry-time text as stored, in the server's time zone
	Remark  string
	Raw     string
}

// ParseCodeLine reads a line produced by CodeLine and the issue script: the
// two ids must agree, and the key must expire exactly when the comment says so.
func ParseCodeLine(line string) (CodeInfo, bool) {
	m := reCodeLine.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil || m[3] != m[5] || (m[1] == "") != (m[7] == "never") {
		return CodeInfo{}, false
	}
	info := CodeInfo{ID: m[3], Helper: m[2], KeyBlob: m[4], Expiry: m[1], Remark: m[8], Raw: strings.TrimSpace(line)}
	sec, err := strconv.ParseInt(m[6], 10, 64)
	if err != nil {
		return CodeInfo{}, false
	}
	info.Issued = time.Unix(sec, 0).UTC()
	if m[7] != "never" {
		if sec, err = strconv.ParseInt(m[7], 10, 64); err != nil || sec <= 0 {
			return CodeInfo{}, false
		}
		info.Expires = time.Unix(sec, 0).UTC()
	}
	return info, true
}

// Expired reports whether the server will no longer accept the code.
func (c CodeInfo) Expired(now time.Time) bool {
	return !c.Expires.IsZero() && !now.UTC().Before(c.Expires)
}

// DeviceKeyBlob extracts and validates the Ed25519 public key blob of a public
// key line.
func DeviceKeyBlob(devicePubLine string) (string, error) {
	f := strings.Fields(strings.TrimSpace(devicePubLine))
	if len(f) < 2 || f[0] != keyType || len(f[1]) != blobLen || !strings.HasPrefix(f[1], blobPrefix) {
		return "", errors.New("the device key is not an Ed25519 public key")
	}
	if raw, err := base64.StdEncoding.DecodeString(f[1]); err != nil || len(raw) != 51 {
		return "", errors.New("the device key is not an Ed25519 public key")
	}
	return f[1], nil
}

// EnrollRequest builds the one line a device sends to the enrollment script.
func EnrollRequest(devicePubLine, deviceName string) (string, error) {
	blob, err := DeviceKeyBlob(devicePubLine)
	if err != nil {
		return "", err
	}
	if !reDeviceName.MatchString(deviceName) {
		return "", errors.New("device name may only contain letters, digits and . _ @ - (1 to 64 characters)")
	}
	return keyType + " " + blob + " " + deviceName + "\n", nil
}

// Target is the enrollment account of one server.
type Target struct {
	SSHBinary string
	Host      string
	Port      string // "" and "22" mean the default port
	User      string
}

// Result is a successful enrollment.
type Result struct {
	Fingerprint       string // SHA256 of the device key blob, hex
	AlreadyAuthorized bool   // the key was present; the code was left valid
}

type cappedWriter struct {
	b   bytes.Buffer
	max int
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	if left := w.max - w.b.Len(); left > 0 {
		if len(p) > left {
			w.b.Write(p[:left])
		} else {
			w.b.Write(p)
		}
	}
	return len(p), nil
}

func (w *cappedWriter) String() string { return w.b.String() }

// Enroll registers one device public key with one activation code.
//
// The private key derived from the code exists only in a private temporary
// directory for the duration of this call. Host key verification stays on, so
// the request only ever reaches the server whose host key this machine already
// trusts; ErrHostKeyUnverified is the answer when it trusts none yet. The code
// is never placed on a command line.
func Enroll(t Target, code, devicePubLine, deviceName string) (Result, error) {
	norm, err := NormalizeCode(code)
	if err != nil {
		return Result{}, err
	}
	req, err := EnrollRequest(devicePubLine, deviceName)
	if err != nil {
		return Result{}, err
	}
	if t.SSHBinary == "" || t.Host == "" || t.User == "" {
		return Result{}, errors.New("incomplete enrollment target")
	}
	pem, err := OpenSSHPrivateKey(DeriveKey(norm), "ccd-activation")
	if err != nil {
		return Result{}, err
	}
	dir, err := privateTempDir("ccd-enroll-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(dir)
	keyPath := filepath.Join(dir, "code_key")
	if err := os.WriteFile(keyPath, pem, 0o600); err != nil {
		return Result{}, err
	}
	args := []string{"-T", "-i", keyPath,
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		// an unknown or changed host key is a hard failure, never a prompt
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "ConnectTimeout=15",
		"-o", "ServerAliveInterval=10",
		"-o", "ServerAliveCountMax=3",
	}
	if t.Port != "" && t.Port != "22" {
		args = append(args, "-p", t.Port)
	}
	args = append(args, t.User+"@"+t.Host)
	ctx, cancel := context.WithTimeout(context.Background(), enrollTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, t.SSHBinary, args...)
	c.Stdin = strings.NewReader(req)
	stdout := &cappedWriter{max: 4096}
	stderr := &cappedWriter{max: 8192}
	c.Stdout, c.Stderr = stdout, stderr
	err = c.Run()
	for _, line := range strings.Split(stdout.String(), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "OK already-authorized "):
			return Result{Fingerprint: strings.TrimSpace(strings.TrimPrefix(line, "OK already-authorized ")), AlreadyAuthorized: true}, nil
		case strings.HasPrefix(line, "OK "):
			return Result{Fingerprint: strings.TrimSpace(strings.TrimPrefix(line, "OK "))}, nil
		case strings.HasPrefix(line, "ERR "):
			return Result{}, &ServerError{Reason: strings.TrimSpace(strings.TrimPrefix(line, "ERR "))}
		}
	}
	if strings.Contains(stderr.String(), "Host key verification failed") {
		return Result{}, ErrHostKeyUnverified
	}
	if strings.Contains(stderr.String(), "Permission denied") {
		return Result{}, ErrCodeRejected
	}
	if err != nil {
		return Result{}, fmt.Errorf("enrollment connection failed: %v%s", err, tail(stderr.String()))
	}
	return Result{}, fmt.Errorf("enrollment gave no answer%s", tail(stderr.String()))
}

func tail(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	if len(lines) > 3 {
		lines = lines[len(lines)-3:]
	}
	return " — " + strings.Join(lines, " | ")
}
