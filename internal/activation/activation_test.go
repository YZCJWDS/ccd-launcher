package activation

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestGenerateNormalizeAndFormatCode(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		code, err := GenerateCode()
		if err != nil {
			t.Fatal(err)
		}
		if len(code) != CodeLength {
			t.Fatalf("code length %d: %q", len(code), code)
		}
		if strings.ContainsAny(code, "ilo u") {
			t.Fatalf("ambiguous symbol in %q", code)
		}
		if seen[code] {
			t.Fatalf("duplicate code %q", code)
		}
		seen[code] = true
		shown := FormatCode(code)
		if len(shown) != CodeLength+3 {
			t.Fatalf("display form %q", shown)
		}
		back, err := NormalizeCode(shown)
		if err != nil || back != code {
			t.Fatalf("round trip %q -> %q (%v)", shown, back, err)
		}
	}
	// What a user may type instead of the canonical form.
	for in, want := range map[string]string{
		"7F3K-9Q2M-X4WD-8HCP":   "7f3k9q2mx4wd8hcp",
		" 7f3k 9q2m x4wd 8hcp ": "7f3k9q2mx4wd8hcp",
		"o23k-9q2m-x4wd-8hcp":   "023k9q2mx4wd8hcp", // o for 0
		"if3k-9q2m-x4wd-8hcp":   "1f3k9q2mx4wd8hcp", // i for 1
		"lf3k-9q2m-x4wd-8hcp":   "1f3k9q2mx4wd8hcp", // l for 1
	} {
		got, err := NormalizeCode(in)
		if err != nil || got != want {
			t.Fatalf("NormalizeCode(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "7f3k9q2mx4wd8hc", "7f3k9q2mx4wd8hcpq", "uf3k9q2mx4wd8hcp", "7f3k-9q2m-x4wd-8hc!", "7f3k9q2mx4wd8hcp1"} {
		if _, err := NormalizeCode(bad); err == nil {
			t.Fatalf("NormalizeCode(%q) was accepted", bad)
		}
	}
}

func TestDeriveKeyIsStableAndSeeded(t *testing.T) {
	a := DeriveKey("7f3k9q2mx4wd8hcp")
	b := DeriveKey("7f3k9q2mx4wd8hcp")
	c := DeriveKey("7f3k9q2mx4wd8hcq")
	if !bytes.Equal(a, b) {
		t.Fatal("the same code must derive the same key")
	}
	if bytes.Equal(a, c) {
		t.Fatal("different codes derived the same key")
	}
	if len(a) != ed25519.PrivateKeySize || len(a.Public().(ed25519.PublicKey)) != ed25519.PublicKeySize {
		t.Fatal("unexpected key sizes")
	}
	if id1, id2 := CodeID("7f3k9q2mx4wd8hcp"), CodeID("7f3k9q2mx4wd8hcp"); id1 != id2 || len(id1) != 16 {
		t.Fatalf("CodeID not stable: %q %q", id1, id2)
	}
	if strings.Contains(CodeID("7f3k9q2mx4wd8hcp"), "7f3k9q2m") && CodeID("7f3k9q2mx4wd8hcp") != "7f3k9q2mx4wd8hcp" {
		t.Fatal("id must be a hash, not the code")
	}
}

func TestPublicKeyLineAndBlob(t *testing.T) {
	pub := DeriveKey("7f3k9q2mx4wd8hcp").Public().(ed25519.PublicKey)
	line := PublicKeyLine(pub, "lab-pc")
	if !strings.HasPrefix(line, "ssh-ed25519 "+blobPrefix) {
		t.Fatalf("unexpected public line %q", line)
	}
	if !strings.HasSuffix(line, " lab-pc") {
		t.Fatalf("comment missing: %q", line)
	}
	blob, err := DeviceKeyBlob(line)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil || len(raw) != 51 {
		t.Fatalf("blob length %d (%v)", len(raw), err)
	}
	if KeyHexFP(raw) != KeyHexFP(PublicKeyBlob(pub)) || len(KeyHexFP(raw)) != 64 {
		t.Fatal("fingerprint mismatch")
	}
	for _, bad := range []string{
		"ssh-rsa " + blob + " x", "ssh-ed25519 AAAA x", "ssh-ed25519 " + blob[:67] + " x",
		"ssh-ed25519 " + (strings.Repeat("A", 67) + "/") + " x", "garbage", "",
	} {
		if _, err := DeviceKeyBlob(bad); err == nil {
			t.Fatalf("DeviceKeyBlob(%q) was accepted", bad)
		}
	}
}

func TestEnrollRequest(t *testing.T) {
	pub := DeriveKey("7f3k9q2mx4wd8hcp").Public().(ed25519.PublicKey)
	req, err := EnrollRequest(PublicKeyLine(pub, "anything"), "lab-pc")
	if err != nil || req != PublicKeyLine(pub, "lab-pc")+"\n" {
		t.Fatalf("request %q (%v)", req, err)
	}
	for _, name := range []string{"", "-lead", "a b", "a\tb", "a;reboot", strings.Repeat("a", 65), "中文"} {
		if _, err := EnrollRequest(PublicKeyLine(pub, ""), name); err == nil {
			t.Fatalf("device name %q was accepted", name)
		}
	}
}

func TestOpenSSHPrivateKeyAgainstSshKeygen(t *testing.T) {
	keygen, err := findSSHKeygen()
	if err != nil {
		t.Skipf("ssh-keygen not found: %v", err)
	}
	for i, comment := range []string{"ccd-activation", "", "with space and ünicode"} {
		priv := DeriveKey(strings.Repeat("a", 15) + string(rune('a'+i)))
		pem, err := OpenSSHPrivateKey(priv, comment)
		if err != nil {
			t.Fatal(err)
		}
		dir, err := privateTempDir("ccd-key-test-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		path := filepath.Join(dir, "k")
		if err := os.WriteFile(path, pem, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(keygen, "-y", "-f", path).Output()
		if err != nil {
			ee, _ := err.(*exec.ExitError)
			t.Fatalf("ssh-keygen -y rejected our key: %v\n%s", err, ee.Stderr)
		}
		got := strings.TrimSpace(string(out))
		want := PublicKeyLine(priv.Public().(ed25519.PublicKey), comment)
		if got != want {
			t.Fatalf("public key mismatch\n got: %s\nwant: %s", got, want)
		}
		fp, err := exec.Command(keygen, "-l", "-f", path).Output()
		if err != nil || !strings.Contains(string(fp), "ED25519") {
			t.Fatalf("ssh-keygen -l: %v\n%s", err, fp)
		}
		// The private section must be a multiple of 8 bytes with 1..8 bytes
		// of padding, exactly as OpenSSH writes it.
		body := strings.ReplaceAll(string(pem), "-----BEGIN OPENSSH PRIVATE KEY-----\n", "")
		body = strings.ReplaceAll(body, "-----END OPENSSH PRIVATE KEY-----\n", "")
		raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(body, "\n", ""))
		if err != nil {
			t.Fatal(err)
		}
		if pad := int(raw[len(raw)-1]); pad < 1 || pad > 8 {
			t.Fatalf("padding byte %d", pad)
		}
	}
}

func TestCodeLineRoundTrip(t *testing.T) {
	pub := DeriveKey("7f3k9q2mx4wd8hcp").Public().(ed25519.PublicKey)
	id := CodeID("7f3k9q2mx4wd8hcp")
	issued := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	expires := issued.Add(24 * time.Hour)

	// The template leaves the expiry time to the server: sshd reads it in the
	// server's time zone. The instant itself is in the comment.
	tmpl, err := CodeLine(pub, CodeSpec{ID: id, Issued: issued, Expires: expires, Remark: "lab-pc"}, "/usr/local/bin/ccd-enroll")
	if err != nil {
		t.Fatal(err)
	}
	wantTmpl := `restrict,expiry-time="@EXPIRY@",command="sudo -n /usr/local/bin/ccd-enroll ` + id + `" ssh-ed25519 ` +
		base64.StdEncoding.EncodeToString(PublicKeyBlob(pub)) + ` ccd-code-` + id + ` ` +
		strconv.FormatInt(issued.Unix(), 10) + ` exp=` + strconv.FormatInt(expires.Unix(), 10) + ` lab-pc`
	if tmpl != wantTmpl {
		t.Fatalf("code line template\n got: %s\nwant: %s", tmpl, wantTmpl)
	}
	if _, ok := ParseCodeLine(tmpl); ok {
		t.Fatal("a template must not parse as a code line")
	}
	line, err := FillExpiry(tmpl, "20261221170000")
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(wantTmpl, ExpiryPlaceholder, "20261221170000", 1); line != want {
		t.Fatalf("code line\n got: %s\nwant: %s", line, want)
	}
	info, ok := ParseCodeLine(line)
	if !ok || info.ID != id || info.Remark != "lab-pc" || !info.Issued.Equal(issued) || !info.Expires.Equal(expires) ||
		info.Expiry != "20261221170000" ||
		info.Helper != "/usr/local/bin/ccd-enroll" || info.KeyBlob != base64.StdEncoding.EncodeToString(PublicKeyBlob(pub)) {
		t.Fatalf("parsed %+v ok=%v", info, ok)
	}
	if info.Expired(expires.Add(-time.Second)) {
		t.Fatal("code reported expired before its expiry")
	}
	if !info.Expired(expires) {
		t.Fatal("code reported valid at its expiry")
	}

	perm, err := CodeLine(pub, CodeSpec{ID: id, Issued: issued}, "/usr/local/bin/ccd-enroll")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(perm, "expiry-time") || !strings.HasSuffix(perm, " exp=never") {
		t.Fatalf("permanent code must carry no expiry and say so: %s", perm)
	}
	p, ok := ParseCodeLine(perm)
	if !ok || !p.Expires.IsZero() || p.Expired(issued.Add(100*365*24*time.Hour)) {
		t.Fatalf("permanent code parsed as expiring: %+v ok=%v", p, ok)
	}
	if _, err := CodeLine(pub, CodeSpec{ID: "x", Issued: issued}, "/usr/local/bin/ccd-enroll"); err == nil {
		t.Fatal("bad id accepted")
	}
	if _, err := CodeLine(pub, CodeSpec{ID: id, Issued: issued, Remark: "a b"}, "/usr/local/bin/ccd-enroll"); err == nil {
		t.Fatal("bad remark accepted")
	}
	if _, err := CodeLine(pub, CodeSpec{ID: id, Issued: issued}, `/x/y"z`); err == nil {
		t.Fatal("bad helper path accepted")
	}
	for name, bad := range map[string]string{
		"unrestricted":     strings.Replace(line, "restrict,", "", 1),
		"short expiry":     strings.Replace(line, `expiry-time="20261221170000",`, `expiry-time="2026122117000",`, 1),
		"command spacing":  strings.Replace(line, `command="sudo -n `, `command="sudo  -n `, 1),
		"other key type":   strings.Replace(line, " ssh-ed25519 ", " ssh-rsa ", 1),
		"ids differ":       strings.Replace(line, " ccd-code-"+id+" ", " ccd-code-"+id+"x ", 1),
		"trailing text":    line + " trailing",
		"utc marker":       strings.Replace(line, `expiry-time="20261221170000",`, `expiry-time="20261221090000Z",`, 1),
		"expiry but never": strings.Replace(line, " exp="+strconv.FormatInt(expires.Unix(), 10)+" ", " exp=never ", 1),
		"never but expiry": strings.Replace(line, `expiry-time="20261221170000",`, "", 1),
		"old remark form":  strings.Replace(line, " exp="+strconv.FormatInt(expires.Unix(), 10), "", 1),
	} {
		if _, ok := ParseCodeLine(bad); ok {
			t.Fatalf("%s was accepted: %s", name, bad)
		}
	}
	for name, tc := range map[string]struct{ line, expiry string }{
		"no placeholder":   {perm, "20261221170000"},
		"bad expiry":       {tmpl, "2026-12-21"},
		"zulu":             {tmpl, "20261221090000Z"},
		"two placeholders": {strings.Replace(tmpl, " lab-pc", " "+ExpiryPlaceholder, 1), "20261221170000"},
	} {
		if _, err := FillExpiry(tc.line, tc.expiry); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

// The enrollment script decides with regular expressions of its own. If the
// two ever drift apart, a code would be installed that the script refuses.
func TestCodeLineMatchesEnrollmentScriptPattern(t *testing.T) {
	pub := DeriveKey("7f3k9q2mx4wd8hcp").Public().(ed25519.PublicKey)
	id := CodeID("7f3k9q2mx4wd8hcp")
	issued := time.Unix(1795827600, 0).UTC()
	perm := regexp.MustCompile(`^restrict,command="sudo -n [A-Za-z0-9._/-]{1,128} [0-9a-f]{16}" ssh-ed25519 [A-Za-z0-9+/]{68} ccd-code-([0-9a-f]{16}) [0-9]{10} exp=(never|[0-9]{10})( [A-Za-z0-9_][A-Za-z0-9._@-]{0,63})?$`)
	timed := regexp.MustCompile(`^restrict,expiry-time="[0-9]{14}",command="sudo -n [A-Za-z0-9._/-]{1,128} [0-9a-f]{16}" ssh-ed25519 [A-Za-z0-9+/]{68} ccd-code-([0-9a-f]{16}) [0-9]{10} exp=(never|[0-9]{10})( [A-Za-z0-9_][A-Za-z0-9._@-]{0,63})?$`)
	for i, spec := range []CodeSpec{
		{ID: id, Issued: issued},
		{ID: id, Issued: issued, Remark: "lab.pc_01@x-y"},
		{ID: id, Issued: issued, Expires: issued.Add(time.Hour)},
		{ID: id, Issued: issued, Expires: issued.Add(time.Hour), Remark: "r"},
	} {
		tmpl, err := CodeLine(pub, spec, "/usr/local/bin/ccd-enroll")
		if err != nil {
			t.Fatal(err)
		}
		line := tmpl
		if spec.Expires.IsZero() {
			if perm.FindStringSubmatch(line) == nil {
				t.Fatalf("case %d does not match the script's permanent pattern: %s", i, line)
			}
		} else {
			if line, err = FillExpiry(tmpl, "20261221090000"); err != nil {
				t.Fatal(err)
			}
			m := timed.FindStringSubmatch(line)
			if m == nil || m[1] != id || m[2] != strconv.FormatInt(spec.Expires.Unix(), 10) {
				t.Fatalf("case %d does not match the script's timed pattern: %s", i, line)
			}
		}
	}
}

// findSSHKeygen prefers the ssh-keygen next to the ssh the launcher uses.
func findSSHKeygen() (string, error) {
	if p, err := exec.LookPath("ssh-keygen"); err == nil {
		return p, nil
	}
	return "", exec.ErrNotFound
}
