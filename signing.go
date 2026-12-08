package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
)

// Release trust root.
//
// Every launcher release publishes:
//
//	SHA256SUMS          one line per asset: "<sha256>  <file name>"
//	SHA256SUMS.ed25519  detached Ed25519 signature over the exact bytes of SHA256SUMS
//	compat.json         the official-client compatibility manifest
//	compat.json.ed25519 detached signature over compat.json
//
// The launcher verifies the detached signature with the PUBLIC key compiled
// into it, and only then trusts the digests. A SHA256 taken from the same
// server that served the binary proves nothing about who published it; the
// signature is the independent proof. The private key never enters this
// repository, a release artifact or a client.
//
// releasePublicKeyB64 is public data: it is the verification key, useless for
// signing. It is stamped at build time (-X main.releasePublicKeyB64=...) when a
// release key is rotated; the default below is the v1.6.0 key.
var releasePublicKeyB64 = "hIj+g9w4TuJpBYaDdPmxNWw/hfs46uJOq4KnokB24u4="

// errNoPublicKey means this build cannot verify anything. Updates fail closed:
// an unsigned or unverifiable release is never installed.
var errNoPublicKey = errors.New("this build has no release verification key compiled in — refusing to install any update")

func releasePublicKey() (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(releasePublicKeyB64))
	if err != nil {
		return nil, fmt.Errorf("release public key is not valid base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("release public key is %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// parseSignatureFile accepts the signature as base64, optionally with comment
// lines (#) and an "ed25519:" prefix, which keeps the file self-describing.
func parseSignatureFile(data []byte) ([]byte, error) {
	var b strings.Builder
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "ed25519:")
		b.WriteString(strings.TrimSpace(line))
	}
	if b.Len() == 0 {
		return nil, errors.New("signature file is empty")
	}
	sig, err := base64.StdEncoding.DecodeString(b.String())
	if err != nil {
		return nil, fmt.Errorf("signature is not valid base64: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("signature is %d bytes, want %d", len(sig), ed25519.SignatureSize)
	}
	return sig, nil
}

// verifyDetached checks sig over data with the compiled-in key.
func verifyDetached(data, sigFile []byte) error {
	pub, err := releasePublicKey()
	if err != nil {
		return err
	}
	sig, err := parseSignatureFile(sigFile)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, data, sig) {
		return errors.New("Ed25519 signature does not match the release key — the file was modified or signed by another key; ABORTED")
	}
	return nil
}

// signedDigest is one entry of a SHA256SUMS file.
type signedDigest struct {
	Name   string
	SHA256 string
}

// parseSHA256SUMS parses "<hex>  <name>" lines. Anything malformed is an error:
// a partially understood digest list must not silently skip the file that is
// about to be executed.
func parseSHA256SUMS(data []byte) (map[string]string, error) {
	out := make(map[string]string)
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("SHA256SUMS line %d is malformed", i+1)
		}
		sum := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		if len(sum) != 64 || !isHex(sum) {
			return nil, fmt.Errorf("SHA256SUMS line %d has an invalid digest", i+1)
		}
		if strings.ContainsAny(name, `/\`) {
			return nil, fmt.Errorf("SHA256SUMS line %d names a path, not a file", i+1)
		}
		if prev, dup := out[name]; dup && prev != sum {
			return nil, fmt.Errorf("SHA256SUMS lists %s twice with different digests", name)
		}
		out[name] = sum
	}
	if len(out) == 0 {
		return nil, errors.New("SHA256SUMS is empty")
	}
	return out, nil
}

// renderSHA256SUMS is used by the release tooling (tests assert the round trip).
func renderSHA256SUMS(entries []signedDigest) []byte {
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	var b bytes.Buffer
	for _, e := range entries {
		fmt.Fprintf(&b, "%s  %s\n", e.SHA256, e.Name)
	}
	return b.Bytes()
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

// verifySignedFile verifies data against a detached signature file on disk.
func verifySignedFile(data []byte, sigPath string) error {
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return fmt.Errorf("cannot read %s: %w", sigPath, err)
	}
	return verifyDetached(data, sig)
}
