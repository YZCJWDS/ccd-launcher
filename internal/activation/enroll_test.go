package activation

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The test binary stands in for ssh: Enroll is given os.Args[0] as the SSH
// binary, and a child started with GO_WANT_FAKE_SSH records what it was
// asked to do instead of connecting anywhere.
type fakeSSHRecord struct {
	Args       []string `json:"args"`
	Stdin      string   `json:"stdin"`
	KeyExisted bool     `json:"key_existed"`
	KeyMode    string   `json:"key_mode"`
	KeyDirMode string   `json:"key_dir_mode"`
}

func TestMain(m *testing.M) {
	if os.Getenv("GO_WANT_FAKE_SSH") == "1" {
		fakeSSHMain()
		return
	}
	os.Exit(m.Run())
}

func fakeSSHMain() {
	rec := fakeSSHRecord{Args: os.Args[1:]}
	buf := make([]byte, 4096)
	n, _ := os.Stdin.Read(buf)
	rec.Stdin = string(buf[:n])
	for i, a := range os.Args[1:] {
		if a == "-i" && i+1 < len(os.Args[1:]) {
			path := os.Args[i+2]
			if st, err := os.Stat(path); err == nil {
				rec.KeyExisted = true
				// With the type prefix, so the test also sees that the key
				// is a regular file and its parent a directory.
				rec.KeyMode = st.Mode().String()
				if d, err := os.Stat(filepath.Dir(path)); err == nil {
					rec.KeyDirMode = d.Mode().String()
				}
			}
		}
	}
	if b, err := json.Marshal(rec); err == nil {
		_ = os.WriteFile(os.Getenv("FAKE_SSH_RECORD"), b, 0o600)
	}
	switch os.Getenv("FAKE_SSH_MODE") {
	case "ok":
		os.Stdout.WriteString("OK " + strings.Repeat("ab", 32) + "\n")
	case "already":
		os.Stdout.WriteString("OK already-authorized " + strings.Repeat("ab", 32) + "\n")
	case "err-used":
		os.Stdout.WriteString("ERR code-used\n")
	case "denied":
		os.Stderr.WriteString("ccd-enroll@203.0.113.10: Permission denied (publickey).\n")
		os.Exit(255)
	case "hostkey":
		os.Stderr.WriteString("ccd-enroll@203.0.113.10: Host key verification failed.\n")
		os.Exit(255)
	case "garbage":
		os.Exit(0)
	case "hang":
		select {}
	}
	os.Exit(0)
}

func testPubLine() string {
	return PublicKeyLine(DeriveKey("0000000000000000").Public().(ed25519.PublicKey), "lab-pc")
}

func fakeSSH(t *testing.T, mode string) (Target, func() fakeSSHRecord) {
	t.Helper()
	rec := filepath.Join(t.TempDir(), "record.json")
	t.Setenv("GO_WANT_FAKE_SSH", "1")
	t.Setenv("FAKE_SSH_MODE", mode)
	t.Setenv("FAKE_SSH_RECORD", rec)
	return Target{SSHBinary: os.Args[0], Host: "203.0.113.10", Port: "2222", User: "ccd-enroll"}, func() fakeSSHRecord {
		var r fakeSSHRecord
		b, err := os.ReadFile(rec)
		if err != nil {
			t.Fatalf("the fake ssh was not run: %v", err)
		}
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
}

func joined(a []string) string { return strings.Join(a, " ") }

func TestEnrollSendsTheRequestWithAThrowawayKey(t *testing.T) {
	for _, mode := range []string{"ok", "already"} {
		target, record := fakeSSH(t, mode)
		res, err := Enroll(target, "7F3K-9Q2M-X4WD-8HCP", testPubLine(), "lab-pc")
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if res.Fingerprint != strings.Repeat("ab", 32) || res.AlreadyAuthorized != (mode == "already") {
			t.Fatalf("%s: unexpected result %+v", mode, res)
		}
		r := record()
		args := joined(r.Args)
		for _, want := range []string{"-T", "-o IdentitiesOnly=yes", "-o BatchMode=yes", "-o StrictHostKeyChecking=yes", "-o ClearAllForwardings=yes", "-p 2222", "ccd-enroll@203.0.113.10"} {
			if !strings.Contains(" "+args+" ", " "+want+" ") && !strings.HasSuffix(" "+args, " "+want) {
				t.Fatalf("%s: ssh arguments lack %q: %s", mode, want, args)
			}
		}
		if strings.Contains(args, "7f3k9q2mx4wd8hcp") || strings.Contains(args, "7F3K") {
			t.Fatalf("%s: the code must never be an argument: %s", mode, args)
		}
		want, _ := EnrollRequest(testPubLine(), "lab-pc")
		if r.Stdin != want {
			t.Fatalf("%s: stdin %q, want %q", mode, r.Stdin, want)
		}
		if !r.KeyExisted {
			t.Fatalf("%s: the temporary key did not exist while ssh ran", mode)
		}
		if runtime.GOOS != "windows" && (r.KeyMode != "-rw-------" || r.KeyDirMode != "drwx------") {
			t.Fatalf("%s: temporary key must be 0600 in a 0700 directory, got %s in %s", mode, r.KeyMode, r.KeyDirMode)
		}
		keyPath := r.Args[indexAfter(r.Args, "-i")]
		if _, err := os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: temporary key %s survived the enrollment", mode, keyPath)
		}
		if _, err := os.Stat(filepath.Dir(keyPath)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: temporary directory survived the enrollment", mode)
		}
	}
}

func indexAfter(a []string, flag string) int {
	for i, v := range a {
		if v == flag {
			return i + 1
		}
	}
	return -1
}

func TestEnrollDefaultPortAndFailures(t *testing.T) {
	target, record := fakeSSH(t, "ok")
	target.Port = "22"
	if _, err := Enroll(target, "0000000000000000", testPubLine(), "lab-pc"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(joined(record().Args), " -p ") {
		t.Fatal("the default port must not be passed explicitly, as with the tunnel")
	}

	target, _ = fakeSSH(t, "err-used")
	_, err := Enroll(target, "0000000000000000", testPubLine(), "lab-pc")
	var se *ServerError
	if !errors.As(err, &se) || se.Reason != "code-used" {
		t.Fatalf("ERR line not surfaced: %v", err)
	}

	target, _ = fakeSSH(t, "denied")
	if _, err := Enroll(target, "0000000000000000", testPubLine(), "lab-pc"); !errors.Is(err, ErrCodeRejected) {
		t.Fatalf("a refused key must be reported as a rejected code: %v", err)
	}

	// An untrusted host key is not a code problem and must never be mistaken
	// for one: nothing is auto-accepted, the user has to pin the key first.
	target, _ = fakeSSH(t, "hostkey")
	if _, err := Enroll(target, "0000000000000000", testPubLine(), "lab-pc"); !errors.Is(err, ErrHostKeyUnverified) {
		t.Fatalf("an unverified host key must be reported as such: %v", err)
	}

	target, _ = fakeSSH(t, "garbage")
	if _, err := Enroll(target, "0000000000000000", testPubLine(), "lab-pc"); err == nil {
		t.Fatal("an answer without OK must fail")
	}

	// The code is normalized before it is used, so what the user typed is
	// accepted and the derived key still matches the canonical form.
	target, _ = fakeSSH(t, "ok")
	if _, err := Enroll(target, "7F3K-9Q2M-X4WD-8HCP", testPubLine(), "lab-pc"); err != nil {
		t.Fatal(err)
	}
	if _, err := Enroll(target, "too-short", testPubLine(), "lab-pc"); err == nil {
		t.Fatal("a malformed code must fail before anything is run")
	}
	if _, err := Enroll(Target{SSHBinary: "x", Host: "h"}, "0000000000000000", testPubLine(), "lab-pc"); err == nil {
		t.Fatal("a target without an account must be refused")
	}
}

func TestEnrollTimesOutInsteadOfHanging(t *testing.T) {
	if testing.Short() {
		t.Skip("takes the enrollment timeout")
	}
	target, _ := fakeSSH(t, "hang")
	old := enrollTimeout
	enrollTimeout = 2 * time.Second
	t.Cleanup(func() { enrollTimeout = old })
	start := time.Now()
	if _, err := Enroll(target, "0000000000000000", testPubLine(), "lab-pc"); err == nil {
		t.Fatal("a hung connection must fail")
	}
	if time.Since(start) > 30*time.Second {
		t.Fatalf("enrollment did not time out promptly: %v", time.Since(start))
	}
}
