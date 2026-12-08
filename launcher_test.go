package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuiProcessesInProc(t *testing.T) {
	procDir := t.TempDir()

	// Helper process (--type=renderer): must NOT count as main Electron GUI.
	p1 := filepath.Join(procDir, "101")
	_ = os.MkdirAll(p1, 0o755)
	_ = os.WriteFile(filepath.Join(p1, "cmdline"), []byte("/opt/CC Desk Tunnel/cc-desk-tunnel\x00--type=renderer\x00--no-zygote\x00"), 0o600)
	_ = os.WriteFile(filepath.Join(p1, "stat"), []byte("101 (cc-desk-tunnel) S 100 100 100 0 -1"), 0o600)

	// Zombie main process: must NOT count.
	p2 := filepath.Join(procDir, "102")
	_ = os.MkdirAll(p2, 0o755)
	_ = os.WriteFile(filepath.Join(p2, "cmdline"), []byte("/opt/CC Desk Tunnel/cc-desk-tunnel\x00"), 0o600)
	_ = os.WriteFile(filepath.Join(p2, "stat"), []byte("102 (cc-desk-tunnel) Z 1 1 1 0 -1"), 0o600)

	if guiProcessesInProc(procDir) {
		t.Fatal("expected renderer/zombie processes not to match live main Electron GUI")
	}

	// Real main process.
	p3 := filepath.Join(procDir, "103")
	_ = os.MkdirAll(p3, 0o755)
	_ = os.WriteFile(filepath.Join(p3, "cmdline"), []byte("/opt/CC Desk Tunnel/cc-desk-tunnel\x00--enable-features=UseOzonePlatform\x00"), 0o600)
	_ = os.WriteFile(filepath.Join(p3, "stat"), []byte("103 (cc-desk-tunnel) S 1 103 103 0 -1"), 0o600)

	if !guiProcessesInProc(procDir) {
		t.Fatal("expected live main cc-desk-tunnel process to match")
	}
}

func TestIsSSHProcessInProc(t *testing.T) {
	procDir := t.TempDir()
	p1 := filepath.Join(procDir, "201")
	_ = os.MkdirAll(p1, 0o755)
	_ = os.WriteFile(filepath.Join(p1, "comm"), []byte("ssh\n"), 0o600)
	_ = os.WriteFile(filepath.Join(p1, "stat"), []byte("201 (ssh) S 1 201 201 0 -1"), 0o600)

	p2 := filepath.Join(procDir, "202")
	_ = os.MkdirAll(p2, 0o755)
	_ = os.WriteFile(filepath.Join(p2, "comm"), []byte("bash\n"), 0o600)

	p3 := filepath.Join(procDir, "203")
	_ = os.MkdirAll(p3, 0o755)
	_ = os.WriteFile(filepath.Join(p3, "comm"), []byte("ssh\n"), 0o600)
	_ = os.WriteFile(filepath.Join(p3, "stat"), []byte("203 (ssh) Z 1 203 203 0 -1"), 0o600)

	if !isSSHProcessInProc(procDir, 201) {
		t.Fatal("expected PID 201 to be identified as ssh")
	}
	if isSSHProcessInProc(procDir, 202) {
		t.Fatal("expected PID 202 (bash) not to be identified as ssh")
	}
	if isSSHProcessInProc(procDir, 203) {
		t.Fatal("expected zombie PID 203 not to be identified as live ssh")
	}
}

func TestNeedsGUIOnboarding(t *testing.T) {
	if need, _ := needsGUIOnboarding(nil); !need {
		t.Fatal("nil config must require onboarding")
	}
	if need, _ := needsGUIOnboarding(&Config{SetupState: "awaiting_auth"}); !need {
		t.Fatal("awaiting_auth state must require onboarding")
	}
	missingKeyCfg := &Config{SSHMode: "ssh", SSHKey: filepath.Join(t.TempDir(), "missing_key")}
	if need, _ := needsGUIOnboarding(missingKeyCfg); !need {
		t.Fatal("missing SSH key must require onboarding")
	}

	keyFile := filepath.Join(t.TempDir(), "ccd_tunnel_ed25519")
	_ = os.WriteFile(keyFile, []byte("dummy"), 0o600)
	readyCfg := &Config{SSHMode: "ssh", SSHKey: keyFile}
	if need, reason := needsGUIOnboarding(readyCfg); need {
		t.Fatalf("valid ready config flagged for onboarding: %s", reason)
	}
}

func TestFindOfflineCcdtInDirs(t *testing.T) {
	dir := t.TempDir()
	// Custom version validated via sibling SHA256SUMS.
	payload := []byte("fake verified tar payload")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	archiveName := "ccdt-0.9.9-linux-x64.tar.gz"
	archivePath := filepath.Join(dir, archiveName)
	_ = os.WriteFile(archivePath, payload, 0o644)
	_ = os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(hexSum+"  "+archiveName+"\n"), 0o644)

	gotPath, gotSHA, found, err := findOfflineCcdtInDirs(archiveName, []string{dir})
	if err != nil || !found || gotPath != archivePath || gotSHA != hexSum {
		t.Fatalf("unexpected result: path=%q sha=%q found=%v err=%v", gotPath, gotSHA, found, err)
	}

	// Tampered pinned 0.3.22 file must fail loudly with error.
	pinnedName := "ccdt-0.3.22-linux-x64.tar.gz"
	_ = os.WriteFile(filepath.Join(dir, pinnedName), []byte("tampered"), 0o644)
	_, _, found, err = findOfflineCcdtInDirs(pinnedName, []string{dir})
	if !found || err == nil || !strings.Contains(err.Error(), "SHA256 mismatch") {
		t.Fatalf("expected SHA256 mismatch error for tampered pinned archive, got found=%v err=%v", found, err)
	}
}

func TestFormatRestrictedAuthLine(t *testing.T) {
	raw := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICHU/piy6up1By5YY92LuipW12vFEIY+1cNNpNpsjfI= old@host"
	got := formatRestrictedAuthLine(raw, "8787", "ubuntu-laptop")
	want := `restrict,port-forwarding,permitopen="127.0.0.1:8787",command="/bin/false" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICHU/piy6up1By5YY92LuipW12vFEIY+1cNNpNpsjfI= ubuntu-laptop`
	if got != want {
		t.Fatalf("got:\n  %s\nwant:\n  %s", got, want)
	}
}
