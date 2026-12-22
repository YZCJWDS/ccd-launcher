package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGUIUsesTheCLIBesideTheSelectedDesktopBinary(t *testing.T) {
	guiExe := filepath.Join(t.TempDir(), "custom-install", "CC Desk Tunnel.exe")
	want := []string{
		filepath.Join(filepath.Dir(guiExe), "resources", "ccdt", "ccdt.cmd"),
		filepath.Join(filepath.Dir(guiExe), "resources", "ccdt", "bin", "ccdt.cmd"),
		filepath.Join(filepath.Dir(guiExe), "resources", "ccdt", "ccdt.exe"),
	}
	got := guiEmbeddedCcdtCandidates(guiExe, "windows")
	if len(got) != len(want) {
		t.Fatalf("got GUI client candidates %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("candidate %d = %q, want %q", i, got[i], want[i])
		}
	}
	if got := guiEmbeddedCcdtCandidates(guiExe, "darwin"); len(got) != 0 {
		t.Fatalf("unsupported platform unexpectedly gained a client path: %v", got)
	}
}

func TestStandaloneAndBundledClientsAreDetectedSeparately(t *testing.T) {
	root := t.TempDir()
	standalone := filepath.Join(root, "standalone", "ccdt")
	bundled := filepath.Join(root, "resources", "ccdt", "bin", "ccdt")
	for _, path := range []string{standalone, bundled} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("test"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if cliSharedWithGUI(installedClients{CLIPath: standalone, GUIPath: bundled}) {
		t.Fatal("standalone CLI must not be confused with the GUI's embedded CLI")
	}
	if !cliSharedWithGUI(installedClients{CLIPath: bundled, GUIPath: bundled}) {
		t.Fatal("a CLI resolved to the exact embedded file must be recognized as shared")
	}
}
