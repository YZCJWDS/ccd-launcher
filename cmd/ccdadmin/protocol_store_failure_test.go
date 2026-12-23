package main

import (
	sharedprotocol "ccdlauncher/internal/protocol"
	"os"
	"path/filepath"
	"testing"
)

func isolatedProtocolHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func TestAdminProtocolCleanHomeUsesSharedBootstrap(t *testing.T) {
	home := isolatedProtocolHome(t)
	if p, ok := resolveProtocolForVersion("0.3.33"); !ok || p != 38 {
		t.Fatalf("clean shared bootstrap failed: protocol=%d known=%t", p, ok)
	}
	if p, ok := resolveProtocolForVersion("0.3.34"); ok || p != 0 {
		t.Fatalf("bootstrap guessed an unknown protocol: protocol=%d known=%t", p, ok)
	}
	if _, err := os.Lstat(filepath.Join(home, ".ccd", sharedprotocol.StateName)); !os.IsNotExist(err) {
		t.Fatalf("bootstrap unexpectedly persisted a trust pointer: %v", err)
	}
}

func TestAdminProtocolBusyStoreCannotFallbackToBootstrap(t *testing.T) {
	home := isolatedProtocolHome(t)
	store := sharedprotocol.Store{Dir: filepath.Join(home, ".ccd")}
	unlock, err := store.Lock("protocol-write.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, ok := resolveProtocolFromStore(store, "0.3.33"); ok {
		t.Fatal("control shared Store accepted a busy writer")
	}
	if p, ok := resolveProtocolForVersion("0.3.33"); ok || p != 0 {
		t.Fatalf("Admin bypassed shared lock failure: protocol=%d known=%t", p, ok)
	}
}

func TestAdminProtocolStoreFailureCannotFallbackToBootstrap(t *testing.T) {
	home := isolatedProtocolHome(t)
	if err := os.WriteFile(filepath.Join(home, ".ccd"), []byte("isolated obstruction"), 0600); err != nil {
		t.Fatal(err)
	}
	if p, ok := resolveProtocolForVersion("0.3.33"); ok || p != 0 {
		t.Fatalf("Admin bypassed unreadable Store: protocol=%d known=%t", p, ok)
	}
}

func TestAdminProtocolMissingHomeFailsClosed(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	if p, ok := resolveProtocolForVersion("0.3.33"); ok || p != 0 {
		t.Fatalf("Admin resolved without a state home: protocol=%d known=%t", p, ok)
	}
}
