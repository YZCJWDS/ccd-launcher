package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testEnvelope(t *testing.T, priv ed25519.PrivateKey, sequence uint64) []byte {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(embeddedManifestJSON, &payload); err != nil {
		t.Fatal(err)
	}
	payload["sequence"] = sequence
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	e := Envelope{Purpose: Purpose, KeyID: KeyID, SchemaVersion: 1, Sequence: sequence, Payload: base64.StdEncoding.EncodeToString(raw)}
	msg, _, err := SigningBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	e.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	out, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestStoreAtomicCommitAndCrashLeavesBootstrap(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := base64.StdEncoding.EncodeToString(pub)
	store := Store{Dir: dir, RootKey: key, BeforeCommit: func() error { return os.ErrInvalid }}
	if _, err := store.Accept(testEnvelope(t, priv, 8)); err == nil {
		t.Fatal("interrupted commit accepted")
	}
	raw, source, err := store.Load()
	if err != nil || source != "bootstrap" {
		t.Fatalf("bootstrap lost after interrupted commit: %s %v", source, err)
	}
	if len(raw) == 0 {
		t.Fatal("bootstrap payload missing")
	}
	if _, err := os.Stat(filepath.Join(dir, StateName)); !os.IsNotExist(err) {
		t.Fatal("state pointer was written after interrupted commit")
	}
}

func TestStoreLockRejectsConcurrentWriterAndCorruptCache(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := base64.StdEncoding.EncodeToString(pub)
	store := Store{Dir: dir, RootKey: key}
	unlock, err := store.Lock("protocol-write.lock")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Accept(testEnvelope(t, priv, 8)); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("concurrent writer was not rejected: %v", err)
	}
	unlock()
	if _, err = store.Accept(testEnvelope(t, priv, 8)); err != nil {
		t.Fatal(err)
	}
	st, _ := store.State()
	if err = os.WriteFile(store.BundlePath(st), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = store.Load(); err == nil {
		t.Fatal("corrupt cache was accepted")
	}
}

func TestStoreLockOnlyAllowsExistingFixedNames(t *testing.T) {
	store := Store{Dir: t.TempDir()}
	var held []func()
	defer func() {
		for _, unlock := range held {
			unlock()
		}
	}()
	for _, name := range []string{"protocol-write.lock", "compat.lock"} {
		unlock, err := store.Lock(name)
		if err != nil {
			t.Fatalf("existing lock %q rejected: %v", name, err)
		}
		held = append(held, unlock)
		if extra, err := store.Lock(name); err == nil {
			extra()
			t.Fatalf("held lock %q was reacquired", name)
		}
	}
	for _, name := range []string{"", "other.lock", "../outside.lock", "sub/protocol-write.lock"} {
		if unlock, err := store.Lock(name); err == nil {
			unlock()
			t.Fatalf("unexpected lock name accepted: %q", name)
		}
	}
	entries, err := os.ReadDir(store.Dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("unexpected lock paths created: %v %v", entries, err)
	}
}
