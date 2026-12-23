package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	sharedprotocol "ccdlauncher/internal/protocol"
)

func makeTestCompatBundle(t *testing.T, priv ed25519.PrivateKey, m *compatManifest) []byte {
	t.Helper()
	payload, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	env := compatEnvelope{Purpose: compatPurpose, KeyID: compatKeyID, SchemaVersion: manifestSchemaVersion(m), Sequence: manifestSequence(m), Payload: base64.StdEncoding.EncodeToString(payload)}
	digest := sha256.Sum256(payload)
	message := []byte(fmt.Sprintf("%s\n%s\n%d\n%d\n%s", env.Purpose, env.KeyID, env.SchemaVersion, env.Sequence, hex.EncodeToString(digest[:])))
	env.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, message))
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func addUnapprovedClient(m *compatManifest, version string, protocol int) {
	m.Clients = append(m.Clients, compatClient{Version: version, Protocol: protocol, RecognitionOnly: true, ReleaseRepo: defaultRepo, ReleaseTag: "v" + version})
}

func TestProtocolResolverAcceptsSignedV034WithoutLauncherRebuild(t *testing.T) {
	testHome(t)
	captureOutput(t)
	priv := newTestSigner(t)
	m, err := embeddedCompat()
	if err != nil {
		t.Fatal(err)
	}
	m.Sequence = 8
	m.ManifestVersion = 0
	addUnapprovedClient(m, "0.3.34", 38)
	if _, err := defaultProtocolResolver.AcceptProtocolBundle(makeTestCompatBundle(t, priv, m)); err != nil {
		t.Fatal(err)
	}
	if got := checkProtocol(updateCfg(), protocolHandle(38), "0.3.34", nil); got != protoEqual {
		t.Fatalf("a newly signed mapping must authorize protocol recognition without a launcher rebuild: %v", got)
	}
	loaded, note := loadCompat()
	if loaded == nil || note != "" || manifestSequence(loaded) != 8 {
		t.Fatalf("trusted cache missing: m=%v note=%q", loaded, note)
	}
	if _, usable, err := selectClientForProtocol(loaded, 38); usable || err == nil || !strings.Contains(err.Error(), "not approved") {
		t.Fatalf("protocol recognition must not grant install approval: usable=%t err=%v", usable, err)
	}
}

func TestProtocolBundleRejectsUnsignedTamperedPurposeAndDigestMismatch(t *testing.T) {
	testHome(t)
	priv := newTestSigner(t)
	m, _ := embeddedCompat()
	m.Sequence = 8
	good := makeTestCompatBundle(t, priv, m)
	var env compatEnvelope
	if err := json.Unmarshal(good, &env); err != nil {
		t.Fatal(err)
	}
	var badPurpose = env
	badPurpose.Purpose = "ccd.launcher.release.v1"
	badPurposeBytes, _ := json.Marshal(badPurpose)
	var badPayload = env
	badPayload.Payload = base64.StdEncoding.EncodeToString([]byte(`{"schema_version":1,"sequence":8,"clients":[]}`))
	badPayloadBytes, _ := json.Marshal(badPayload)
	unsigned := append([]byte(nil), good...)
	unsigned = []byte(strings.Replace(string(unsigned), env.Signature, base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)), 1))
	for name, data := range map[string][]byte{"unsigned": unsigned, "wrong-purpose": badPurposeBytes, "digest-mismatch": badPayloadBytes} {
		t.Run(name, func(t *testing.T) {
			testHome(t)
			if _, err := NewProtocolResolver().AcceptProtocolBundle(data); err == nil {
				t.Fatal("invalid bundle was accepted")
			}
			if _, err := os.Stat(compatBundlePath()); !os.IsNotExist(err) {
				t.Fatal("invalid bundle wrote cache")
			}
		})
	}
}

func TestProtocolRevocationPersistsAcrossCacheRollbackAndCorruption(t *testing.T) {
	testHome(t)
	captureOutput(t)
	priv := newTestSigner(t)
	m, _ := embeddedCompat()
	m.Sequence = 8
	addUnapprovedClient(m, "0.3.34", 38)
	if _, err := defaultProtocolResolver.AcceptProtocolBundle(makeTestCompatBundle(t, priv, m)); err != nil {
		t.Fatal(err)
	}
	revoked := *m
	revoked.Sequence = 9
	revoked.ManifestVersion = 0
	revoked.Clients = append([]compatClient(nil), m.Clients...)
	revoked.Clients[len(revoked.Clients)-1].Revoked = true
	revoked.Clients[len(revoked.Clients)-1].RevocationReason = "test revocation"
	if _, err := defaultProtocolResolver.AcceptProtocolBundle(makeTestCompatBundle(t, priv, &revoked)); err != nil {
		t.Fatal(err)
	}
	if p, ok := clientProtocol("0.3.34"); ok || p != 0 {
		t.Fatalf("revoked version remained trusted: %d %t", p, ok)
	}
	if checkProtocol(updateCfg(), protocolHandle(38), "0.3.34", nil) != protoUnknown {
		t.Fatal("revoked client was allowed to start")
	}
	if _, err := defaultProtocolResolver.AcceptProtocolBundle(makeTestCompatBundle(t, priv, m)); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("revocation rollback accepted: %v", err)
	}
	if err := os.WriteFile(compatBundlePath(), []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, ok := clientProtocol("0.3.34"); ok || p != 0 {
		t.Fatal("embedded or legacy fallback bypassed persisted revocation")
	}
}

func TestProtocolSequenceConflictAndConcurrentIdenticalAcceptance(t *testing.T) {
	testHome(t)
	priv := newTestSigner(t)
	m, _ := embeddedCompat()
	m.Sequence = 8
	bundle := makeTestCompatBundle(t, priv, m)
	resolver := NewProtocolResolver()
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := resolver.AcceptProtocolBundle(bundle); err != nil {
				t.Errorf("identical parallel update failed: %v", err)
			}
		}()
	}
	wg.Wait()
	conflict := *m
	conflict.Clients = append([]compatClient(nil), m.Clients...)
	conflict.Clients[0].Notes = "conflicting same sequence"
	if _, err := resolver.AcceptProtocolBundle(makeTestCompatBundle(t, priv, &conflict)); err == nil || !strings.Contains(err.Error(), "conflicting") {
		t.Fatalf("same sequence conflict accepted: %v", err)
	}
	if _, err := resolver.AcceptProtocolBundle(makeTestCompatBundle(t, priv, m)); err != nil {
		t.Fatalf("same exact sequence should be idempotent: %v", err)
	}
}

func TestProtocolResolverOfflineAndSharedMappings(t *testing.T) {
	m, err := embeddedCompat()
	if err != nil {
		t.Fatal(err)
	}
	shared, err := sharedprotocol.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range m.Clients {
		res := sharedprotocol.NewResolver().Resolve(shared, c.Version)
		if !res.Known || res.Protocol != c.Protocol {
			t.Fatalf("shared resolver drift for %s: %+v", c.Version, res)
		}
	}
	if p, ok := clientProtocol("0.3.33"); !ok || p != 38 {
		t.Fatal("offline bootstrap mapping unavailable")
	}
	if p, ok := clientProtocol("0.3.34"); ok || p != 0 {
		t.Fatal("unknown version was guessed offline")
	}
}
