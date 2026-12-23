package main

import (
	sharedprotocol "ccdlauncher/internal/protocol"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func TestTimeSecurityAdminUsesSameQuarantineAndRevocations(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wall := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	t0 := wall
	s := sharedprotocol.Store{Dir: t.TempDir(), RootKey: base64.StdEncoding.EncodeToString(pub), Now: func() time.Time { return wall }}
	accept := func(sequence uint64, revoked bool) {
		t.Helper()
		m, err := sharedprotocol.LoadEmbedded()
		if err != nil {
			t.Fatal(err)
		}
		m.Sequence, m.ExpiresAt = sequence, t0.Add(time.Hour).Format(time.RFC3339)
		for i := range m.Clients {
			if revoked && m.Clients[i].Version == "0.3.30" {
				m.Clients[i].Revoked, m.Clients[i].RevocationReason = true, "isolated admin fixture"
			}
		}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		e := sharedprotocol.Envelope{Purpose: sharedprotocol.Purpose, KeyID: sharedprotocol.KeyID, SchemaVersion: 1, Sequence: sequence, Payload: base64.StdEncoding.EncodeToString(raw)}
		msg, _, err := sharedprotocol.SigningBytes(e)
		if err != nil {
			t.Fatal(err)
		}
		e.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.Accept(data); err != nil {
			t.Fatal(err)
		}
	}
	accept(8, true)
	if _, ok := resolveProtocolFromStore(s, "0.3.30"); ok {
		t.Fatal("Admin allowed a revoked version")
	}
	if p, ok := resolveProtocolFromStore(s, "0.3.33"); !ok || p != 38 {
		t.Fatal("Admin failed valid current mapping")
	}
	wall = t0.Add(2 * time.Hour)
	if _, ok := resolveProtocolFromStore(s, "0.3.33"); ok {
		t.Fatal("Admin accepted expired mapping")
	}
	wall = t0.Add(30 * time.Minute)
	if _, ok := resolveProtocolFromStore(s, "0.3.33"); ok {
		t.Fatal("Admin revived mapping after rollback")
	}
	accept(9, false)
	if p, ok := resolveProtocolFromStore(s, "0.3.33"); !ok || p != 38 {
		t.Fatal("Admin failed higher-sequence recovery")
	}
	if _, ok := resolveProtocolFromStore(s, "0.3.30"); ok {
		t.Fatal("Admin recovery erased revocation")
	}
}
