package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// All keys and envelopes in these tests are generated in memory for isolated
// fixtures. No release key or actual device state is accessed.
type timeSecurityFixture struct {
	store Store
	wall  time.Time
	priv  ed25519.PrivateKey
}

func newTimeSecurityFixture(t *testing.T) *timeSecurityFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &timeSecurityFixture{wall: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), priv: priv}
	f.store = Store{Dir: t.TempDir(), RootKey: base64.StdEncoding.EncodeToString(pub), Now: func() time.Time { return f.wall }}
	return f
}

func timeSecurityEnvelope(t *testing.T, priv ed25519.PrivateKey, sequence uint64, expiry time.Time, revoke bool, mutate ...func(map[string]any)) []byte {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(embeddedManifestJSON, &payload); err != nil {
		t.Fatal(err)
	}
	payload["sequence"] = sequence
	payload["expires_at"] = expiry.Format(time.RFC3339)
	if revoke {
		for _, item := range payload["clients"].([]any) {
			c := item.(map[string]any)
			if c["version"] == "0.3.30" {
				c["revoked"] = true
				c["revocation_reason"] = "time acceptance fixture revocation"
			}
		}
	}
	for _, change := range mutate {
		change(payload)
	}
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
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (f *timeSecurityFixture) accept(t *testing.T, sequence uint64, expiry time.Time, revoke bool) []byte {
	t.Helper()
	b := timeSecurityEnvelope(t, f.priv, sequence, expiry, revoke)
	if _, err := f.store.Accept(b); err != nil {
		t.Fatalf("accept sequence %d: %v", sequence, err)
	}
	return b
}

func requireTimeSecurityRejected(t *testing.T, s Store) {
	t.Helper()
	if _, _, err := s.Load(); err == nil {
		t.Fatal("time-invalid accepted snapshot became usable")
	}
}

func requireTimeSecuritySequence(t *testing.T, s Store, sequence uint64) {
	t.Helper()
	raw, source, err := s.Load()
	if err != nil {
		t.Fatalf("load sequence %d: %v", sequence, err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil || m.Sequence != sequence || source != "cache" {
		t.Fatalf("expected cached sequence %d, got %d source=%q error=%v", sequence, m.Sequence, source, err)
	}
}

func timeSecurityChildCommand(t *testing.T, s Store, wall time.Time, expected string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestTimeSecurityAcceptanceChild$", "-test.v")
	cmd.Env = append(os.Environ(),
		"CCD_TIME_ACCEPTANCE_DIR="+s.Dir,
		"CCD_TIME_ACCEPTANCE_PUBLIC_KEY="+s.RootKey,
		"CCD_TIME_ACCEPTANCE_WALL="+wall.Format(time.RFC3339),
		"CCD_TIME_ACCEPTANCE_EXPECT="+expected)
	return cmd
}

func TestTimeSecurityAcceptanceChild(t *testing.T) {
	dir := os.Getenv("CCD_TIME_ACCEPTANCE_DIR")
	if dir == "" {
		return // This helper runs only in explicitly launched isolated children.
	}
	wall, err := time.Parse(time.RFC3339, os.Getenv("CCD_TIME_ACCEPTANCE_WALL"))
	if err != nil {
		t.Fatal(err)
	}
	s := Store{Dir: dir, RootKey: os.Getenv("CCD_TIME_ACCEPTANCE_PUBLIC_KEY"), Now: func() time.Time { return wall }}
	if os.Getenv("CCD_TIME_ACCEPTANCE_EXPECT") == "allow" {
		requireTimeSecuritySequence(t, s, 9)
		return
	}
	requireTimeSecurityRejected(t, s)
}

func TestTimeSecurityExpiryPersistsAcrossProcessAtLaterThanAcceptedClock(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	f.accept(t, 8, t0.Add(time.Hour), false)
	before, err := os.ReadFile(f.store.StatePath())
	if err != nil {
		t.Fatal(err)
	}
	f.wall = t0.Add(2 * time.Hour)
	requireTimeSecurityRejected(t, f.store)
	// 12:30 is later than accepted_at (12:00), so checking only accepted_at
	// would miss this attempted revival. A fresh process must see the tombstone.
	f.wall = t0.Add(30 * time.Minute)
	if out, err := timeSecurityChildCommand(t, f.store, f.wall, "reject").CombinedOutput(); err != nil {
		t.Fatalf("fresh process did not preserve observed expiry: %v\n%s", err, out)
	}
	after, err := os.ReadFile(f.store.StatePath())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("expiry observation changed the committed trust pointer: %v", err)
	}
}

func TestTimeSecurityFutureClockCanRecoverWithNewSignedSequence(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	f.accept(t, 8, t0.Add(time.Hour), true)
	f.wall = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	requireTimeSecurityRejected(t, f.store)
	f.wall = t0.Add(30 * time.Minute)
	f.accept(t, 9, t0.Add(24*time.Hour), false)
	requireTimeSecuritySequence(t, f.store, 9)
	if got := f.store.Resolve("0.3.30"); !got.Revoked {
		t.Fatalf("new sequence erased cumulative client revocation: %+v", got)
	}
	if out, err := timeSecurityChildCommand(t, f.store, f.wall.Add(time.Minute), "allow").CombinedOutput(); err != nil {
		t.Fatalf("corrected time remained locked to the historical 2100 clock: %v\n%s", err, out)
	}
}

func TestTimeSecuritySameSequenceReplayCannotClearObservedExpiry(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	bundle := f.accept(t, 8, t0.Add(time.Hour), false)
	before, err := os.ReadFile(f.store.StatePath())
	if err != nil {
		t.Fatal(err)
	}
	f.wall = t0.Add(2 * time.Hour)
	requireTimeSecurityRejected(t, f.store)
	f.wall = t0.Add(30 * time.Minute)
	if _, err := f.store.Accept(bundle); err == nil {
		t.Fatal("replayed signed sequence cleared observed expiry")
	}
	requireTimeSecurityRejected(t, f.store)
	after, err := os.ReadFile(f.store.StatePath())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("same sequence replay reset accepted state: %v", err)
	}
}

func TestTimeSecurityRejectedNewCandidatesCannotRecover(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	f.accept(t, 8, t0.Add(time.Hour), false)
	f.wall = t0.Add(2 * time.Hour)
	requireTimeSecurityRejected(t, f.store)
	f.wall = t0.Add(30 * time.Minute)
	_, rogue, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range [][]byte{
		timeSecurityEnvelope(t, rogue, 9, t0.Add(24*time.Hour), false),
		timeSecurityEnvelope(t, f.priv, 9, t0.Add(20*time.Minute), false),
		timeSecurityEnvelope(t, f.priv, 7, t0.Add(24*time.Hour), false),
	} {
		if _, err := f.store.Accept(candidate); err == nil {
			t.Fatal("invalid, expired, or rolled-back candidate recovered blocked state")
		}
		requireTimeSecurityRejected(t, f.store)
	}
	f.accept(t, 9, t0.Add(24*time.Hour), false)
	requireTimeSecuritySequence(t, f.store, 9)
}

func TestTimeSecurityUnacceptedExpiredCandidateDoesNotPoisonCurrentTrust(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	f.accept(t, 8, t0.Add(time.Hour), false)
	f.wall = t0.Add(30 * time.Minute)
	unaccepted := timeSecurityEnvelope(t, f.priv, 99, t0.Add(-time.Hour), false)
	if _, _, _, _, err := f.store.Parse(unaccepted); err == nil {
		t.Fatal("expired sequence 99 parsed as valid")
	}
	if _, err := f.store.Accept(unaccepted); err == nil {
		t.Fatal("expired sequence 99 was accepted")
	}
	requireTimeSecuritySequence(t, f.store, 8)
	f.wall = t0.Add(2 * time.Hour)
	requireTimeSecurityRejected(t, f.store)
	f.wall = t0.Add(30 * time.Minute)
	f.accept(t, 9, t0.Add(24*time.Hour), false)
	requireTimeSecuritySequence(t, f.store, 9)
}

func TestTimeSecuritySignedIssuedAtCannotActAsCurrentTime(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	f.accept(t, 8, t0.Add(time.Hour), false)
	f.wall = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	requireTimeSecurityRejected(t, f.store)
	candidate := timeSecurityEnvelope(t, f.priv, 9, t0.Add(24*time.Hour), false, func(m map[string]any) {
		m["issued_at"] = "2020-01-01T00:00:00Z"
	})
	if _, _, _, _, err := f.store.Parse(candidate); err == nil {
		t.Fatal("signed issued_at replaced the current time during parse")
	}
	if _, err := f.store.Accept(candidate); err == nil {
		t.Fatal("signed issued_at made a currently expired candidate recover the cache")
	}
	f.wall = t0.Add(30 * time.Minute)
	if _, err := f.store.Accept(candidate); err == nil {
		t.Fatal("corrected local time revived an already expired candidate")
	}
	recovery := timeSecurityEnvelope(t, f.priv, 10, t0.Add(24*time.Hour), false, func(m map[string]any) {
		m["issued_at"] = "2020-01-01T00:00:00Z"
	})
	if _, err := f.store.Accept(recovery); err != nil {
		t.Fatalf("corrected local time and a new signed sequence could not recover: %v", err)
	}
	requireTimeSecuritySequence(t, f.store, 10)
}

func TestTimeSecurityInterruptedRecoveryPreservesBlockedSnapshot(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	f.accept(t, 8, t0.Add(time.Hour), true)
	f.wall = t0.Add(2 * time.Hour)
	requireTimeSecurityRejected(t, f.store)
	f.wall = t0.Add(30 * time.Minute)
	f.store.BeforeCommit = func() error { return os.ErrInvalid }
	if _, err := f.store.Accept(timeSecurityEnvelope(t, f.priv, 9, t0.Add(24*time.Hour), false)); err == nil {
		t.Fatal("interrupted recovery committed")
	}
	if out, err := timeSecurityChildCommand(t, f.store, f.wall, "reject").CombinedOutput(); err != nil {
		t.Fatalf("interrupted recovery lost the prior time block: %v\n%s", err, out)
	}
	f.store.BeforeCommit = nil
	f.accept(t, 9, t0.Add(24*time.Hour), false)
	if got := f.store.Resolve("0.3.30"); !got.Revoked {
		t.Fatalf("recovery lost revocation: %+v", got)
	}
}

func TestTimeSecurityRequiredRecordMissingOrCorruptFailsClosed(t *testing.T) {
	for _, damage := range []string{"missing", "corrupt"} {
		t.Run(damage, func(t *testing.T) {
			f := newTimeSecurityFixture(t)
			bundle := f.accept(t, 8, f.wall.Add(time.Hour), false)
			records, err := filepath.Glob(filepath.Join(f.store.Dir, "protocol-cache", "*.time.json"))
			if err != nil || len(records) != 1 {
				t.Fatalf("accepted snapshot must have exactly one required time record: %v %v", records, err)
			}
			if damage == "missing" {
				err = os.Remove(records[0])
			} else {
				err = os.WriteFile(records[0], []byte("{invalid"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			requireTimeSecurityRejected(t, f.store)
			if _, err := f.store.Accept(bundle); err == nil {
				t.Fatal("same sequence silently rebuilt missing or corrupt required record")
			}
		})
	}
}

func TestTimeSecurityConcurrentProcessExpiryThenSignedRecovery(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	f.accept(t, 8, t0.Add(time.Hour), false)
	var wg sync.WaitGroup
	results := make(chan string, 4)
	for i := 0; i < 4; i++ {
		cmd := timeSecurityChildCommand(t, f.store, t0.Add(2*time.Hour), "reject")
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out, err := cmd.CombinedOutput(); err != nil {
				results <- string(out) + err.Error()
			}
		}()
	}
	wg.Wait()
	close(results)
	for result := range results {
		t.Fatal(result)
	}
	f.wall = t0.Add(30 * time.Minute)
	requireTimeSecurityRejected(t, f.store)
	f.accept(t, 9, t0.Add(24*time.Hour), false)
	requireTimeSecuritySequence(t, f.store, 9)
}

func TestTimeSecurityMonotonicElapsedExpiresFrozenWallClock(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	mono := time.Duration(0)
	f.store.Monotonic = func() time.Duration { return mono }
	f.accept(t, 8, t0.Add(time.Hour), false)
	// The wall clock remains frozen at noon while this process has observed
	// more than an hour of monotonic elapsed time.
	mono = 61 * time.Minute
	requireTimeSecurityRejected(t, f.store)
	if out, err := timeSecurityChildCommand(t, f.store, t0.Add(30*time.Minute), "reject").CombinedOutput(); err != nil {
		t.Fatalf("monotonic expiry was not persisted for a new process: %v\n%s", err, out)
	}
}

func TestTimeSecurityAcceptanceCommitElapsedDoesNotExtendExpiry(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	mono := time.Duration(0)
	f.store.Monotonic = func() time.Duration { return mono }
	f.accept(t, 8, t0.Add(24*time.Hour), false)
	f.store.BeforeCommit = func() error {
		mono = 2 * time.Hour // a stalled durable commit while the wall is frozen
		return nil
	}
	_, err := f.store.Accept(timeSecurityEnvelope(t, f.priv, 9, t0.Add(time.Hour), false))
	if err == nil {
		// Rejecting before pointer commit or immediately quarantining the
		// committed candidate are both safe; extending its lifetime is not.
		requireTimeSecurityRejected(t, f.store)
		return
	}
	st, stateErr := f.store.State()
	if stateErr != nil || st.MaxSequence != 8 {
		t.Fatalf("rejected expired commit changed the accepted pointer: sequence=%d error=%v", st.MaxSequence, stateErr)
	}
}

func TestTimeSecurityInterruptedObservationStaysBlockedAndCanRecover(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	f.accept(t, 8, t0.Add(time.Hour), true)
	f.store.BeforeTimeCommit = func() error { return os.ErrInvalid }
	requireTimeSecurityRejected(t, f.store)
	f.store.BeforeTimeCommit = nil
	f.wall = t0.Add(30 * time.Minute)
	if out, err := timeSecurityChildCommand(t, f.store, f.wall, "reject").CombinedOutput(); err != nil {
		t.Fatalf("interrupted time observation did not fail closed after restart: %v\n%s", err, out)
	}
	f.accept(t, 9, t0.Add(24*time.Hour), false)
	requireTimeSecuritySequence(t, f.store, 9)
	if got := f.store.Resolve("0.3.30"); !got.Revoked {
		t.Fatalf("recovering from interrupted observation lost revocation: %+v", got)
	}
}

func TestTimeSecurityLegacyImportSharesPolicyAndStaysLocal(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	var payload map[string]any
	if err := json.Unmarshal(embeddedManifestJSON, &payload); err != nil {
		t.Fatal(err)
	}
	delete(payload, "schema_version")
	delete(payload, "sequence")
	payload["schema"], payload["manifest_version"] = 1, 8
	payload["expires_at"] = t0.Add(time.Hour).Format(time.RFC3339)
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(f.priv, raw)
	imported, err := f.store.ImportLegacy(raw, sig)
	if err != nil || !bytes.Equal(imported, raw) {
		t.Fatalf("authenticated legacy import did not preserve original signed bytes: %v", err)
	}
	loaded, source, err := f.store.Load()
	if err != nil || source != "cache" || !bytes.Equal(loaded, raw) {
		t.Fatalf("imported cache did not return original signed bytes: source=%q error=%v", source, err)
	}
	st, err := f.store.State()
	if err != nil || st.MaxSequence != 8 {
		t.Fatalf("legacy sequence not committed: %d %v", st.MaxSequence, err)
	}
	localWrapper, err := os.ReadFile(f.store.BundlePath(st))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := f.store.Parse(localWrapper); err == nil {
		t.Fatal("network envelope parser accepted a local legacy wrapper")
	}
	f.wall = t0.Add(2 * time.Hour)
	requireTimeSecurityRejected(t, f.store)
	f.wall = t0.Add(30 * time.Minute)
	if out, err := timeSecurityChildCommand(t, f.store, f.wall, "reject").CombinedOutput(); err != nil {
		t.Fatalf("legacy migration bypassed persisted expiry policy: %v\n%s", err, out)
	}
	if _, err := f.store.ImportLegacy(raw, sig); err == nil {
		t.Fatal("legacy replay replaced an existing time-protected snapshot")
	}
	f.accept(t, 9, t0.Add(24*time.Hour), false)
	requireTimeSecuritySequence(t, f.store, 9)
}

func TestTimeSecurityMissingPolicyCannotRebuildBlockedRecord(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	bundle := f.accept(t, 8, t0.Add(time.Hour), false)
	f.wall = t0.Add(2 * time.Hour)
	requireTimeSecurityRejected(t, f.store)
	data, err := os.ReadFile(f.store.StatePath())
	if err != nil {
		t.Fatal(err)
	}
	var damaged map[string]any
	if err := json.Unmarshal(data, &damaged); err != nil {
		t.Fatal(err)
	}
	delete(damaged, "time_policy")
	data, err = json.Marshal(damaged)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.store.StatePath(), data, 0600); err != nil {
		t.Fatal(err)
	}
	f.wall = t0.Add(30 * time.Minute)
	requireTimeSecurityRejected(t, f.store)
	if _, err := f.store.Accept(bundle); err == nil {
		t.Fatal("missing time_policy reinitialized an already blocked snapshot")
	}
	if out, err := timeSecurityChildCommand(t, f.store, f.wall, "reject").CombinedOutput(); err != nil {
		t.Fatalf("missing time policy became usable after restart: %v\n%s", err, out)
	}
}
