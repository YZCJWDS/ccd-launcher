package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestTimeSecurityParsedCurrentExpiryCannotReviveAfterRollback(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	bundle := f.accept(t, 8, t0.Add(time.Hour), false)
	f.wall = t0.Add(2 * time.Hour)
	// Refresh parses the mirror before Accept. If these exact bytes already
	// name the committed snapshot, rejecting expiry is an observation of the
	// accepted snapshot and must survive without an intervening Load call.
	if _, _, _, _, err := f.store.Parse(bundle); err == nil {
		t.Fatal("expired currently accepted snapshot parsed as valid")
	}
	f.wall = t0.Add(30 * time.Minute)
	requireTimeSecurityRejected(t, f.store)
	if out, err := timeSecurityChildCommand(t, f.store, f.wall, "reject").CombinedOutput(); err != nil {
		t.Fatalf("refresh expiry observation was lost across restart: %v\n%s", err, out)
	}
}

func TestTimeSecurityCandidateCommittedDuringParseExpiryCannotRevive(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	f.accept(t, 8, t0.Add(24*time.Hour), false)
	candidate := timeSecurityEnvelope(t, f.priv, 9, t0.Add(time.Hour), false)
	writer := f.store
	parser := f.store
	busyCause := parseTimeSecurityBusyCause(t, f.store)
	var commitErr error
	samples := 0
	pointer, record := parseTimeSecurityStateBytes(t, f.store)
	parser.Now = func() time.Time {
		// Time is now sampled under the writer lock. The previously failing
		// candidate-to-current interleaving must be impossible at this point.
		samples++
		if samples == 1 {
			_, commitErr = writer.Accept(candidate)
		}
		return t0.Add(2 * time.Hour)
	}
	if _, _, _, _, err := parser.Parse(candidate); err == nil {
		t.Fatal("candidate that became current parsed as valid after expiry")
	}
	if samples == 0 || !errors.Is(commitErr, busyCause) {
		t.Fatalf("time sample did not exclude the concurrent writer: samples=%d error=%v", samples, commitErr)
	}
	requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
	requireParseTimeSecurityCommittedExpiryDurable(t, f, t0, candidate)
}

func parseTimeSecurityBusyCause(t *testing.T, s Store) error {
	t.Helper()
	unlock, err := s.Lock("protocol-write.lock")
	if err != nil {
		t.Fatal(err)
	}
	_, busyErr := s.Lock("protocol-write.lock")
	unlock()
	if busyErr == nil || errors.Unwrap(busyErr) == nil {
		t.Fatal("test could not obtain an OS writer-busy reference error")
	}
	return errors.Unwrap(busyErr)
}

func requireParseTimeSecurityCommittedExpiryDurable(t *testing.T, f *timeSecurityFixture, t0 time.Time, candidate []byte) {
	t.Helper()
	f.wall = t0
	if _, _, _, _, err := f.store.Parse(candidate); err == nil {
		t.Fatal("expired unaccepted candidate became parseable after clock rollback")
	}
	if _, err := f.store.Accept(candidate); err == nil {
		t.Fatal("expired unaccepted candidate became accepted after clock rollback")
	}
	// Recovery uses a different signed sequence; rejecting an unaccepted
	// candidate must not let that same digest revive or poison future data.
	recovery := timeSecurityEnvelope(t, f.priv, 10, t0.Add(time.Hour), false)
	if _, err := f.store.Accept(recovery); err != nil {
		t.Fatalf("newer recovery candidate could not commit: %v", err)
	}
	f.wall = t0.Add(2 * time.Hour)
	if _, _, _, _, err := f.store.Parse(recovery); err == nil {
		t.Fatal("actually committed expired snapshot parsed as valid")
	}
	f.wall = t0.Add(30 * time.Minute)
	requireTimeSecurityRejected(t, f.store)
	if _, err := f.store.Accept(recovery); err == nil {
		t.Fatal("same-sequence replay erased Parse expiry quarantine")
	}
	if out, err := timeSecurityChildCommand(t, f.store, f.wall, "reject").CombinedOutput(); err != nil {
		t.Fatalf("committed Parse expiry was lost after restart: %v\n%s", err, out)
	}
}

func parseTimeSecurityStateBytes(t *testing.T, s Store) ([]byte, []byte) {
	t.Helper()
	st, err := s.State()
	if err != nil {
		t.Fatal(err)
	}
	pointer, err := os.ReadFile(s.StatePath())
	if err != nil {
		t.Fatal(err)
	}
	record, err := os.ReadFile(s.timeRecordPath(st))
	if err != nil {
		t.Fatal(err)
	}
	return pointer, record
}

func requireParseTimeSecurityUnchanged(t *testing.T, s Store, pointer, record []byte) {
	t.Helper()
	currentPointer, currentRecord := parseTimeSecurityStateBytes(t, s)
	if !bytes.Equal(pointer, currentPointer) || !bytes.Equal(record, currentRecord) {
		t.Fatal("unaccepted candidate changed the committed pointer or time record")
	}
}

func TestTimeSecurityParsedCurrentInterruptedObservationPersistsAndRecovers(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	bundle := f.accept(t, 8, t0.Add(time.Hour), true)
	f.store.BeforeTimeCommit = func() error { return os.ErrInvalid }
	if _, _, _, _, err := f.store.Parse(bundle); err == nil {
		t.Fatal("interrupted Parse time observation succeeded")
	}
	f.store.BeforeTimeCommit = nil
	f.wall = t0.Add(30 * time.Minute)
	if out, err := timeSecurityChildCommand(t, f.store, f.wall, "reject").CombinedOutput(); err != nil {
		t.Fatalf("Parse checking record did not survive restart: %v\n%s", err, out)
	}
	if _, _, _, _, err := f.store.Parse(bundle); err == nil {
		t.Fatal("same-sequence Parse cleared interrupted observation")
	}
	f.accept(t, 9, t0.Add(24*time.Hour), false)
	requireTimeSecuritySequence(t, f.store, 9)
	if res := f.store.Resolve("0.3.30"); !res.Revoked {
		t.Fatalf("Parse recovery erased cumulative revocation: %+v", res)
	}
	if out, err := timeSecurityChildCommand(t, f.store, f.wall, "allow").CombinedOutput(); err != nil {
		t.Fatalf("Parse recovery did not survive restart: %v\n%s", err, out)
	}
}

func TestTimeSecurityUnacceptedParseDoesNotSampleTimeWithWriterLocked(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	current := f.accept(t, 8, t0.Add(time.Hour), false)
	pointer, record := parseTimeSecurityStateBytes(t, f.store)
	busyCause := parseTimeSecurityBusyCause(t, f.store)
	unlock, err := f.store.Lock("protocol-write.lock")
	if err != nil {
		t.Fatal(err)
	}
	parser := f.store
	samples := 0
	parser.Now = func() time.Time { samples++; return t0.Add(2 * time.Hour) }
	candidates := [][]byte{
		timeSecurityEnvelope(t, f.priv, 9, t0.Add(24*time.Hour), false),
		timeSecurityEnvelope(t, f.priv, 8, t0.Add(2*time.Hour), false),
		timeSecurityEnvelope(t, f.priv, 7, t0.Add(24*time.Hour), false),
	}
	expired := timeSecurityEnvelope(t, f.priv, 99, t0.Add(-time.Hour), false)
	for _, candidate := range append(append([][]byte{}, candidates...), expired, current) {
		_, _, _, _, parseErr := parser.Parse(candidate)
		if !errors.Is(parseErr, busyCause) {
			unlock()
			t.Fatalf("locked Parse did not report OS writer busy: %v", parseErr)
		}
	}
	unlock()
	if samples != 0 {
		t.Fatalf("locked Parse sampled wall time %d times", samples)
	}
	requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
	for _, candidate := range candidates {
		if _, _, _, _, err := f.store.Parse(candidate); err != nil {
			t.Fatalf("unlocked valid candidate Parse failed: %v", err)
		}
	}
	if _, _, _, _, err := f.store.Parse(expired); err == nil {
		t.Fatal("unlocked expired candidate parsed as usable")
	}
	requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
	if _, _, _, _, err := f.store.Parse(current); err != nil {
		t.Fatalf("unlocked current snapshot Parse failed: %v", err)
	}
}

func TestTimeSecurityDelayedCurrentMirrorCannotPoisonNewCommittedSnapshot(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	old := f.accept(t, 8, t0.Add(time.Hour), true)
	f.wall = t0.Add(2 * time.Hour)
	entered, proceed := make(chan struct{}), make(chan struct{})
	delayed := f.store
	calls := 0
	delayed.Validate = func([]byte) error {
		calls++
		if calls == 1 {
			close(entered)
			<-proceed
		}
		return nil
	}
	done := make(chan error, 1)
	go func() { _, _, _, _, err := delayed.Parse(old); done <- err }()
	<-entered
	f.accept(t, 9, t0.Add(24*time.Hour), false)
	pointer, record := parseTimeSecurityStateBytes(t, f.store)
	close(proceed)
	if err := <-done; err == nil {
		t.Fatal("delayed expired mirror was considered usable")
	}
	requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
	requireTimeSecuritySequence(t, f.store, 9)
	if res := f.store.Resolve("0.3.30"); !res.Revoked {
		t.Fatalf("delayed mirror erased revocation: %+v", res)
	}
}

func TestTimeSecurityMirrorCandidatesDuringHigherSequenceCommit(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	old := f.accept(t, 8, t0.Add(time.Hour), false)
	f.wall = t0.Add(2 * time.Hour)
	entered, proceed := make(chan struct{}), make(chan struct{})
	writer := f.store
	writer.BeforeCommit = func() error { close(entered); <-proceed; return nil }
	newer := timeSecurityEnvelope(t, f.priv, 9, t0.Add(24*time.Hour), false)
	newest := timeSecurityEnvelope(t, f.priv, 10, t0.Add(48*time.Hour), false)
	done := make(chan error, 1)
	go func() { _, err := writer.Accept(newer); done <- err }()
	<-entered
	pointer, record := parseTimeSecurityStateBytes(t, f.store)
	_, _, _, _, oldErr := f.store.Parse(old)
	_, _, _, _, newErr := f.store.Parse(newest)
	unchangedPointer, unchangedRecord := parseTimeSecurityStateBytes(t, f.store)
	close(proceed)
	commitErr := <-done
	if oldErr == nil {
		t.Fatal("current Parse bypassed higher-sequence writer")
	}
	if newErr == nil {
		t.Fatal("newer candidate sampled time while higher-sequence writer held lock")
	}
	if !bytes.Equal(pointer, unchangedPointer) || !bytes.Equal(record, unchangedRecord) {
		t.Fatal("concurrent mirror Parse changed snapshot during writer commit")
	}
	if commitErr != nil {
		t.Fatalf("higher-sequence writer failed: %v", commitErr)
	}
	requireTimeSecuritySequence(t, f.store, 9)
	if _, _, _, _, err := f.store.Parse(newest); err != nil {
		t.Fatalf("newer candidate could not parse after writer committed: %v", err)
	}
	if _, err := f.store.Accept(newest); err != nil {
		t.Fatalf("parsed newer candidate could not subsequently commit: %v", err)
	}
	requireTimeSecuritySequence(t, f.store, 10)
}

func TestTimeSecurityParseExpiryAndRecoverySerializeUnderWriterLock(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	old := f.accept(t, 8, t0.Add(time.Hour), true)
	f.wall = t0.Add(2 * time.Hour)
	entered, proceed := make(chan struct{}), make(chan struct{})
	observer := f.store
	observer.BeforeTimeCommit = func() error { close(entered); <-proceed; return nil }
	done := make(chan error, 1)
	go func() { _, _, _, _, err := observer.Parse(old); done <- err }()
	<-entered
	newer := timeSecurityEnvelope(t, f.priv, 9, t0.Add(24*time.Hour), false)
	_, acceptErr := f.store.Accept(newer)
	_, _, _, _, parseErr := f.store.Parse(newer)
	close(proceed)
	expiryErr := <-done
	if acceptErr == nil {
		t.Fatal("recovery Accept bypassed current Parse observation lock")
	}
	if parseErr == nil {
		t.Fatal("higher-sequence candidate sampled time during locked observation")
	}
	if expiryErr == nil {
		t.Fatal("expired current Parse observation succeeded")
	}
	f.wall = t0.Add(30 * time.Minute)
	requireTimeSecurityRejected(t, f.store)
	if _, _, _, _, err := f.store.Parse(newer); err != nil {
		t.Fatalf("higher-sequence candidate could not parse after observation: %v", err)
	}
	if _, err := f.store.Accept(newer); err != nil {
		t.Fatalf("higher signed sequence could not recover Parse expiry quarantine: %v", err)
	}
	requireTimeSecuritySequence(t, f.store, 9)
	if res := f.store.Resolve("0.3.30"); !res.Revoked {
		t.Fatalf("concurrent recovery erased revocation: %+v", res)
	}
}

func TestTimeSecurityDelayedParseReauthenticatesCommittedKeyRevocation(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old := timeSecurityEnvelope(t, f.priv, 8, t0.Add(24*time.Hour), false, func(m map[string]any) {
		m["signing_keys"] = []SigningKey{{ID: "independent-test-key", PublicKey: base64.StdEncoding.EncodeToString(pub), MinSequence: 9}}
	})
	if _, err := f.store.Accept(old); err != nil {
		t.Fatal(err)
	}
	newer := timeSecurityEnvelope(t, f.priv, 9, t0.Add(48*time.Hour), false, func(m map[string]any) { m["revoked_keys"] = []string{KeyID} })
	var e Envelope
	if err := json.Unmarshal(newer, &e); err != nil {
		t.Fatal(err)
	}
	e.KeyID = "independent-test-key"
	message, _, err := SigningBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	e.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, message))
	newer, err = json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	entered, proceed := make(chan struct{}), make(chan struct{})
	delayed := f.store
	calls := 0
	delayed.Validate = func([]byte) error {
		calls++
		if calls == 1 {
			close(entered)
			<-proceed
		}
		return nil
	}
	done := make(chan error, 1)
	go func() { _, _, _, _, err := delayed.Parse(old); done <- err }()
	<-entered
	if _, err := f.store.Accept(newer); err != nil {
		close(proceed)
		<-done
		t.Fatalf("new key could not commit root revocation: %v", err)
	}
	pointer, record := parseTimeSecurityStateBytes(t, f.store)
	close(proceed)
	if err := <-done; err == nil {
		t.Fatal("delayed Parse ignored newly committed signing-key revocation")
	}
	requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
	requireTimeSecuritySequence(t, f.store, 9)
}

func TestTimeSecurityReencodedCurrentEnvelopeStillPersistsExpiry(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	bundle := f.accept(t, 8, t0.Add(time.Hour), false)
	var indented bytes.Buffer
	if err := json.Indent(&indented, bundle, "", "  "); err != nil {
		t.Fatal(err)
	}
	f.wall = t0.Add(2 * time.Hour)
	if _, _, _, _, err := f.store.Parse(indented.Bytes()); err == nil {
		t.Fatal("reencoded expired current envelope parsed as valid")
	}
	f.wall = t0.Add(30 * time.Minute)
	if out, err := timeSecurityChildCommand(t, f.store, f.wall, "reject").CombinedOutput(); err != nil {
		t.Fatalf("payload-digest identity did not persist expiry: %v\n%s", err, out)
	}
}

func TestTimeSecurityInvalidSignatureCannotObserveCurrentExpiry(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	bundle := f.accept(t, 8, t0.Add(time.Hour), false)
	pointer, record := parseTimeSecurityStateBytes(t, f.store)
	var e Envelope
	if err := json.Unmarshal(bundle, &e); err != nil {
		t.Fatal(err)
	}
	e.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	tampered, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	f.wall = t0.Add(2 * time.Hour)
	if _, _, _, _, err := f.store.Parse(tampered); err == nil {
		t.Fatal("invalid signature parsed as valid")
	}
	requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
	f.wall = t0.Add(30 * time.Minute)
	requireTimeSecuritySequence(t, f.store, 8)
}

func TestTimeSecurityCandidateExpirySampleSurvivesRollbackBeforeLockedRecheck(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	f.accept(t, 8, t0.Add(24*time.Hour), false)
	candidate := timeSecurityEnvelope(t, f.priv, 9, t0.Add(time.Hour), false)
	writer := f.store
	parser := f.store
	busyCause := parseTimeSecurityBusyCause(t, f.store)
	pointer, record := parseTimeSecurityStateBytes(t, f.store)
	first := true
	var commitErr error
	parser.Now = func() time.Time {
		if first {
			first = false
			_, commitErr = writer.Accept(candidate)
			return t0.Add(2 * time.Hour)
		}
		// A clock correction between candidate validation and the locked
		// current-snapshot recheck must not erase the authenticated expiry.
		return t0.Add(30 * time.Minute)
	}
	if _, _, _, _, err := parser.Parse(candidate); err == nil {
		t.Fatal("locked recheck erased the earlier expiry observation")
	}
	if first || !errors.Is(commitErr, busyCause) {
		t.Fatalf("candidate could commit across locked expiry sample: first=%v error=%v", first, commitErr)
	}
	requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
	requireParseTimeSecurityCommittedExpiryDurable(t, f, t0, candidate)
}

func TestTimeSecurityCandidateExpiryFloorCannotPoisonAnotherSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name     string
		sequence uint64
	}{{"same_sequence_different_digest", 9}, {"newer_sequence", 10}} {
		t.Run(tc.name, func(t *testing.T) {
			committedSequence := tc.sequence
			f := newTimeSecurityFixture(t)
			t0 := f.wall
			f.accept(t, 8, t0.Add(24*time.Hour), true)
			candidate := timeSecurityEnvelope(t, f.priv, 9, t0.Add(time.Hour), false)
			// Sequence 9 has different signed content; sequence 10 is newer.
			// Neither is the exact identity whose expiry Parse observed.
			committedBundle := timeSecurityEnvelope(t, f.priv, committedSequence, t0.Add(48*time.Hour), false)
			writer, parser := f.store, f.store
			busyCause := parseTimeSecurityBusyCause(t, f.store)
			first := true
			pointer, record := parseTimeSecurityStateBytes(t, writer)
			var commitErr error
			parser.Now = func() time.Time {
				if first {
					first = false
					_, commitErr = writer.Accept(committedBundle)
					return time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
				}
				return t0.Add(30 * time.Minute)
			}
			if _, _, _, _, err := parser.Parse(candidate); err == nil {
				t.Fatal("expired unaccepted candidate parsed as usable")
			}
			if first || !errors.Is(commitErr, busyCause) {
				t.Fatalf("distinct snapshot committed across locked expiry sample: first=%v error=%v", first, commitErr)
			}
			requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
			if _, err := writer.Accept(committedBundle); err != nil {
				t.Fatalf("distinct snapshot could not commit after Parse: %v", err)
			}
			f.wall = t0.Add(30 * time.Minute)
			requireTimeSecuritySequence(t, f.store, committedSequence)
			if res := f.store.Resolve("0.3.30"); !res.Revoked {
				t.Fatalf("candidate expiry floor erased cumulative revocation: %+v", res)
			}
		})
	}
}

func TestTimeSecurityCandidateExpiryCannotDisappearWhenWriterBusy(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	f.accept(t, 8, t0.Add(24*time.Hour), false)
	candidate := timeSecurityEnvelope(t, f.priv, 9, t0.Add(time.Hour), false)
	writer, parser := f.store, f.store
	busyCause := parseTimeSecurityBusyCause(t, f.store)
	pointer, record := parseTimeSecurityStateBytes(t, f.store)
	first := true
	var unlock func()
	var commitErr, lockErr error
	parser.Now = func() time.Time {
		if first {
			first = false
			_, commitErr = writer.Accept(candidate)
			unlock, lockErr = writer.Lock("protocol-write.lock")
		}
		return t0.Add(2 * time.Hour)
	}
	_, _, _, _, parseErr := parser.Parse(candidate)
	if unlock != nil {
		unlock()
	}
	if parseErr == nil {
		t.Fatal("busy Parse unexpectedly returned an expired snapshot as usable")
	}
	if first || !errors.Is(commitErr, busyCause) || !errors.Is(lockErr, busyCause) {
		t.Fatalf("writer could cross locked expiry observation: first=%v commit=%v lock=%v", first, commitErr, lockErr)
	}
	requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
	requireParseTimeSecurityCommittedExpiryDurable(t, f, t0, candidate)
}

func TestTimeSecurityParallelMirrorsParseAndChooseNewerSequence(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	f.accept(t, 8, t0.Add(24*time.Hour), true)
	mirrors := [][]byte{
		timeSecurityEnvelope(t, f.priv, 9, t0.Add(24*time.Hour), false),
		timeSecurityEnvelope(t, f.priv, 10, t0.Add(48*time.Hour), false),
	}
	entered, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	secondAuthenticated := make(chan struct{})
	var authenticatedOnce sync.Once
	parser := f.store
	parser.Validate = func(raw []byte) error {
		var m Manifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return err
		}
		if m.Sequence == 10 {
			authenticatedOnce.Do(func() { close(secondAuthenticated) })
		}
		return nil
	}
	parser.Now = func() time.Time {
		once.Do(func() { close(entered); <-proceed })
		return t0
	}
	type answer struct {
		sequence uint64
		bundle   []byte
		err      error
	}
	answers := make(chan answer, len(mirrors))
	go func() {
		_, _, m, _, err := parser.Parse(mirrors[0])
		result := answer{bundle: mirrors[0], err: err}
		if m != nil {
			result.sequence = m.Sequence
		}
		answers <- result
	}()
	<-entered
	go func() {
		_, _, m, _, err := parser.Parse(mirrors[1])
		result := answer{bundle: mirrors[1], err: err}
		if m != nil {
			result.sequence = m.Sequence
		}
		answers <- result
	}()
	// The first mirror holds the lock briefly; the second must use Parse's
	// bounded retry and still return normally after the first completes.
	<-secondAuthenticated
	select {
	case early := <-answers:
		close(proceed)
		t.Fatalf("parallel Parse completed before held writer lock was released: %v", early.err)
	case <-time.After(30 * time.Millisecond):
	}
	close(proceed)
	var best answer
	for range mirrors {
		result := <-answers
		if result.err != nil {
			t.Fatalf("parallel mirror Parse failed: %v", result.err)
		}
		if result.sequence > best.sequence {
			best = result
		}
	}
	if best.sequence != 10 {
		t.Fatalf("selected sequence %d instead of newer 10", best.sequence)
	}
	if _, err := f.store.Accept(best.bundle); err != nil {
		t.Fatal(err)
	}
	requireTimeSecuritySequence(t, f.store, 10)
	if res := f.store.Resolve("0.3.30"); !res.Revoked {
		t.Fatalf("parallel mirror selection erased cumulative revocation: %+v", res)
	}
}

func TestTimeSecurityUnacceptedExpiredCandidateCannotReviveAfterRollback(t *testing.T) {
	for _, operation := range []string{"parse", "accept", "restart_parse_accept"} {
		t.Run(operation, func(t *testing.T) {
			f := newTimeSecurityFixture(t)
			t0 := f.wall
			f.accept(t, 8, t0.Add(24*time.Hour), true)
			candidate := timeSecurityEnvelope(t, f.priv, 9, t0.Add(time.Hour), false)
			pointer, record := parseTimeSecurityStateBytes(t, f.store)
			f.wall = t0.Add(2 * time.Hour)
			if _, _, _, _, err := f.store.Parse(candidate); err == nil {
				t.Fatal("expired authenticated candidate parsed as usable")
			}
			requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
			f.wall = t0.Add(30 * time.Minute)
			switch operation {
			case "parse":
				if _, _, _, _, err := f.store.Parse(candidate); err == nil {
					t.Fatal("previously expired unaccepted candidate revived in Parse after rollback")
				}
			case "accept":
				if _, err := f.store.Accept(candidate); err == nil {
					t.Fatal("previously expired unaccepted candidate revived in Accept after rollback")
				}
			case "restart_parse_accept":
				candidatePath := filepath.Join(t.TempDir(), "generated-candidate.bundle")
				if err := os.WriteFile(candidatePath, candidate, 0600); err != nil {
					t.Fatal(err)
				}
				exe, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(exe, "-test.run=^TestTimeSecurityRejectedCandidateChild$", "-test.v")
				cmd.Env = append(os.Environ(), "CCD_TIME_CANDIDATE_DIR="+f.store.Dir,
					"CCD_TIME_CANDIDATE_PUBLIC_KEY="+f.store.RootKey,
					"CCD_TIME_CANDIDATE_WALL="+f.wall.Format(time.RFC3339),
					"CCD_TIME_CANDIDATE_BUNDLE="+candidatePath)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("expired unaccepted candidate revived after process restart: %v\n%s", err, out)
				}
			}
			requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
			requireTimeSecuritySequence(t, f.store, 8)
			f.accept(t, 10, t0.Add(48*time.Hour), false)
			requireTimeSecuritySequence(t, f.store, 10)
			if res := f.store.Resolve("0.3.30"); !res.Revoked {
				t.Fatalf("candidate quarantine recovery erased revocation: %+v", res)
			}
		})
	}
}

func TestTimeSecurityRejectedCandidateChild(t *testing.T) {
	dir := os.Getenv("CCD_TIME_CANDIDATE_DIR")
	if dir == "" {
		return
	}
	wall, err := time.Parse(time.RFC3339, os.Getenv("CCD_TIME_CANDIDATE_WALL"))
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := os.ReadFile(os.Getenv("CCD_TIME_CANDIDATE_BUNDLE"))
	if err != nil {
		t.Fatal(err)
	}
	s := Store{Dir: dir, RootKey: os.Getenv("CCD_TIME_CANDIDATE_PUBLIC_KEY"), Now: func() time.Time { return wall }}
	if _, _, _, _, err := s.Parse(candidate); err == nil {
		t.Error("expired candidate became parseable in a fresh process")
	}
	if _, err := s.Accept(candidate); err == nil {
		t.Error("expired candidate became accepted in a fresh process")
	}
}

func TestTimeSecuritySlowCommitCandidateExpiryCannotRevive(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	mono := time.Duration(0)
	f.store.Monotonic = func() time.Duration { return mono }
	f.accept(t, 8, t0.Add(24*time.Hour), true)
	pointer, record := parseTimeSecurityStateBytes(t, f.store)
	candidate := timeSecurityEnvelope(t, f.priv, 9, t0.Add(time.Hour), false)
	f.store.BeforeCommit = func() error { mono = 2 * time.Hour; return nil }
	if _, err := f.store.Accept(candidate); err == nil {
		t.Fatal("slow commit accepted a candidate past its monotonic expiry")
	}
	f.store.BeforeCommit = nil
	requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
	f.wall = t0.Add(30 * time.Minute)
	if _, _, _, _, err := f.store.Parse(candidate); err == nil {
		t.Fatal("slow-commit expired candidate revived in Parse after rollback")
	}
	if _, err := f.store.Accept(candidate); err == nil {
		t.Fatal("slow-commit expired candidate revived in Accept after rollback")
	}
	requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
	f.accept(t, 10, t0.Add(48*time.Hour), false)
	requireTimeSecuritySequence(t, f.store, 10)
	if res := f.store.Resolve("0.3.30"); !res.Revoked {
		t.Fatalf("slow-commit recovery erased cumulative revocation: %+v", res)
	}
}

func TestTimeSecurityCandidateMonotonicElapsedExpiresFrozenWallClock(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	mono := time.Duration(0)
	f.store.Monotonic = func() time.Duration { return mono }
	f.accept(t, 8, t0.Add(24*time.Hour), true)
	candidate := timeSecurityEnvelope(t, f.priv, 9, t0.Add(time.Hour), false)
	if _, _, _, _, err := f.store.Parse(candidate); err != nil {
		t.Fatalf("initial valid candidate Parse failed: %v", err)
	}
	mono = 61 * time.Minute
	if _, err := f.store.Accept(candidate); err == nil {
		t.Fatal("candidate accepted after observed monotonic expiry with frozen wall")
	}
	if _, _, _, _, err := f.store.Parse(candidate); err == nil {
		t.Fatal("monotonically expired candidate revived in Parse")
	}
	st, err := f.store.State()
	if err != nil || st.MaxSequence != 8 {
		t.Fatalf("expired candidate changed high-water state: %d %v", st.MaxSequence, err)
	}
	f.accept(t, 10, t0.Add(48*time.Hour), false)
	requireTimeSecuritySequence(t, f.store, 10)
	if res := f.store.Resolve("0.3.30"); !res.Revoked {
		t.Fatalf("monotonic recovery erased revocation: %+v", res)
	}
}

func TestTimeSecurityInterruptedCandidateObservationCannotRevive(t *testing.T) {
	f := newTimeSecurityFixture(t)
	t0 := f.wall
	f.accept(t, 8, t0.Add(24*time.Hour), true)
	pointer, record := parseTimeSecurityStateBytes(t, f.store)
	candidate := timeSecurityEnvelope(t, f.priv, 9, t0.Add(time.Hour), false)
	interrupted := f.store
	const crash = "isolated candidate observation interruption"
	interrupted.Now = func() time.Time { panic(crash) }
	var caught any
	func() {
		defer func() { caught = recover() }()
		_, _, _, _, _ = interrupted.Parse(candidate)
	}()
	if caught != crash {
		t.Fatalf("candidate observation did not reach fault point: %v", caught)
	}
	requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
	f.wall = t0.Add(30 * time.Minute)
	if _, _, _, _, err := f.store.Parse(candidate); err == nil {
		t.Fatal("interrupted candidate observation revived in Parse")
	}
	if _, err := f.store.Accept(candidate); err == nil {
		t.Fatal("interrupted candidate observation revived in Accept")
	}
	candidatePath := filepath.Join(t.TempDir(), "generated-candidate.bundle")
	if err := os.WriteFile(candidatePath, candidate, 0600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestTimeSecurityRejectedCandidateChild$", "-test.v")
	cmd.Env = append(os.Environ(), "CCD_TIME_CANDIDATE_DIR="+f.store.Dir,
		"CCD_TIME_CANDIDATE_PUBLIC_KEY="+f.store.RootKey,
		"CCD_TIME_CANDIDATE_WALL="+f.wall.Format(time.RFC3339),
		"CCD_TIME_CANDIDATE_BUNDLE="+candidatePath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("interrupted candidate was reusable in fresh process: %v\n%s", err, out)
	}
	f.accept(t, 10, t0.Add(48*time.Hour), false)
	requireTimeSecuritySequence(t, f.store, 10)
	if res := f.store.Resolve("0.3.30"); !res.Revoked {
		t.Fatalf("interrupted-candidate recovery erased revocation: %+v", res)
	}
}

func TestTimeSecurityDamagedCandidateRecordFailsClosedWithoutPoisoningCurrent(t *testing.T) {
	cases := []string{"corrupt_json", "trailing_json", "oversized", "unknown_field", "missing_schema", "missing_sequence", "missing_digest", "missing_last_wall", "zero_last_wall", "missing_status", "wrong_sequence", "wrong_digest", "unknown_status"}
	for _, damage := range cases {
		t.Run(damage, func(t *testing.T) {
			f := newTimeSecurityFixture(t)
			t0 := f.wall
			f.accept(t, 8, t0.Add(24*time.Hour), true)
			candidate := timeSecurityEnvelope(t, f.priv, 9, t0.Add(time.Hour), false)
			if _, _, _, _, err := f.store.Parse(candidate); err != nil {
				t.Fatal(err)
			}
			_, _, _, digest, err := f.store.parseEnvelope(candidate, TrustState{})
			if err != nil {
				t.Fatal(err)
			}
			path := f.store.candidateTimePath(9, digest)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var value map[string]any
			if err := json.Unmarshal(data, &value); err != nil {
				t.Fatal(err)
			}
			switch damage {
			case "corrupt_json":
				data = []byte("{invalid")
			case "trailing_json":
				data = append(data, []byte(" {}")...)
			case "oversized":
				data = bytes.Repeat([]byte(" "), 65<<10)
			default:
				switch damage {
				case "unknown_field":
					value["unrecognized"] = true
				case "missing_schema":
					delete(value, "schema_version")
				case "missing_sequence":
					delete(value, "sequence")
				case "missing_digest":
					delete(value, "manifest_digest")
				case "missing_last_wall":
					delete(value, "last_wall")
				case "zero_last_wall":
					value["last_wall"] = "0001-01-01T00:00:00Z"
				case "missing_status":
					delete(value, "status")
				case "wrong_sequence":
					value["sequence"] = 10
				case "wrong_digest":
					value["manifest_digest"] = digestBytes([]byte("another candidate"))
				case "unknown_status":
					value["status"] = "unknown"
				}
				data, err = json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			pointer, record := parseTimeSecurityStateBytes(t, f.store)
			if _, _, _, _, err := f.store.Parse(candidate); err == nil {
				t.Fatal("damaged candidate record was silently rebuilt by Parse")
			}
			if _, err := f.store.Accept(candidate); err == nil {
				t.Fatal("damaged candidate record was silently rebuilt by Accept")
			}
			requireParseTimeSecurityUnchanged(t, f.store, pointer, record)
			requireTimeSecuritySequence(t, f.store, 8)
			f.accept(t, 10, t0.Add(48*time.Hour), false)
			requireTimeSecuritySequence(t, f.store, 10)
			if res := f.store.Resolve("0.3.30"); !res.Revoked {
				t.Fatalf("damaged candidate recovery erased revocation: %+v", res)
			}
		})
	}
}
