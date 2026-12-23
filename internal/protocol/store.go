package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	Purpose         = "ccd.compatibility.manifest.v1"
	KeyID           = "release-v1"
	PublicKeyB64    = "hIj+g9w4TuJpBYaDdPmxNWw/hfs46uJOq4KnokB24u4="
	StateName       = "protocol-trust-state.json"
	RefreshInterval = 24 * time.Hour
)

type Envelope struct {
	Purpose       string `json:"purpose"`
	KeyID         string `json:"key_id"`
	SchemaVersion int    `json:"schema_version"`
	Sequence      uint64 `json:"sequence"`
	Payload       string `json:"payload"`
	Signature     string `json:"signature"`
}

// TrustState is an atomic high-water mark AND pointer to an immutable signed
// envelope. Revocations are cumulative, including across key rotation.
type TrustState struct {
	SchemaVersion  int                   `json:"schema_version"`
	MaxSequence    uint64                `json:"max_sequence"`
	ManifestDigest string                `json:"manifest_digest"`
	Revoked        map[string]string     `json:"revoked"`
	AcceptedAt     string                `json:"accepted_at"`
	TimePolicy     int                   `json:"time_policy,omitempty"`
	CacheFormat    string                `json:"cache_format,omitempty"`
	Keys           map[string]SigningKey `json:"keys,omitempty"`
	RevokedKeys    map[string]bool       `json:"revoked_keys,omitempty"`
}

// SigningKey delegation is signed by a currently trusted key. New keys apply
// only at a later sequence, never retroactively to the delegating envelope.
type SigningKey struct {
	ID          string `json:"id"`
	PublicKey   string `json:"public_key"`
	MinSequence uint64 `json:"min_sequence"`
}

type Store struct {
	Dir     string
	RootKey string
	Now     func() time.Time
	// Monotonic is process-local elapsed time. It is never serialized or
	// treated as an authenticated wall clock. Nil uses Go's monotonic clock.
	Monotonic func() time.Duration
	// Validate may add installation-metadata checks, never skip shared checks.
	Validate func([]byte) error
	// BeforeCommit is used only by fault-injection tests.
	BeforeCommit func() error
	// BeforeTimeCommit injects a crash after a durable checking record.
	BeforeTimeCommit func() error
}

func (s Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}
func (s Store) rootKey() string {
	if s.RootKey != "" {
		return s.RootKey
	}
	return PublicKeyB64
}
func digestBytes(b []byte) string { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }
func validDigest(v string) bool   { b, e := hex.DecodeString(v); return e == nil && len(b) == 32 }
func (s Store) StatePath() string { return filepath.Join(s.Dir, StateName) }
func (s Store) BundlePath(st TrustState) string {
	return filepath.Join(s.Dir, "protocol-cache", fmt.Sprintf("%d-%s.bundle", st.MaxSequence, st.ManifestDigest))
}

func (s Store) State() (TrustState, error) {
	st := TrustState{Revoked: map[string]string{}, Keys: map[string]SigningKey{}, RevokedKeys: map[string]bool{}}
	b, err := os.ReadFile(s.StatePath())
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err = json.Unmarshal(b, &st); err != nil {
		return st, err
	}
	if st.SchemaVersion != 1 || st.MaxSequence == 0 || !validDigest(st.ManifestDigest) || st.Revoked == nil {
		return st, errors.New("invalid protocol anti-rollback state")
	}
	if _, err = time.Parse(time.RFC3339, st.AcceptedAt); err != nil {
		return st, err
	}
	if st.TimePolicy != 1 || (st.CacheFormat != "" && st.CacheFormat != legacyCacheFormat) {
		return st, errors.New("unsupported protocol time policy or cache format")
	}
	for v, reason := range st.Revoked {
		if !validVersion(v) || strings.TrimSpace(reason) == "" {
			return st, errors.New("invalid persisted revocation")
		}
	}
	for id, k := range st.Keys {
		if id != k.ID || !validKey(k) {
			return st, errors.New("invalid persisted signing key")
		}
	}
	return st, nil
}

func validKey(k SigningKey) bool {
	b, e := base64.StdEncoding.DecodeString(k.PublicKey)
	return k.ID != "" && k.ID != KeyID && !strings.ContainsAny(k.ID, "\n\r") && e == nil && len(b) == ed25519.PublicKeySize && k.MinSequence > 0
}

func SigningBytes(e Envelope) ([]byte, []byte, error) {
	payload, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		return nil, nil, err
	}
	return []byte(fmt.Sprintf("%s\n%s\n%d\n%d\n%s", e.Purpose, e.KeyID, e.SchemaVersion, e.Sequence, digestBytes(payload))), payload, nil
}

func (s Store) Parse(data []byte) (*Envelope, []byte, *Manifest, string, error) {
	st, err := s.State()
	if err != nil {
		return nil, nil, nil, "", err
	}
	e, raw, m, digest, err := s.parseEnvelope(data, st)
	if err != nil {
		return e, raw, m, digest, err
	}
	// Refresh parses mirrors before Accept. Observing the committed
	// snapshot here must persist expiry just like Load, even if refresh
	// rejects it and never calls Accept. Acquire the lock before any expiry
	// time sample: a candidate may become current concurrently, and a busy
	// lock must not discard an expiry observed outside the transaction.
	// Brief bounded retries use Go's monotonic deadline to serialize the
	// two concurrent mirror parsers; that deadline never authorizes data.
	deadline := time.Now().Add(250 * time.Millisecond)
	unlock, lockErr := s.Lock("protocol-write.lock")
	for lockErr != nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
		unlock, lockErr = s.Lock("protocol-write.lock")
	}
	if lockErr != nil {
		return e, raw, m, digest, lockErr
	}
	defer unlock()
	st, err = s.State()
	if err != nil {
		return nil, nil, nil, "", err
	}
	// A different process may have committed new keys or revocations
	// since the read above. Authenticate again against that state.
	e, raw, m, digest, err = s.parseEnvelope(data, st)
	if err != nil {
		return e, raw, m, digest, err
	}
	if m.Sequence == st.MaxSequence && digest == st.ManifestDigest {
		err = s.checkTimeLocked(&st, m)
		return e, raw, m, digest, err
	}
	// Candidate observations are isolated by sequence/digest. They never
	// mutate the accepted snapshot or sequence; Accept rechecks them.
	_, _, err = s.checkCandidateTimeLocked(m, digest, nil)
	return e, raw, m, digest, err
}

// parseEnvelope authenticates candidates without changing the accepted time
// state. Only a committed snapshot can acquire an expiry/rollback tombstone.
func (s Store) parseEnvelope(data []byte, st TrustState) (*Envelope, []byte, *Manifest, string, error) {
	if len(data) > 2<<20 {
		return nil, nil, nil, "", errors.New("compatibility envelope exceeds size limit")
	}
	var e Envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, nil, nil, "", err
	}
	if e.Purpose != Purpose || e.SchemaVersion != 1 || e.Sequence == 0 {
		return nil, nil, nil, "", errors.New("unsupported compatibility purpose/schema/sequence")
	}
	if st.RevokedKeys[e.KeyID] {
		return nil, nil, nil, "", errors.New("compatibility signing key revoked")
	}
	key := s.rootKey()
	if e.KeyID != KeyID {
		k, ok := st.Keys[e.KeyID]
		if !ok || e.Sequence < k.MinSequence {
			return nil, nil, nil, "", errors.New("untrusted compatibility key id")
		}
		key = k.PublicKey
	}
	pub, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, nil, nil, "", errors.New("invalid compatibility public key")
	}
	message, payload, err := SigningBytes(e)
	if err != nil {
		return nil, nil, nil, "", err
	}
	sig, err := base64.StdEncoding.DecodeString(e.Signature)
	if err != nil || !ed25519.Verify(pub, message, sig) {
		return nil, nil, nil, "", errors.New("compatibility envelope signature mismatch")
	}
	m, err := parseManifestStructure(payload)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if m.SchemaVersion != e.SchemaVersion || m.Sequence != e.Sequence {
		return nil, nil, nil, "", errors.New("envelope metadata does not match payload")
	}
	if s.Validate != nil {
		if err = s.Validate(payload); err != nil {
			return nil, nil, nil, "", err
		}
	}
	return &e, payload, m, digestBytes(payload), nil
}

// Accept commits an immutable envelope before the atomic high-water pointer.
// A crash before commit leaves only an ignored orphan; after commit the entire
// envelope is durable. Readers always use the one referenced snapshot.
func (s Store) Accept(data []byte) ([]byte, error) {
	unlock, err := s.Lock("protocol-write.lock")
	if err != nil {
		return nil, err
	}
	defer unlock()
	st, err := s.State()
	if err != nil {
		return nil, err
	}
	_, raw, m, digest, err := s.parseEnvelope(data, st)
	if err != nil {
		return nil, err
	}
	return s.acceptLocked(st, data, raw, m, digest, "")
}

func (s Store) acceptLocked(st TrustState, data, raw []byte, m *Manifest, digest, format string) ([]byte, error) {
	var err error
	if m.Sequence < st.MaxSequence {
		return nil, errors.New("compatibility sequence rollback refused")
	}
	if m.Sequence == st.MaxSequence && st.ManifestDigest != digest {
		return nil, errors.New("conflicting content for the same compatibility sequence")
	}
	if m.Sequence == st.MaxSequence {
		// A replay never resets accepted_at, the time record, or a tombstone.
		if err := s.checkTimeLocked(&st, m); err != nil {
			return nil, err
		}
		return raw, nil
	}
	if st.TimePolicy == 1 {
		if _, err := s.readTimeRecord(st); err != nil {
			return nil, err
		}
	}
	// A higher signed sequence starts its own local observation epoch. It
	// does not inherit an accidental future wall-clock maximum, but it must
	// still pass every signature/sequence/revocation and current-expiry gate.
	accepted, acceptedMono, err := s.checkCandidateTimeLocked(m, digest, nil)
	if err != nil {
		return nil, err
	}
	if st.MaxSequence == 0 {
		builtin, _ := LoadEmbedded()
		if m.Sequence < builtin.Sequence {
			return nil, errors.New("compatibility sequence below bootstrap; rollback refused")
		}
		if m.Sequence == builtin.Sequence {
			var a, b any
			_ = json.Unmarshal(raw, &a)
			_ = json.Unmarshal(embeddedManifestJSON, &b)
			x, _ := json.Marshal(a)
			y, _ := json.Marshal(b)
			if !bytes.Equal(x, y) {
				return nil, errors.New("conflicting content for bootstrap sequence")
			}
		}
	}
	if st.Keys == nil {
		st.Keys = map[string]SigningKey{}
	}
	if st.RevokedKeys == nil {
		st.RevokedKeys = map[string]bool{}
	}
	for _, c := range m.Clients {
		if c.Revoked {
			st.Revoked[c.Version] = c.RevocationReason
		}
	}
	for _, k := range m.SigningKeys {
		if old, ok := st.Keys[k.ID]; ok && old != k {
			return nil, errors.New("conflicting delegated signing key")
		}
		st.Keys[k.ID] = k
	}
	for _, id := range m.RevokedKeys {
		st.RevokedKeys[id] = true
	}
	st.SchemaVersion = 1
	st.MaxSequence = m.Sequence
	st.ManifestDigest = digest
	st.AcceptedAt = accepted.Format(time.RFC3339Nano)
	st.TimePolicy = 1
	st.CacheFormat = format
	if err = atomicWrite(s.BundlePath(st), data); err != nil {
		return nil, err
	}
	if err = s.writeTimeRecord(newTimeRecord(st)); err != nil {
		return nil, err
	}
	if s.BeforeCommit != nil {
		if err = s.BeforeCommit(); err != nil {
			return nil, err
		}
	}
	// A slow commit must not grant a fresh lifetime. Sample wall and elapsed
	// time again before publishing the pointer; failed candidates leave only
	// ignored orphan files and cannot change the preceding trust snapshot.
	effective, _, err := s.checkCandidateTimeLocked(m, digest, &processObservation{wall: accepted, mono: acceptedMono})
	if err != nil {
		return nil, err
	}
	r := newTimeRecord(st)
	r.LastWall = effective.Format(time.RFC3339Nano)
	if err = s.writeTimeRecord(r); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	if err = atomicWrite(s.StatePath(), encoded); err != nil {
		return nil, err
	}
	s.rememberObservation(st, accepted, acceptedMono)
	return raw, nil
}

func (s Store) Load() ([]byte, string, error) {
	unlock, err := s.Lock("protocol-write.lock")
	if err != nil {
		return nil, "", err
	}
	defer unlock()
	return s.loadLocked()
}

func (s Store) loadLocked() ([]byte, string, error) {
	st, err := s.State()
	if err != nil {
		return nil, "", fmt.Errorf("protocol trust state unreadable: %w", err)
	}
	if st.MaxSequence == 0 {
		if _, err := ParseManifest(embeddedManifestJSON, s.now()); err != nil {
			return nil, "", err
		}
		return append([]byte(nil), embeddedManifestJSON...), "bootstrap", nil
	}
	data, err := os.ReadFile(s.BundlePath(st))
	if err != nil {
		return nil, "", fmt.Errorf("trusted protocol cache unavailable; refusing fallback: %w", err)
	}
	var raw []byte
	var m *Manifest
	var digest string
	if st.CacheFormat == legacyCacheFormat {
		raw, m, digest, err = s.parseLegacyCache(data)
	} else {
		_, raw, m, digest, err = s.parseEnvelope(data, st)
	}
	if err != nil {
		return nil, "", err
	}
	if m.Sequence != st.MaxSequence || digest != st.ManifestDigest {
		return nil, "", errors.New("cache differs from anti-rollback state")
	}
	if err = s.checkTimeLocked(&st, m); err != nil {
		return nil, "", err
	}
	return raw, "cache", nil
}

func (s Store) Resolve(version string) Resolution {
	unlock, err := s.Lock("protocol-write.lock")
	if err != nil {
		return Resolution{Version: version, Reason: err.Error()}
	}
	defer unlock()
	raw, _, err := s.loadLocked()
	if err != nil {
		return Resolution{Version: version, Reason: err.Error()}
	}
	st, err := s.State()
	if err != nil {
		return Resolution{Version: version, Reason: err.Error()}
	}
	if reason, ok := st.Revoked[version]; ok {
		return Resolution{Version: version, Known: true, Revoked: true, Reason: reason}
	}
	var m *Manifest
	if st.CacheFormat == legacyCacheFormat {
		m, err = parseLegacyManifest(raw)
	} else {
		m, err = parseManifestStructure(raw)
	}
	if err != nil {
		return Resolution{Version: version, Reason: err.Error()}
	}
	return NewProtocolResolver().Resolve(*m, version)
}

// Lock uses OS advisory locks, which are released by the OS after a crash.
// It is nonblocking so another CLI/GUI cannot stall startup.
func (s Store) Lock(name string) (func(), error) {
	if name != "protocol-write.lock" && name != "compat.lock" {
		return nil, errors.New("unexpected protocol lock name")
	}
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return nil, err
	}
	dir, err := openLockDirectory(s.Dir)
	if err != nil {
		return nil, err
	}
	if err = validateLockPath(s.Dir, dir, true); err != nil {
		dir.Close()
		return nil, err
	}
	f, err := openLockFile(filepath.Join(s.Dir, name))
	if err != nil {
		dir.Close()
		return nil, err
	}
	closeFiles := func() { _ = f.Close(); _ = dir.Close() }
	if err = validateLockPaths(s.Dir, name, dir, f); err != nil {
		closeFiles()
		return nil, err
	}
	if err = lockFile(f); err != nil {
		closeFiles()
		return nil, fmt.Errorf("protocol update busy: %w", err)
	}
	if err = validateLockPaths(s.Dir, name, dir, f); err != nil {
		closeFiles()
		return nil, err
	}
	// Never unlink this file: replacing its inode could let another process
	// hold a different lock. Closing handles also releases the OS lock on exit.
	return closeFiles, nil
}

func validateLockPaths(dirPath, name string, dir, file *os.File) error {
	if err := validateLockPath(dirPath, dir, true); err != nil {
		return err
	}
	return validateLockPath(filepath.Join(dirPath, name), file, false)
}

func validateLockPath(path string, file *os.File, directory bool) error {
	pathInfo, err := os.Lstat(path)
	if err != nil {
		return err
	}
	handleInfo, err := file.Stat()
	if err != nil {
		return err
	}
	if pathInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(pathInfo, handleInfo) {
		return errors.New("unsafe protocol lock path identity")
	}
	if directory {
		if !handleInfo.IsDir() {
			return errors.New("protocol lock parent is not a directory")
		}
	} else if !handleInfo.Mode().IsRegular() || handleInfo.Size() != 0 {
		return errors.New("protocol lock is not an empty regular file")
	}
	return validateLockHandle(file, handleInfo, directory)
}

func atomicWrite(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".protocol-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	cerr := f.Close()
	if err != nil {
		return err
	}
	if cerr != nil {
		return cerr
	}
	if err = replaceFile(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}
