package main

import (
	sharedprotocol "ccdlauncher/internal/protocol"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

const (
	compatBundleName       = "compat.bundle"
	protocolTrustStateName = sharedprotocol.StateName
	compatPurpose          = sharedprotocol.Purpose
	compatKeyID            = sharedprotocol.KeyID
	compatRefreshInterval  = sharedprotocol.RefreshInterval
)

type compatEnvelope = sharedprotocol.Envelope
type protocolTrustState = sharedprotocol.TrustState
type ProtocolResolution = sharedprotocol.Resolution

// This adapter adds installer validation; all trust decisions, persistence and
// exact-version resolution live in internal/protocol, also used by Admin.
type ProtocolResolver struct{ mu sync.Mutex }

func NewProtocolResolver() *ProtocolResolver { return &ProtocolResolver{} }

var defaultProtocolResolver = NewProtocolResolver()

func protocolStore() sharedprotocol.Store {
	return sharedprotocol.Store{Dir: stateDir(), RootKey: releasePublicKeyB64, Now: nowFunc, Validate: func(raw []byte) error {
		var m compatManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return err
		}
		return validateCompatMetadata(&m, false)
	}}
}
func manifestSchemaVersion(m *compatManifest) int {
	if m == nil {
		return 0
	}
	if m.SchemaVersion != 0 {
		return m.SchemaVersion
	}
	return m.Schema
}
func manifestSequence(m *compatManifest) uint64 {
	if m == nil {
		return 0
	}
	if m.Sequence != 0 {
		return m.Sequence
	}
	if m.ManifestVersion > 0 {
		return uint64(m.ManifestVersion)
	}
	return 0
}
func protocolTrustStatePath() string { return protocolStore().StatePath() }
func compatBundlePath() string {
	st, _ := loadProtocolTrustState()
	return protocolStore().BundlePath(st)
}
func loadProtocolTrustState() (protocolTrustState, error) { return protocolStore().State() }
func envelopeSigningBytes(e compatEnvelope) ([]byte, []byte, error) {
	return sharedprotocol.SigningBytes(e)
}
func parseCompatEnvelope(data []byte) (*compatEnvelope, *compatManifest, string, error) {
	e, raw, _, digest, err := protocolStore().Parse(data)
	if err != nil {
		return nil, nil, "", err
	}
	var m compatManifest
	if err = json.Unmarshal(raw, &m); err != nil {
		return nil, nil, "", err
	}
	return e, &m, digest, nil
}
func (r *ProtocolResolver) AcceptProtocolBundle(data []byte) (*compatManifest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	raw, err := protocolStore().Accept(data)
	if err != nil {
		return nil, err
	}
	var m compatManifest
	if err = json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	applyProtocolRevocations(&m)
	return &m, nil
}
func applyProtocolRevocations(m *compatManifest) {
	st, err := loadProtocolTrustState()
	if err != nil {
		return
	}
	for i := range m.Clients {
		if reason, ok := st.Revoked[m.Clients[i].Version]; ok {
			m.Clients[i].Revoked = true
			m.Clients[i].RevocationReason = reason
		}
	}
}
func loadTrustedCompatBundle() (*compatManifest, string, bool) {
	st, err := loadProtocolTrustState()
	if err != nil {
		return nil, err.Error(), true
	}
	if st.MaxSequence == 0 {
		return nil, "", false
	}
	raw, _, err := protocolStore().Load()
	if err != nil {
		return nil, err.Error(), true
	}
	var m compatManifest
	if err = json.Unmarshal(raw, &m); err != nil {
		return nil, err.Error(), true
	}
	applyProtocolRevocations(&m)
	return &m, "", true
}
func (r *ProtocolResolver) Resolve(m *compatManifest, version string) ProtocolResolution {
	if m == nil {
		return ProtocolResolution{Version: version, Reason: "no trusted compatibility manifest"}
	}
	st, err := loadProtocolTrustState()
	if err != nil {
		return ProtocolResolution{Version: version, Reason: "protocol trust state is unreadable"}
	}
	if reason, ok := st.Revoked[version]; ok {
		return ProtocolResolution{Version: version, Known: true, Revoked: true, Reason: reason}
	}
	// Recheck the committed snapshot (or exact embedded baseline) under the
	// shared process lock. A held manifest cannot bypass a later expiry
	// observation, a committed cache update, or installation approval rules.
	return protocolStore().Resolve(version)
}
func (r *ProtocolResolver) ResolveClient(m *compatManifest, version string) (int, bool, error) {
	res := r.Resolve(m, version)
	if res.Revoked {
		return 0, false, fmt.Errorf("ccdt %s is revoked: %s", version, res.Reason)
	}
	if !res.Known || res.Protocol <= 0 {
		return 0, false, errors.New(res.Reason)
	}
	return res.Protocol, true, nil
}
func protocolManifestForVersion(version string) (int, bool) {
	m, _ := loadCompat()
	p, ok, err := defaultProtocolResolver.ResolveClient(m, version)
	return p, ok && err == nil
}
func protocolRefreshDue() bool {
	raw, err := os.ReadFile(statePath("protocol-refresh.json"))
	if err != nil {
		return true
	}
	var stamp struct{ Checked time.Time }
	if json.Unmarshal(raw, &stamp) != nil || stamp.Checked.IsZero() {
		return true
	}
	return nowFunc().Before(stamp.Checked) || !nowFunc().Before(stamp.Checked.Add(compatRefreshInterval))
}
func recordProtocolRefresh() {
	b, _ := json.Marshal(struct{ Checked time.Time }{nowFunc().UTC()})
	_ = writeFileAtomic(statePath("protocol-refresh.json"), b, 0600)
}
func protocolRefreshDeadline() time.Duration { return 6 * time.Second }
func scheduleCompatRefresh(cfg *Config) {
	if cfg != nil && protocolRefreshDue() {
		go func() { _, _, _ = refreshIndependentCompat(cfg) }()
	}
}
