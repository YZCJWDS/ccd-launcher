package protocol

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
)

const legacyCacheFormat = "legacy-detached-v1"

type legacyCache struct {
	Format    string `json:"format"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// ImportLegacy migrates an existing root-signed detached cache only before any
// trust state exists. The original signed bytes/signature remain immutable and
// are verified on every load. Network Parse never accepts this local wrapper.
func (s Store) ImportLegacy(raw, signature []byte) ([]byte, error) {
	unlock, err := s.Lock("protocol-write.lock")
	if err != nil {
		return nil, err
	}
	defer unlock()
	st, err := s.State()
	if err != nil {
		return nil, err
	}
	if st.MaxSequence != 0 {
		return nil, errors.New("legacy import cannot replace an accepted protocol snapshot")
	}
	data, err := json.Marshal(legacyCache{legacyCacheFormat, base64.StdEncoding.EncodeToString(raw), base64.StdEncoding.EncodeToString(signature)})
	if err != nil {
		return nil, err
	}
	payload, m, digest, err := s.parseLegacyCache(data)
	if err != nil {
		return nil, err
	}
	builtin, err := LoadEmbedded()
	if err != nil {
		return nil, err
	}
	if m.Sequence <= builtin.Sequence {
		return nil, errors.New("legacy import must be newer than bootstrap")
	}
	return s.acceptLocked(st, data, payload, m, digest, legacyCacheFormat)
}

func (s Store) parseLegacyCache(data []byte) ([]byte, *Manifest, string, error) {
	if len(data) > 2<<20 {
		return nil, nil, "", errors.New("legacy compatibility cache exceeds size limit")
	}
	var c legacyCache
	if err := json.Unmarshal(data, &c); err != nil || c.Format != legacyCacheFormat {
		return nil, nil, "", errors.New("invalid local legacy compatibility cache")
	}
	raw, e1 := base64.StdEncoding.DecodeString(c.Payload)
	sig, e2 := base64.StdEncoding.DecodeString(c.Signature)
	key, e3 := base64.StdEncoding.DecodeString(s.rootKey())
	if e1 != nil || e2 != nil || e3 != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(key), raw, sig) {
		return nil, nil, "", errors.New("legacy compatibility signature mismatch")
	}
	m, err := parseLegacyManifest(raw)
	if err != nil {
		return nil, nil, "", err
	}
	if s.Validate != nil {
		if err = s.Validate(raw); err != nil {
			return nil, nil, "", err
		}
	}
	return raw, m, digestBytes(raw), nil
}

// Normalize only authenticated local detached metadata. The digest and saved
// signature always cover the original bytes. Network envelopes remain strict.
func parseLegacyManifest(raw []byte) (*Manifest, error) {
	var v struct {
		Schema        int    `json:"schema"`
		SchemaVersion int    `json:"schema_version"`
		Version       uint64 `json:"manifest_version"`
		Sequence      uint64 `json:"sequence"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	if (v.Schema != 0 && v.SchemaVersion != 0 && v.Schema != v.SchemaVersion) ||
		(v.Version != 0 && v.Sequence != 0 && v.Version != v.Sequence) {
		return nil, errors.New("conflicting legacy compatibility metadata")
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m.SchemaVersion == 0 {
		m.SchemaVersion = v.Schema
	}
	if m.Sequence == 0 {
		m.Sequence = v.Version
	}
	normalized, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return parseManifestStructure(normalized)
}
