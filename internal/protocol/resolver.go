// Package protocol contains the one protocol lookup implementation shared by
// the launcher, GUI wrapper integrations and CCD-Admin.  It deliberately has
// no network or installation side effects: identifying a client never grants
// permission to install it.
package protocol

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

//go:embed compat.json
var embeddedManifestJSON []byte

type Client struct {
	Version          string  `json:"version"`
	Protocol         int     `json:"protocol"`
	Revoked          bool    `json:"revoked,omitempty"`
	RevocationReason string  `json:"revocation_reason,omitempty"`
	ReleaseRepo      string  `json:"release_repo"`
	ReleaseTag       string  `json:"release_tag"`
	Assets           []Asset `json:"assets"`
}

type Asset struct {
	Kind             string `json:"kind,omitempty"`
	OS               string `json:"os,omitempty"`
	Arch             string `json:"arch,omitempty"`
	Name             string `json:"name"`
	SHA256           string `json:"sha256"`
	ExecutableSHA256 string `json:"executable_sha256,omitempty"`
}

type Manifest struct {
	SchemaVersion int          `json:"schema_version"`
	Sequence      uint64       `json:"sequence"`
	Clients       []Client     `json:"clients"`
	IssuedAt      string       `json:"issued_at,omitempty"`
	ExpiresAt     string       `json:"expires_at,omitempty"`
	SigningKeys   []SigningKey `json:"signing_keys,omitempty"`
	RevokedKeys   []string     `json:"revoked_keys,omitempty"`
}

var versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

func validVersion(v string) bool { return versionRE.MatchString(v) }

func ParseManifest(data []byte, now time.Time) (*Manifest, error) {
	m, err := parseManifestStructure(data)
	if err != nil {
		return nil, err
	}
	if err = validateManifestTime(m, now); err != nil {
		return nil, err
	}
	return m, nil
}

// Parsing signed metadata does not establish a trusted current time. In
// particular issued_at is an assertion about issuance, never a clock source.
func parseManifestStructure(data []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if m.SchemaVersion != 1 || m.Sequence == 0 || len(m.Clients) == 0 {
		return nil, fmt.Errorf("invalid protocol manifest schema/sequence/clients")
	}
	if m.ExpiresAt != "" {
		expiry, err := time.Parse(time.RFC3339, m.ExpiresAt)
		if err != nil || expiry.IsZero() {
			return nil, fmt.Errorf("protocol manifest has invalid expiry")
		}
	}
	if m.IssuedAt != "" {
		if _, err := time.Parse(time.RFC3339, m.IssuedAt); err != nil {
			return nil, fmt.Errorf("protocol manifest has invalid issued_at")
		}
	}
	seen := map[string]bool{}
	for _, c := range m.Clients {
		if !validVersion(c.Version) || seen[c.Version] || c.Protocol <= 0 || c.ReleaseRepo != "sun168567/cc-desk-tunnel" || c.ReleaseTag != "v"+c.Version {
			return nil, fmt.Errorf("invalid or duplicate official protocol record %q", c.Version)
		}
		seen[c.Version] = true
		if c.Revoked && strings.TrimSpace(c.RevocationReason) == "" {
			return nil, fmt.Errorf("revoked version needs a reason")
		}
		for _, a := range c.Assets {
			if !validDigest(a.SHA256) || (a.ExecutableSHA256 != "" && !validDigest(a.ExecutableSHA256)) {
				return nil, fmt.Errorf("invalid artifact digest")
			}
		}
	}
	keys := map[string]bool{}
	for _, k := range m.SigningKeys {
		if !validKey(k) || k.MinSequence <= m.Sequence || keys[k.ID] {
			return nil, fmt.Errorf("invalid signing key delegation")
		}
		keys[k.ID] = true
	}
	for _, id := range m.RevokedKeys {
		if id == "" {
			return nil, fmt.Errorf("empty revoked signing key id")
		}
	}
	return &m, nil
}

func validateManifestTime(m *Manifest, now time.Time) error {
	if m.ExpiresAt != "" {
		expiry, err := time.Parse(time.RFC3339, m.ExpiresAt)
		if err != nil || !now.Before(expiry) {
			return fmt.Errorf("protocol manifest expired or invalid expiry")
		}
	}
	return nil
}

type Resolution struct {
	Version  string
	Protocol int
	Known    bool
	Revoked  bool
	Reason   string
}

// Resolver is intentionally small. The caller supplies the currently trusted
// manifest; fetching, signature validation, persistence and install approval
// remain separate concerns in the launcher.
type Resolver struct{}

func NewResolver() *Resolver { return &Resolver{} }

// ProtocolResolver is the public shared name used by CLI, GUI integration and
// CCD-Admin. Resolver remains an alias for source compatibility with tests and
// older callers.
type ProtocolResolver = Resolver

func NewProtocolResolver() *ProtocolResolver { return NewResolver() }

func (r *Resolver) Resolve(m Manifest, version string) Resolution {
	version = strings.TrimSpace(version)
	for _, c := range m.Clients {
		if c.Version != version {
			continue
		}
		if c.Revoked {
			reason := c.RevocationReason
			if reason == "" {
				reason = "client version is revoked"
			}
			return Resolution{Version: version, Protocol: c.Protocol, Known: true, Revoked: true, Reason: reason}
		}
		if c.Protocol <= 0 {
			return Resolution{Version: version, Known: true, Reason: "client protocol is invalid"}
		}
		return Resolution{Version: version, Protocol: c.Protocol, Known: true}
	}
	return Resolution{Version: version, Reason: fmt.Sprintf("no trusted mapping for ccdt %s", version)}
}

// LoadEmbedded is the one offline source of truth shared by all frontends.
func LoadEmbedded() (Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(embeddedManifestJSON, &m); err != nil {
		return m, err
	}
	if m.SchemaVersion != 1 || m.Sequence == 0 || len(m.Clients) == 0 {
		return m, fmt.Errorf("invalid embedded protocol manifest")
	}
	return m, nil
}

func HighestProtocol() int {
	m, err := LoadEmbedded()
	if err != nil {
		return 0
	}
	best := 0
	for _, c := range m.Clients {
		if c.Protocol > best {
			best = c.Protocol
		}
	}
	return best
}

// Lookup only matches an exact release record from the shared embedded data.
func Lookup(version string) (int, bool) {
	m, err := LoadEmbedded()
	if err != nil {
		return 0, false
	}
	res := NewResolver().Resolve(m, version)
	return res.Protocol, res.Known && !res.Revoked
}
