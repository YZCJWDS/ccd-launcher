package main

import (
	sharedprotocol "ccdlauncher/internal/protocol"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Official client compatibility manifest.
//
// The launcher no longer follows the official CCDT release by editing a
// constant and rebuilding itself. It carries a small, trusted BOOTSTRAP
// manifest (embeddedCompatJSON, usable offline) and can refresh it from a
// signed compat.json published with the launcher release. The manifest is the
// only source of:
//
//   - which official client versions exist,
//   - the protocol version each one speaks,
//   - the official release tag and per-platform archive,
//   - the full SHA256 of every archive,
//   - whether the launcher has been tested against that version,
//   - whether a human approved it for use,
//   - the minimum launcher version and known upgrade requirements.
//
// "latest" is never assumed to be compatible. A version is only selected when
// its protocol matches the protocol the SERVER reports over /health and it is
// both tested and approved. If /health only gives a protocol number, the
// launcher does not guess which release the server runs; several official
// releases can share a protocol, and the manifest is keyed by protocol.

const (
	compatCacheName    = "compat.json"
	compatCacheSigName = "compat.json.ed25519"
	clientStateName    = "client-state.json"
)

// compatAsset is one official artifact. Kind is "cli" (default when empty),
// "gui" (desktop installer) or "server" (the server program archive).
type compatAsset struct {
	Kind             string `json:"kind,omitempty"`
	OS               string `json:"os,omitempty"`
	Arch             string `json:"arch,omitempty"`
	Name             string `json:"name"`
	SHA256           string `json:"sha256"`
	Size             int64  `json:"size,omitempty"`
	ExecutableSHA256 string `json:"executable_sha256,omitempty"`
}

type compatEvidence struct {
	ProtocolSource       string `json:"protocol_source,omitempty"`
	ProtocolSourceSHA256 string `json:"protocol_source_sha256,omitempty"`
	ProtocolSourceURL    string `json:"protocol_source_url,omitempty"`
	ProtocolConstant     int    `json:"protocol_constant,omitempty"`
	ReleaseJSONSHA256    string `json:"release_json_sha256,omitempty"`
}

// compatClient is one official release the launcher knows about.
type compatClient struct {
	Version            string         `json:"version"`
	Protocol           int            `json:"protocol"`
	Tested             bool           `json:"tested"`
	Approved           bool           `json:"approved"`
	Revoked            bool           `json:"revoked,omitempty"`
	RevocationReason   string         `json:"revocation_reason,omitempty"`
	RecognitionOnly    bool           `json:"recognition_only,omitempty"`
	MinLauncherVersion string         `json:"min_launcher_version,omitempty"`
	ReleaseRepo        string         `json:"release_repo"`
	ReleaseTag         string         `json:"release_tag"`
	Notes              string         `json:"notes,omitempty"`
	KnownIssues        []string       `json:"known_issues,omitempty"`
	UpgradeRequirement string         `json:"upgrade_requirement,omitempty"`
	UpstreamCommit     string         `json:"upstream_commit,omitempty"`
	SourceEvidence     compatEvidence `json:"source_evidence,omitempty"`
	Assets             []compatAsset  `json:"assets"`
}

// compatManifest is the signed document.
type compatManifest struct {
	Schema             int                         `json:"-"`
	SchemaVersion      int                         `json:"-"`
	Sequence           uint64                      `json:"-"`
	ManifestVersion    int                         `json:"-"` // source compatibility for v1.6.6 callers; never serialized
	IssuedAt           string                      `json:"issued_at"`
	ExpiresAt          string                      `json:"expires_at,omitempty"`
	MinLauncherVersion string                      `json:"min_launcher_version"`
	Clients            []compatClient              `json:"clients"`
	SigningKeys        []sharedprotocol.SigningKey `json:"signing_keys,omitempty"`
	RevokedKeys        []string                    `json:"revoked_keys,omitempty"`
}

// embeddedCompatJSON is the bootstrap manifest. It is compiled in so a machine
// with no network can still identify a compatible client and refuse an
// incompatible one. It is NOT the update path: compat.json from a signed
// launcher release supersedes it without rebuilding the launcher.
//
//go:embed internal/protocol/compat.json
var embeddedCompatJSON string

// UnmarshalJSON accepts v1.6.6 cache fields during migration but normalizes
// them to the independent schema_version/sequence model. MarshalJSON only
// emits the v1.7 format.
func (m *compatManifest) UnmarshalJSON(data []byte) error {
	type wire struct {
		Schema             int                         `json:"schema"`
		SchemaVersion      int                         `json:"schema_version"`
		ManifestVersion    int                         `json:"manifest_version"`
		Sequence           uint64                      `json:"sequence"`
		IssuedAt           string                      `json:"issued_at"`
		ExpiresAt          string                      `json:"expires_at,omitempty"`
		MinLauncherVersion string                      `json:"min_launcher_version"`
		Clients            []compatClient              `json:"clients"`
		SigningKeys        []sharedprotocol.SigningKey `json:"signing_keys,omitempty"`
		RevokedKeys        []string                    `json:"revoked_keys,omitempty"`
	}
	var v wire
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	m.Schema = v.Schema
	m.SchemaVersion = v.SchemaVersion
	if m.SchemaVersion == 0 {
		m.SchemaVersion = v.Schema
	}
	m.Sequence = v.Sequence
	if m.Sequence == 0 && v.ManifestVersion > 0 {
		m.Sequence = uint64(v.ManifestVersion)
	}
	m.ManifestVersion = int(m.Sequence)
	m.IssuedAt, m.ExpiresAt, m.MinLauncherVersion, m.Clients = v.IssuedAt, v.ExpiresAt, v.MinLauncherVersion, v.Clients
	m.SigningKeys, m.RevokedKeys = v.SigningKeys, v.RevokedKeys
	return nil
}

func (m compatManifest) MarshalJSON() ([]byte, error) {
	sequence := m.Sequence
	if sequence == 0 && m.ManifestVersion > 0 {
		sequence = uint64(m.ManifestVersion)
	}
	type wire struct {
		SchemaVersion      int                         `json:"schema_version"`
		Sequence           uint64                      `json:"sequence"`
		IssuedAt           string                      `json:"issued_at"`
		ExpiresAt          string                      `json:"expires_at,omitempty"`
		MinLauncherVersion string                      `json:"min_launcher_version"`
		Clients            []compatClient              `json:"clients"`
		SigningKeys        []sharedprotocol.SigningKey `json:"signing_keys,omitempty"`
		RevokedKeys        []string                    `json:"revoked_keys,omitempty"`
	}
	return json.Marshal(wire{SchemaVersion: manifestSchemaVersion(&m), Sequence: sequence, IssuedAt: m.IssuedAt, ExpiresAt: m.ExpiresAt, MinLauncherVersion: m.MinLauncherVersion, Clients: m.Clients, SigningKeys: m.SigningKeys, RevokedKeys: m.RevokedKeys})
}

func compatCachePath() string { return statePath(compatCacheName) }

func embeddedCompat() (*compatManifest, error) {
	var m compatManifest
	if err := json.Unmarshal([]byte(embeddedCompatJSON), &m); err != nil {
		return nil, fmt.Errorf("the built-in compatibility manifest is unreadable: %w", err)
	}
	if err := validateCompat(&m); err != nil {
		return nil, err
	}
	return &m, nil
}

// validateCompat rejects a manifest that could only make the launcher do
// something unsafe.
func validateCompat(m *compatManifest) error {
	return validateCompatMetadata(m, true)
}

// Store authenticates structure before durably recording an expiry decision.
// Its callback must not reject expired accepted data before that transaction.
func validateCompatMetadata(m *compatManifest, checkTime bool) error {
	schema := m.Schema
	if m.SchemaVersion != 0 {
		if schema != 0 && schema != m.SchemaVersion {
			return errors.New("compatibility manifest schema metadata conflicts")
		}
		schema = m.SchemaVersion
	}
	if schema != 1 {
		return fmt.Errorf("unsupported compatibility manifest schema %d", schema)
	}
	if m.ManifestVersion <= 0 && m.Sequence == 0 {
		return errors.New("compatibility manifest has no version")
	}
	if m.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, m.ExpiresAt); err != nil {
			return fmt.Errorf("compatibility manifest expiry is unreadable: %w", err)
		} else if checkTime && !nowFunc().Before(t) {
			return fmt.Errorf("compatibility manifest expired on %s — refusing to use it", m.ExpiresAt)
		}
	}
	if m.MinLauncherVersion != "" {
		if cmp, ok := compareVersions(m.MinLauncherVersion, appVersion); !ok || cmp > 0 {
			return fmt.Errorf("compatibility manifest needs launcher %s or newer (this is %s)", m.MinLauncherVersion, appVersion)
		}
	}
	if len(m.Clients) == 0 {
		return errors.New("compatibility manifest lists no official clients")
	}
	seen := map[string]bool{}
	for _, c := range m.Clients {
		if _, ok := compareVersions(c.Version, "0.0.0"); !ok {
			return fmt.Errorf("compatibility manifest has an invalid client version %q", c.Version)
		}
		if seen[c.Version] {
			return fmt.Errorf("compatibility manifest lists %s twice", c.Version)
		}
		seen[c.Version] = true
		if c.Protocol <= 0 {
			return fmt.Errorf("compatibility manifest has no protocol for %s", c.Version)
		}
		if c.UpstreamCommit != "" && (len(c.UpstreamCommit) != 40 || !isHex(c.UpstreamCommit)) {
			return fmt.Errorf("compatibility manifest has an invalid upstream commit for %s", c.Version)
		}
		if c.SourceEvidence.ProtocolSourceSHA256 != "" && (len(c.SourceEvidence.ProtocolSourceSHA256) != 64 || !isHex(c.SourceEvidence.ProtocolSourceSHA256)) {
			return fmt.Errorf("compatibility manifest has an invalid protocol-source digest for %s", c.Version)
		}
		if c.SourceEvidence.ProtocolConstant != 0 && c.SourceEvidence.ProtocolConstant != c.Protocol {
			return fmt.Errorf("compatibility manifest protocol evidence disagrees for %s", c.Version)
		}
		if c.SourceEvidence.ReleaseJSONSHA256 != "" && (len(c.SourceEvidence.ReleaseJSONSHA256) != 64 || !isHex(c.SourceEvidence.ReleaseJSONSHA256)) {
			return fmt.Errorf("compatibility manifest has an invalid release.json digest for %s", c.Version)
		}
		if c.Revoked && strings.TrimSpace(c.RevocationReason) == "" {
			return fmt.Errorf("revoked client %s has no revocation reason", c.Version)
		}
		if c.ReleaseRepo != defaultRepo {
			return fmt.Errorf("compatibility manifest points %s at %q, not the official repository %q", c.Version, c.ReleaseRepo, defaultRepo)
		}
		if c.ReleaseTag != "v"+c.Version {
			return fmt.Errorf("compatibility manifest has no release tag for %s", c.Version)
		}
		if len(c.Assets) == 0 && !c.RecognitionOnly {
			return fmt.Errorf("compatibility manifest has no artifacts for %s", c.Version)
		}
		if c.RecognitionOnly && (c.Tested || c.Approved) {
			return fmt.Errorf("recognition-only client %s cannot be tested or approved", c.Version)
		}
		names := map[string]bool{}
		for _, a := range c.Assets {
			if a.ExecutableSHA256 != "" && (len(a.ExecutableSHA256) != 64 || !isHex(a.ExecutableSHA256)) {
				return fmt.Errorf("invalid executable digest for %s", a.Name)
			}
			if a.Name == "" || a.Name == "." || a.Name == ".." || names[a.Name] || strings.ContainsAny(a.Name, `/\:?#`) {
				return fmt.Errorf("compatibility manifest has an invalid artifact name for %s", c.Version)
			}
			names[a.Name] = true
			if len(a.SHA256) != 64 || !isHex(a.SHA256) {
				return fmt.Errorf("compatibility manifest has no full SHA256 for %s (%s/%s)", a.Name, a.OS, a.Arch)
			}
			switch a.Kind {
			case "", "cli", "gui":
				if a.OS != "windows" && a.OS != "linux" {
					return fmt.Errorf("compatibility manifest lists an unsupported platform %s", a.OS)
				}
				if a.Arch != "amd64" && a.Arch != "arm64" {
					return fmt.Errorf("compatibility manifest lists an unsupported architecture %s", a.Arch)
				}
			case "server":
				if a.OS != "" || a.Arch != "" {
					return fmt.Errorf("compatibility manifest server artifact %s must not name a platform", a.Name)
				}
			default:
				return fmt.Errorf("compatibility manifest has an unknown artifact kind %q", a.Kind)
			}
		}
	}
	return nil
}

func (m *compatManifest) client(version string) (compatClient, bool) {
	for _, c := range m.Clients {
		if c.Version == version {
			return c, true
		}
	}
	return compatClient{}, false
}

func (c compatClient) assetFor(goos, goarch string) (compatAsset, bool) {
	return c.assetForKind("cli", goos, goarch)
}

func (c compatClient) assetForKind(kind, goos, goarch string) (compatAsset, bool) {
	for _, a := range c.Assets {
		k := a.Kind
		if k == "" {
			k = "cli"
		}
		if k != kind {
			continue
		}
		if kind == "server" {
			return a, true
		}
		if a.OS == goos && a.Arch == goarch {
			return a, true
		}
	}
	return compatAsset{}, false
}

// guiAssetFor returns the desktop installer for a platform.
func (c compatClient) guiAssetFor(goos, goarch string) (compatAsset, bool) {
	return c.assetForKind("gui", goos, goarch)
}

func (c compatClient) serverAsset() (compatAsset, bool) {
	return c.assetForKind("server", "", "")
}

// loadCompat returns the manifest in force: the cached signed copy when it is
// newer than the bootstrap one, otherwise the bootstrap copy. The cached copy
// is re-verified on every load, so a local edit cannot smuggle in a version.
func loadCompat() (*compatManifest, string) {
	if bundled, note, present := loadTrustedCompatBundle(); present {
		if bundled != nil {
			return bundled, note
		}
		return nil, note
	}
	state, err := loadProtocolTrustState()
	if err != nil {
		return nil, "protocol trust state unreadable; refusing fallback"
	}
	if state.MaxSequence > 0 {
		return nil, "no valid cached manifest at the persisted anti-rollback sequence"
	}
	embedded, err := embeddedCompat()
	if err != nil {
		return nil, err.Error()
	}
	// Import a newer root-signed v1.6.6 cache into the same protected snapshot
	// transaction. Keep the original files unchanged; they cannot subsequently
	// override the committed sequence, expiry quarantine or revocations.
	legacyPresent := false
	if data, readErr := os.ReadFile(compatCachePath()); readErr == nil {
		legacyPresent = true
		if sig, sigErr := os.ReadFile(statePath(compatCacheSigName)); sigErr == nil && verifyDetached(data, sig) == nil {
			var cached compatManifest
			if json.Unmarshal(data, &cached) == nil && validateCompatMetadata(&cached, false) == nil && manifestSequence(&cached) > manifestSequence(embedded) {
				decoded, decodeErr := parseSignatureFile(sig)
				if decodeErr != nil {
					return nil, decodeErr.Error()
				}
				if _, importErr := protocolStore().ImportLegacy(data, decoded); importErr != nil {
					return nil, importErr.Error()
				}
				bundled, note, _ := loadTrustedCompatBundle()
				return bundled, note
			}
		}
	}
	if legacyPresent {
		return embedded, "legacy compatibility cache was invalid or older than the built-in mapping"
	}
	return embedded, ""
}

// Only explicit maintenance may fall back to a launcher release. Startup
// with an unknown version checks the independent channel exclusively.
func refreshCompat(cfg *Config) (*compatManifest, string, error) {
	return refreshManifest(cfg, false)
}

func refreshIndependentCompat(cfg *Config) (*compatManifest, string, error) {
	return refreshManifest(cfg, true)
}

type signedCompat struct {
	manifest  compatManifest
	data, sig []byte
	bundle    []byte
	digest    string
}

func fetchCompat(ctx context.Context, rel *ghRelease) (*signedCompat, error) {
	bundle, err := fetchReleaseBytesContext(ctx, rel, compatBundleName, 2<<20)
	if err != nil {
		return nil, fmt.Errorf("signed compatibility envelope unavailable: %w", err)
	}
	env, m, digest, err := parseCompatEnvelope(bundle)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(rel.TagName, "compat-") && !strings.Contains(strings.TrimPrefix(rel.TagName, "compat-"), ".") {
		seq, e := strconv.ParseUint(strings.TrimPrefix(rel.TagName, "compat-"), 10, 64)
		if e != nil || seq == 0 || seq != env.Sequence || rel.TagName != fmt.Sprintf("compat-%d", seq) {
			if st, se := loadProtocolTrustState(); se == nil && env.Sequence < st.MaxSequence {
				return nil, fmt.Errorf("refusing compatibility manifest rollback from sequence %d to %d", st.MaxSequence, env.Sequence)
			}
			return nil, errors.New("compatibility tag does not match signed sequence")
		}
	}
	return &signedCompat{manifest: *m, bundle: bundle, digest: digest}, nil
}

func refreshManifest(cfg *Config, independentOnly bool) (*compatManifest, string, error) {
	var unlock func()
	var err error
	lockDeadline := time.Now().Add(protocolRefreshDeadline())
	for {
		unlock, err = protocolStore().Lock("compat.lock")
		if err == nil {
			break
		}
		if time.Now().After(lockDeadline) {
			return nil, "", err
		}
		time.Sleep(50 * time.Millisecond)
	}
	defer unlock()
	type answer struct {
		source    string
		candidate *signedCompat
		err       error
	}
	sources := releaseSources(cfg)
	answers := make(chan answer, len(sources))
	ctx, cancel := context.WithTimeout(context.Background(), protocolRefreshDeadline())
	defer cancel()
	for _, src := range sources {
		go func(src releaseSource) {
			rel, e := latestCompatRelease(ctx, src)
			var c *signedCompat
			if e == nil && rel != nil {
				c, e = fetchCompat(ctx, rel)
			}
			answers <- answer{src.Kind, c, e}
		}(src)
	}
	var best *signedCompat
	var warnings []string
	seen := map[uint64]string{}
	for range sources {
		a := <-answers
		if a.err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", a.source, a.err))
			continue
		}
		if a.candidate == nil {
			continue
		}
		seq := manifestSequence(&a.candidate.manifest)
		if d, ok := seen[seq]; ok && d != a.candidate.digest {
			return nil, "", errors.New("mirrors disagree on content for the same signed manifest sequence")
		}
		seen[seq] = a.candidate.digest
		if best == nil || seq > manifestSequence(&best.manifest) {
			best = a.candidate
		}
	}
	note := strings.Join(warnings, "; ")
	if best == nil && !independentOnly {
		for _, src := range sources {
			rels, e := listReleases(ctx, src)
			if e != nil {
				continue
			}
			for i := range rels {
				rel := &rels[i]
				if rel.Draft || rel.Prerelease || strings.HasPrefix(rel.TagName, "compat-") {
					continue
				}
				dropSourceArchives(rel)
				c, e := fetchCompat(ctx, rel)
				if e == nil && (best == nil || manifestSequence(&c.manifest) > manifestSequence(&best.manifest)) {
					best = c
				}
			}
		}
	}
	if best == nil {
		return nil, note, fmt.Errorf("no verified independent compatibility manifest available (%s)", note)
	}
	m, err := defaultProtocolResolver.AcceptProtocolBundle(best.bundle)
	if err != nil {
		return nil, note, err
	}
	recordProtocolRefresh()
	return m, note, nil
}

// selectClientForProtocol picks the official client for the protocol the
// server actually reports. It never guesses across protocols.
func selectClientForProtocol(m *compatManifest, protocol int) (compatClient, bool, error) {
	if protocol <= 0 {
		return compatClient{}, false, errors.New("the server protocol could not be determined, so no official client can be chosen")
	}
	var matching []compatClient
	for _, c := range m.Clients {
		if c.Protocol == protocol {
			matching = append(matching, c)
		}
	}
	if len(matching) == 0 {
		return compatClient{}, false, fmt.Errorf("no official client in the verified compatibility manifest speaks protocol %d — refusing to guess (known protocols: %s)", protocol, knownProtocols(m))
	}
	sort.Slice(matching, func(i, j int) bool {
		cmp, _ := compareVersions(matching[i].Version, matching[j].Version)
		return cmp > 0
	})
	for _, c := range matching {
		if permitted(c) == nil {
			return c, true, nil
		}
	}
	best := matching[0]
	var why []string
	if err := permitted(best); best.Tested && best.Approved && err != nil {
		return best, false, err
	}
	if !best.Tested {
		why = append(why, "not tested against this launcher")
	}
	if !best.Approved {
		why = append(why, "not approved for use")
	}
	return best, false, fmt.Errorf("official %s speaks protocol %d but is %s; nothing is installed without explicit approval", best.Version, protocol, strings.Join(why, " and "))
}

func knownProtocols(m *compatManifest) string {
	seen := map[int]bool{}
	var out []string
	for _, c := range m.Clients {
		if !seen[c.Protocol] {
			seen[c.Protocol] = true
			out = append(out, fmt.Sprintf("%d (%s)", c.Protocol, c.Version))
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// Recognition is not installation approval. A newer manifest may drop an
// installer; that does not erase an exact built-in protocol record.
func clientProtocol(version string) (int, bool) {
	return protocolManifestForVersion(version)
}

// ---------- client state ----------

type clientState struct {
	InstalledVersion string `json:"installed_version,omitempty"`
	PreviousVersion  string `json:"previous_version,omitempty"`
	Protocol         int    `json:"protocol,omitempty"`
	InstalledAt      string `json:"installed_at,omitempty"`
}

func clientStatePath() string { return statePath(clientStateName) }

func loadClientState() clientState {
	var st clientState
	data, err := os.ReadFile(clientStatePath())
	if err != nil {
		return st
	}
	_ = json.Unmarshal(data, &st)
	return st
}

func saveClientState(st clientState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(clientStatePath(), append(data, '\n'), 0o600)
}

// ---------- installed official clients ----------

type installedClients struct {
	CLIPath string
	CLIVer  string
	GUIPath string
	GUIVer  string
}

func detectInstalledClients() installedClients {
	var ic installedClients
	if p, v, found := findCcdtFunc(); found {
		ic.CLIPath, ic.CLIVer = p, v
	}
	for _, cand := range guiCcdtCandidates() {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			ic.GUIPath, ic.GUIVer = cand, ccdtVersion(cand)
			break
		}
	}
	return ic
}

// Test hooks: production uses the real probe, the real installer and the real
// discovery. Tests substitute them to exercise every failure path without a
// server, a tunnel or an installed client.
var (
	detectClientsFunc          = detectInstalledClients
	installOfficialArchiveFunc = installFromOfflineArchive
	probeServerProtocolFunc    = probeServerProtocol
	refreshCompatFunc          = refreshCompat
	// Release locations, overridable by tests. Both are derived from the
	// validated owner/repo and tag, never taken from the network.
	officialDownloadBaseFunc = func(repo, tag string) string {
		return "https://github.com/" + repo + "/releases/download/" + tag + "/"
	}
)

// probeServerProtocol establishes the managed tunnel, reads /health through it
// (TLS fingerprint pinned) and closes it again. It sends no model request and
// changes nothing on the server.
func probeServerProtocol(cfg *Config) (int, error) {
	st, h := ensureTunnelHandle(cfg)
	if st != tsHealthy {
		cleanupTunnel(cfg, h)
		return 0, errors.New("the tunnel is not healthy, so the server protocol cannot be confirmed")
	}
	proto := h.probe.Protocol
	cleanupTunnel(cfg, h)
	if proto == 0 {
		return 0, errors.New("the server did not report a protocol version")
	}
	return proto, nil
}

func guiCcdtCandidates() []string {
	guiExe, err := findDesktopGUI()
	if err != nil {
		return nil
	}
	return guiEmbeddedCcdtCandidates(guiExe, runtime.GOOS)
}

// Resolve the CLI shipped beside the GUI that will actually be launched. A
// standalone ccdt may coexist with it and can have a different protocol;
// treating PATH's CLI as the GUI's embedded client would verify the wrong file.
func guiEmbeddedCcdtCandidates(guiExe, goos string) []string {
	if strings.TrimSpace(guiExe) == "" {
		return nil
	}
	if real, err := filepath.EvalSymlinks(guiExe); err == nil {
		guiExe = real
	}
	root := filepath.Join(filepath.Dir(guiExe), "resources", "ccdt")
	switch goos {
	case "windows":
		return []string{
			filepath.Join(root, "ccdt.cmd"),
			filepath.Join(root, "bin", "ccdt.cmd"),
			filepath.Join(root, "ccdt.exe"),
		}
	case "linux":
		return []string{filepath.Join(root, "bin", "ccdt")}
	default:
		return nil
	}
}

// officialArchiveURL builds the download URL from the manifest, not from a
// redirect or a mirror: repository and tag are validated, the name is a plain
// file name.
func officialArchiveURL(c compatClient, a compatAsset) (string, error) {
	if c.ReleaseRepo != defaultRepo {
		return "", fmt.Errorf("release repository %q is not the official one", c.ReleaseRepo)
	}
	if !strings.HasPrefix(c.ReleaseTag, "v") || strings.ContainsAny(c.ReleaseTag, `/\`) {
		return "", fmt.Errorf("release tag %q is not usable", c.ReleaseTag)
	}
	if a.Name == "" || strings.ContainsAny(a.Name, `/\`) {
		return "", fmt.Errorf("artifact name %q is not usable", a.Name)
	}
	return officialDownloadBaseFunc(c.ReleaseRepo, c.ReleaseTag) + a.Name, nil
}

// ---------- commands ----------

// runClientUpdate implements `ccd update --client`.
func runClientUpdate(cfg *Config, log *Logger, opts *options) int {
	return runCoordinated(cfg, opts)
}

func approvalState(c compatClient) string {
	switch {
	case !c.Tested && !c.Approved:
		return "not tested and not approved"
	case !c.Tested:
		return "not tested"
	default:
		return "not approved"
	}
}

func orUnknownVersion(v string) string {
	if strings.TrimSpace(v) == "" {
		return "unknown"
	}
	return v
}

// Update only the two version fields, never overwrite other device settings.
func pinClientVersion(cfg *Config, version string) error {
	fields := map[string]json.RawMessage{}
	data, err := readConfigFile()
	if err == nil {
		if json.Unmarshal(data, &fields) != nil || fields == nil {
			return errors.New("invalid existing configuration")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else if cfg != nil {
		b, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		if err = json.Unmarshal(b, &fields); err != nil {
			return err
		}
	}
	if string(fields["expected_ccdt_version"]) == jsonQuote(version) && string(fields["release_version"]) == jsonQuote(version) {
		return nil
	}
	for _, k := range []string{"expected_ccdt_version", "release_version"} {
		fields[k] = json.RawMessage(jsonQuote(version))
	}
	b, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		return err
	}
	backupConfig()
	if err = writeFileAtomic(configPath(), append(b, '\n'), 0600); err != nil {
		return err
	}
	if cfg != nil {
		cfg.ExpectedCcdtVer, cfg.ReleaseVersion = version, version
	}
	return nil
}
