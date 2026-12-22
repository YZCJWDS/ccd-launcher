package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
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
	Kind   string `json:"kind,omitempty"`
	OS     string `json:"os,omitempty"`
	Arch   string `json:"arch,omitempty"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size,omitempty"`
}

// compatClient is one official release the launcher knows about.
type compatClient struct {
	Version            string        `json:"version"`
	Protocol           int           `json:"protocol"`
	Tested             bool          `json:"tested"`
	Approved           bool          `json:"approved"`
	RecognitionOnly    bool          `json:"recognition_only,omitempty"`
	MinLauncherVersion string        `json:"min_launcher_version,omitempty"`
	ReleaseRepo        string        `json:"release_repo"`
	ReleaseTag         string        `json:"release_tag"`
	Notes              string        `json:"notes,omitempty"`
	KnownIssues        []string      `json:"known_issues,omitempty"`
	UpgradeRequirement string        `json:"upgrade_requirement,omitempty"`
	Assets             []compatAsset `json:"assets"`
}

// compatManifest is the signed document.
type compatManifest struct {
	Schema             int            `json:"schema"`
	ManifestVersion    int            `json:"manifest_version"`
	IssuedAt           string         `json:"issued_at"`
	ExpiresAt          string         `json:"expires_at,omitempty"`
	MinLauncherVersion string         `json:"min_launcher_version"`
	Clients            []compatClient `json:"clients"`
}

// embeddedCompatJSON is the bootstrap manifest. It is compiled in so a machine
// with no network can still identify a compatible client and refuse an
// incompatible one. It is NOT the update path: compat.json from a signed
// launcher release supersedes it without rebuilding the launcher.
//
//go:embed packaging/compat.json
var embeddedCompatJSON string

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
	if m.Schema != 1 {
		return fmt.Errorf("unsupported compatibility manifest schema %d", m.Schema)
	}
	if m.ManifestVersion <= 0 {
		return errors.New("compatibility manifest has no version")
	}
	if m.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, m.ExpiresAt); err != nil {
			return fmt.Errorf("compatibility manifest expiry is unreadable: %w", err)
		} else if nowFunc().After(t) {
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
	embedded, eerr := embeddedCompat()
	if eerr != nil {
		return nil, eerr.Error()
	}
	data, err := os.ReadFile(compatCachePath())
	if err != nil {
		return embedded, ""
	}
	sig, err := os.ReadFile(statePath(compatCacheSigName))
	if err != nil {
		return embedded, "cached compatibility manifest has no signature; using the built-in one"
	}
	if err := verifyDetached(data, sig); err != nil {
		return embedded, "cached compatibility manifest failed signature verification; using the built-in one"
	}
	var cached compatManifest
	if err := json.Unmarshal(data, &cached); err != nil {
		return embedded, "cached compatibility manifest is unreadable; using the built-in one"
	}
	if err := validateCompat(&cached); err != nil {
		return embedded, "cached compatibility manifest is not usable (" + err.Error() + "); using the built-in one"
	}
	if cached.ManifestVersion <= embedded.ManifestVersion {
		return embedded, ""
	}
	return &cached, ""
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
}

func fetchCompat(ctx context.Context, rel *ghRelease) (*signedCompat, error) {
	data, err := fetchReleaseBytesContext(ctx, rel, compatCacheName, 1<<20)
	if err != nil {
		return nil, err
	}
	sig, err := fetchReleaseBytesContext(ctx, rel, compatCacheSigName, 1<<16)
	if err != nil {
		return nil, err
	}
	if err := verifyDetached(data, sig); err != nil {
		return nil, err
	}
	var m compatManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("the downloaded compatibility manifest is unreadable: %w", err)
	}
	if err := validateCompat(&m); err != nil {
		return nil, err
	}
	return &signedCompat{m, data, sig}, nil
}

func refreshManifest(cfg *Config, independentOnly bool) (*compatManifest, string, error) {
	var best *signedCompat
	var warnings []string
	var independent bool
	for _, src := range releaseSources(cfg) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		rel, err := latestCompatRelease(ctx, src)
		var candidate *signedCompat
		if rel != nil {
			independent = true
			candidate, err = fetchCompat(ctx, rel)
		}
		cancel()
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", src.Kind, err))
			continue
		}
		if candidate == nil {
			continue
		}
		if best == nil || candidate.manifest.ManifestVersion > best.manifest.ManifestVersion {
			best = candidate
		} else if candidate.manifest.ManifestVersion == best.manifest.ManifestVersion && !reflect.DeepEqual(candidate.manifest, best.manifest) {
			return nil, "", errors.New("mirrors disagree on the same signed manifest version")
		}
	}
	note := strings.Join(warnings, "; ")
	if !independent && !independentOnly {
		rel, _, err := checkLatestRelease(cfg)
		if err != nil {
			return nil, note, err
		}
		best, err = fetchCompat(context.Background(), rel)
		if err != nil {
			return nil, note, err
		}
	}
	if best == nil {
		return nil, note, fmt.Errorf("no verified independent compatibility manifest available (%s)", note)
	}
	// Serialize the final version check and cache write across GUI and CLI.
	f, err := os.OpenFile(statePath("compat.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, note, err
	}
	defer f.Close()
	if err := lockActivity(f, true); err != nil {
		return nil, note, err
	}
	m := &best.manifest
	if old, _ := loadCompat(); old != nil {
		if m.ManifestVersion < old.ManifestVersion {
			return nil, note, fmt.Errorf("refusing a rollback of the manifest from v%d to v%d", old.ManifestVersion, m.ManifestVersion)
		}
		if m.ManifestVersion == old.ManifestVersion {
			if !reflect.DeepEqual(m, old) {
				return nil, note, errors.New("conflicting content for the same manifest version")
			}
			return old, note, nil
		}
	}
	if err := writeFileAtomic(compatCachePath(), best.data, 0o600); err != nil {
		return nil, note, err
	}
	if err := writeFileAtomic(statePath(compatCacheSigName), best.sig, 0o600); err != nil {
		return nil, note, err
	}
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
	if m, _ := loadCompat(); m != nil {
		if c, ok := m.client(version); ok {
			return c.Protocol, true
		}
	}
	if m, err := embeddedCompat(); err == nil {
		if c, ok := m.client(version); ok {
			return c.Protocol, true
		}
	}
	return protocolSpokenBy(version)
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
