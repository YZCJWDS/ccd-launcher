package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
const embeddedCompatJSON = `{
  "schema": 1,
  "manifest_version": 2,
  "issued_at": "2026-12-08T00:00:00Z",
  "min_launcher_version": "1.6.0",
  "clients": [
    {
      "version": "0.3.22",
      "protocol": 30,
      "tested": true,
      "approved": true,
      "min_launcher_version": "1.4.0",
      "release_repo": "sun168567/cc-desk-tunnel",
      "release_tag": "v0.3.22",
      "notes": "Older official release. Only a server that reports protocol 30 accepts it.",
      "assets": [
        {
          "os": "windows",
          "arch": "amd64",
          "name": "ccdt-0.3.22-windows-x64.zip",
          "sha256": "5a1d07cad752df7df9ab54706cb4445d84c0e690a7c5fa7861eb537b4ab9b5ca"
        },
        {
          "os": "linux",
          "arch": "amd64",
          "name": "ccdt-0.3.22-linux-x64.tar.gz",
          "sha256": "5e99b5c6aed900cda4cb3cdf16cac3ead1b248301d64c4801655fb0b93cec3de"
        },
        {
          "os": "linux",
          "arch": "arm64",
          "name": "ccdt-0.3.22-linux-arm64.tar.gz",
          "sha256": "2e4d9e4e8353bad60d6212f07d707765c8980d92196e16d3e2e6af2042769175"
        }
      ]
    },
    {
      "version": "0.3.25",
      "protocol": 32,
      "tested": true,
      "approved": true,
      "min_launcher_version": "1.5.2",
      "release_repo": "sun168567/cc-desk-tunnel",
      "release_tag": "v0.3.25",
      "notes": "The release the deployed server runs (protocol 32).",
      "assets": [
        {
          "os": "windows",
          "arch": "amd64",
          "name": "ccdt-0.3.25-windows-x64.zip",
          "sha256": "c56bdca98f488719e8f92bfe19fc94f4068535e59263319e9f90b8b1d724ca59"
        },
        {
          "os": "linux",
          "arch": "amd64",
          "name": "ccdt-0.3.25-linux-x64.tar.gz",
          "sha256": "4b5ad0ef52fe23bf04b5097477c0e412c86ab8a24e1f0f12534be3c010b494ba"
        },
        {
          "os": "linux",
          "arch": "arm64",
          "name": "ccdt-0.3.25-linux-arm64.tar.gz",
          "sha256": "976f8dbdb6a4b8d5ff407ffba2ab731c021d1ab6068246e222e3dff00a82ffe2"
        },
        {
          "kind": "gui",
          "os": "windows",
          "arch": "amd64",
          "name": "CC-Desk-Tunnel-Setup-0.3.25-x64.exe",
          "sha256": "9f3cad0c46eed3ada370bc8e1c7f1dcefdd774fcce6fdfbb6a576db10b0203c0"
        },
        {
          "kind": "gui",
          "os": "linux",
          "arch": "amd64",
          "name": "CC-Desk-Tunnel-0.3.25-linux-amd64.deb",
          "sha256": "095f3d2eac5fe90c7891760957aee34800aaead94b1abbbd104c44565445e755"
        },
        {
          "kind": "server",
          "name": "cc-desk-tunnel-server-0.3.25.tar.gz",
          "sha256": "63da146703dfa4d79b7a2450b48fcf503cfdcd0832b4c1bc1b1c5960c8e59482"
        }
      ]
    },
    {
      "version": "0.3.27",
      "protocol": 33,
      "tested": false,
      "approved": true,
      "min_launcher_version": "1.6.2",
      "release_repo": "sun168567/cc-desk-tunnel",
      "release_tag": "v0.3.27",
      "notes": "Official 0.3.27 raises the wire protocol to 33. All components must move together. Artifacts verified against the official SHA256SUMS; a runtime handshake with a protocol-33 server is only possible during the coordinated upgrade, so the manifest keeps tested=false until that maintenance window confirms it.",
      "known_issues": [
        "protocol 33: a 0.3.27 client cannot talk to a 0.3.25 server and vice versa",
        "the runtime handshake is confirmed only in the coordinated upgrade window",
        "server upgrade needs an explicitly authorized admin SSH session (never the ccd-tunnel account)"
      ],
      "upgrade_requirement": "Upgrade the server first (official manage.sh upgrade --from), verify /health protocolVersion 33, then every client; keep the 0.3.25 server archive and a data backup for rollback.",
      "assets": [
        {
          "os": "windows",
          "arch": "amd64",
          "name": "ccdt-0.3.27-windows-x64.zip",
          "sha256": "a04036edb2ca8e34b2296d465a4f264f2b6dfc99e67b2508cc14b948915a85a2",
          "size": 147566247
        },
        {
          "os": "linux",
          "arch": "amd64",
          "name": "ccdt-0.3.27-linux-x64.tar.gz",
          "sha256": "21d97ff2f9109a43c1700f5f64f2919b3cff9f4abf3d19f0a0db36a9848db96c",
          "size": 45778881
        },
        {
          "os": "linux",
          "arch": "arm64",
          "name": "ccdt-0.3.27-linux-arm64.tar.gz",
          "sha256": "769e295f1a13c312d0561552db5a57c0a882b6b19d48d73d28950113d6820cf9",
          "size": 45468013
        },
        {
          "kind": "gui",
          "os": "windows",
          "arch": "amd64",
          "name": "CC-Desk-Tunnel-Setup-0.3.27-x64.exe",
          "sha256": "db7f01f545675229e90893bdd12b2ee2ef27330fcc5303de954b586416b71077",
          "size": 226192930
        },
        {
          "kind": "gui",
          "os": "linux",
          "arch": "amd64",
          "name": "CC-Desk-Tunnel-0.3.27-linux-amd64.deb",
          "sha256": "40396010096f26ede36472ffade5e6d3f54ff348291059d58441780fd69ae7ff",
          "size": 135096024
        },
        {
          "kind": "server",
          "name": "cc-desk-tunnel-server-0.3.27.tar.gz",
          "sha256": "2b6355666fd6de9c5bfef2505ef01bbdd814758e1022c77f5a02fb38651d1c0a",
          "size": 2793440
        }
      ]
    }
  ]
}`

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
		if cmp, ok := compareVersions(m.MinLauncherVersion, appVersion); ok && cmp > 0 {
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
		if !strings.HasPrefix(c.ReleaseTag, "v") {
			return fmt.Errorf("compatibility manifest has no release tag for %s", c.Version)
		}
		if len(c.Assets) == 0 {
			return fmt.Errorf("compatibility manifest has no artifacts for %s", c.Version)
		}
		for _, a := range c.Assets {
			if a.Name == "" || strings.ContainsAny(a.Name, `/\`) {
				return fmt.Errorf("compatibility manifest has an invalid artifact name for %s", c.Version)
			}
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
	if cached.ManifestVersion < embedded.ManifestVersion {
		return embedded, ""
	}
	return &cached, ""
}

// refreshCompat downloads and verifies compat.json from the newest launcher
// release, on whichever source answered. The manifest is signed with the same
// Ed25519 key as SHA256SUMS, so the mirror cannot alter it. Failures never
// remove a working manifest.
func refreshCompat(cfg *Config) (*compatManifest, string, error) {
	rel, warnings, err := latestCompatRelease(cfg)
	if err != nil {
		return nil, "", err
	}
	note := strings.Join(warnings, "; ")
	data, err := fetchReleaseBytes(rel, compatCacheName, 1<<20)
	if err != nil {
		return nil, note, err
	}
	sig, err := fetchReleaseBytes(rel, compatCacheSigName, 1<<16)
	if err != nil {
		return nil, note, err
	}
	if err := verifyDetached(data, sig); err != nil {
		return nil, note, err
	}
	var m compatManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, note, fmt.Errorf("the downloaded compatibility manifest is unreadable: %w", err)
	}
	if err := validateCompat(&m); err != nil {
		return nil, note, err
	}
	if old, _ := loadCompat(); old != nil && m.ManifestVersion < old.ManifestVersion {
		return nil, note, fmt.Errorf("the downloaded compatibility manifest (v%d) is older than the one in force (v%d) — refusing a rollback of the manifest", m.ManifestVersion, old.ManifestVersion)
	}
	if err := writeFileAtomic(compatCachePath(), data, 0o600); err != nil {
		return nil, note, err
	}
	if err := writeFileAtomic(statePath(compatCacheSigName), sig, 0o600); err != nil {
		return nil, note, err
	}
	return &m, note, nil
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
		if c.Tested && c.Approved {
			return c, true, nil
		}
	}
	best := matching[0]
	var why []string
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

// clientProtocol returns the protocol an official release speaks, preferring
// the verified manifest and falling back to the static official history.
func clientProtocol(version string) (int, bool) {
	if m, _ := loadCompat(); m != nil {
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

func saveClientState(st clientState) {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_ = writeFileAtomic(clientStatePath(), append(data, '\n'), 0o600)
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
			if v := ccdtVersion(cand); v != "" {
				ic.GUIPath, ic.GUIVer = cand, v
				break
			}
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
	if runtime.GOOS == "windows" {
		var out []string
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			out = append(out,
				filepath.Join(local, "Programs", "CC Desk Tunnel", "resources", "ccdt", "ccdt.cmd"),
				filepath.Join(local, "Programs", "CC Desk Tunnel", "resources", "ccdt", "bin", "ccdt.cmd"),
			)
		}
		return out
	}
	return []string{"/opt/CC Desk Tunnel/resources/ccdt/bin/ccdt"}
}

// officialArchiveURL builds the download URL from the manifest, not from a
// redirect or a mirror: repository and tag are validated, the name is a plain
// file name.
func officialAssetURL(c compatClient, name string) (string, error) {
	a, ok := assetByName(c, name)
	if !ok {
		return "", fmt.Errorf("official %s does not publish %s", c.Version, name)
	}
	return officialArchiveURL(c, a)
}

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
	if busy, why := interactiveSessionBusy(); busy {
		outf("[!] %s\n", why)
		return 1
	}
	if opts.clientRollback {
		return runClientRollback(cfg, log)
	}
	unlock, err := acquireUpdateLock()
	if err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	defer unlock()
	_ = migrateConfig(cfg)

	// Another client may be using the shared tunnel right now. Replacing the
	// official program files does not stop it, but the user should know: this
	// command never ends anyone else's tunnel and never kills a client.
	if leasePath, _ := leasePaths(cfg.localPort()); leasePath != "" {
		if lease, ok := readTunnelLease(leasePath); ok {
			if holders := pruneHolders(lease.Holders, 0, lease.HolderStarts); len(holders) > 0 {
				outf("[i] the shared tunnel on 127.0.0.1:%s is currently in use by %d client(s).\n", cfg.localPort(), len(holders))
				outln("    this command replaces program files only: no tunnel is closed and no client is stopped.")
				outln("    a client that is running right now keeps its loaded copy until it exits.")
			}
		}
	}

	outln("[1/5] installed official clients")
	ic := detectClientsFunc()
	if ic.CLIPath == "" {
		outln("    ccdt   : NOT installed")
	} else {
		outf("    ccdt   : %s (v%s)\n", ic.CLIPath, orUnknownVersion(ic.CLIVer))
	}
	if ic.GUIPath != "" {
		outf("    GUI    : %s (v%s)\n", ic.GUIPath, orUnknownVersion(ic.GUIVer))
	}

	outln("[2/5] server protocol (read-only probe through the existing tunnel)")
	proto, perr := probeServerProtocolFunc(cfg)
	if perr != nil {
		outf("[!] %v\n", perr)
		outln("    the installed client is left exactly as it is; run `ccd -check` for details")
		return 1
	}
	outf("    server speaks protocol %d\n", proto)

	outln("[3/5] compatibility manifest")
	manifest, note, err := refreshCompatFunc(cfg)
	if err != nil {
		manifest, _ = loadCompat()
		outf("[i] could not refresh the signed manifest (%v); using the verified local one\n", err)
	} else {
		outln("[+] signed compatibility manifest refreshed and verified (Ed25519)")
	}
	if note != "" {
		outf("[i] %s\n", note)
	}
	if manifest == nil {
		outln("[!] no usable compatibility manifest — nothing is installed")
		return 1
	}

	var target compatClient
	if opts.clientTo != "" {
		c, ok := manifest.client(opts.clientTo)
		if !ok {
			outf("[!] official %s is not in the verified compatibility manifest — refusing\n", opts.clientTo)
			return 1
		}
		if !c.Tested || !c.Approved {
			outf("[!] official %s is in the manifest but is %s — refusing\n", c.Version, approvalState(c))
			return 1
		}
		if c.Protocol != proto {
			outf("[!] official %s speaks protocol %d, the server speaks %d — installing it would break the handshake\n", c.Version, c.Protocol, proto)
			return 1
		}
		target = c
		outf("[i] explicit target requested: official %s (protocol %d)\n", c.Version, c.Protocol)
	} else {
		c, usable, serr := selectClientForProtocol(manifest, proto)
		if serr != nil {
			outf("[!] %v\n", serr)
			if c.Version != "" && c.Protocol == proto {
				outf("    %s: %s\n", c.Version, c.Notes)
				if c.UpgradeRequirement != "" {
					outf("    upgrade requirement: %s\n", c.UpgradeRequirement)
				}
			}
			return 1
		}
		_ = usable
		target = c
	}

	outf("    target : official %s (protocol %d, %s)\n", target.Version, target.Protocol, target.ReleaseTag)
	if target.Notes != "" {
		outf("    notes  : %s\n", target.Notes)
	}
	for _, issue := range target.KnownIssues {
		outf("    known issue: %s\n", issue)
	}

	// Already correct? Then do not touch the installation.
	shared := cliSharedWithGUI(ic)
	needCLI := !shared && ic.CLIVer != target.Version
	needGUI := ic.GUIVer != "" && ic.GUIVer != target.Version
	if !needCLI && !needGUI {
		outf("[+] official %s is already installed — nothing to do.\n", target.Version)
		pinClientVersion(cfg, target.Version)
		return 0
	}
	if shared {
		outf("[i] the CLI is the desktop client's own ccdt (%s); the desktop package is upgraded instead of installing a second copy\n", ic.CLIPath)
	}
	if ic.CLIVer != "" {
		if cmp, ok := compareVersions(ic.CLIVer, target.Version); ok {
			if cmp > 0 && opts.clientTo == "" {
				outf("[!] the installed ccdt %s is newer than the compatible %s.\n", ic.CLIVer, target.Version)
				outln("    automatic downgrade is refused. If the newer client is really the one you want, upgrade the SERVER first;")
				outln("    to force a downgrade, name the version explicitly: ccd update --client --to " + target.Version)
				return 1
			}
		}
	}

	outln("[4/5] download and verify the official artifacts")
	dir, err := ensureStateDir()
	if err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	tmpDir, err := os.MkdirTemp(dir, ".ccd-client-")
	if err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	defer os.RemoveAll(tmpDir)
	fetch := func(a compatAsset) (string, error) {
		url, err := officialArchiveURL(target, a)
		if err != nil {
			return "", err
		}
		outf("    %s\n", url)
		dst := filepath.Join(tmpDir, a.Name)
		size, gotSHA, err := downloadToFile(url, dst, maxReleaseDownloadBytes)
		if err != nil {
			return "", err
		}
		if a.Size > 0 && size != a.Size {
			return "", fmt.Errorf("downloaded %d bytes, the manifest lists %d — ABORTED", size, a.Size)
		}
		if !strings.EqualFold(gotSHA, a.SHA256) {
			return "", fmt.Errorf("SHA256 mismatch for %s: got %s, manifest says %s — ABORTED", a.Name, gotSHA, a.SHA256)
		}
		outf("[+] SHA256 verified: %s (%d bytes)\n", gotSHA, size)
		return dst, nil
	}
	guiPath := ""
	if needGUI {
		a, ok := target.guiAssetFor(runtime.GOOS, runtime.GOARCH)
		if !ok {
			outf("[!] the manifest has no desktop installer for %s/%s\n", runtime.GOOS, runtime.GOARCH)
			return 1
		}
		if guiPath, err = fetch(a); err != nil {
			outf("[!] %v\n    nothing was installed\n", err)
			return 1
		}
	}
	cliPath := ""
	if needCLI {
		a, ok := target.assetFor(runtime.GOOS, runtime.GOARCH)
		if !ok {
			outf("[!] the manifest has no official artifact for %s/%s\n", runtime.GOOS, runtime.GOARCH)
			return 1
		}
		if cliPath, err = fetch(a); err != nil {
			outf("[!] %v\n    nothing was installed\n", err)
			return 1
		}
	}

	outln("[5/5] install (the official installers)")
	previous := ic.CLIVer
	if needGUI {
		outf("[*] installing the official desktop client %s (it carries its own ccdt)\n", target.Version)
		if err := installGUIFunc(guiPath); err != nil {
			outf("[!] the desktop installer failed: %v\n", err)
			outln("    the previous installation is left in place; nothing was pinned")
			return 1
		}
		afterGUI := detectClientsFunc()
		if afterGUI.GUIVer != "" && afterGUI.GUIVer != target.Version {
			outf("[!] after installation the desktop client carries ccdt %s, expected %s\n", afterGUI.GUIVer, target.Version)
			return 1
		}
		if cliSharedWithGUI(afterGUI) || afterGUI.CLIVer == target.Version {
			needCLI = false
		}
	}
	if needCLI {
		if err := installOfficialArchiveFunc(cliPath); err != nil {
			outf("[!] the official installer failed: %v\n", err)
			outln("    the previous installation is left in place; nothing was pinned")
			return 1
		}
	}
	after := detectClientsFunc()
	if after.CLIVer != "" && after.CLIVer != target.Version && !cliSharedWithGUI(after) {
		outf("[!] after installation ccdt reports %s, expected %s\n", orUnknownVersion(after.CLIVer), target.Version)
		outln("    run `ccd update --client --to <version>` to reinstall a known version; the login state is untouched")
		return 1
	}
	if after.GUIVer != "" && after.GUIVer != target.Version {
		outf("[!] the desktop client still carries ccdt %s, expected %s\n", after.GUIVer, target.Version)
		return 1
	}
	outf("[+] official %s installed and verified (ccdt %s, GUI %s)\n", target.Version, orUnknownVersion(after.CLIVer), orUnknownVersion(after.GUIVer))
	pinClientVersion(cfg, target.Version)
	saveClientState(clientState{
		InstalledVersion: target.Version,
		PreviousVersion:  previous,
		Protocol:         target.Protocol,
		InstalledAt:      nowFunc().UTC().Format(time.RFC3339),
	})
	outln("[i] login state, saved connections and GUI settings were not touched (the official installers only replace program files)")
	outln("[i] rollback: ccd update --client --rollback  (only to a version that speaks the same server protocol)")
	log.logf("official client updated %s -> %s (protocol %d)", previous, target.Version, target.Protocol)
	return 0
}

// runClientRollback installs the previously recorded official client version.
func runClientRollback(cfg *Config, log *Logger) int {
	st := loadClientState()
	if st.PreviousVersion == "" {
		outln("[!] no previous official client version is recorded; nothing to roll back to")
		return 1
	}
	cur := detectClientsFunc().CLIVer
	if cur != "" && cur != st.PreviousVersion {
		if cmp, ok := compareVersions(st.PreviousVersion, cur); ok && cmp >= 0 {
			outf("[!] the recorded previous version %s is not older than the installed %s — that would be an upgrade, use `ccd update --client`\n", st.PreviousVersion, cur)
			return 1
		}
	}
	outln("[*] rolling the official client back to " + st.PreviousVersion)
	prev := options{clientTo: st.PreviousVersion}
	return runClientUpdate(cfg, log, &prev)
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

// pinClientVersion records the chosen version in the config (atomic write,
// unknown fields preserved). The running launcher keeps working even if this
// write fails; the pin only affects the next start.
func pinClientVersion(cfg *Config, version string) {
	if cfg == nil || cfg.ExpectedCcdtVer == version {
		return
	}
	cfg.ExpectedCcdtVer = version
	cfg.ReleaseVersion = version
	if err := saveConfig(cfg); err != nil {
		outf("[i] could not record the pinned version in %s: %v\n", configPath(), err)
		return
	}
	outf("[+] pinned official client %s in %s\n", version, configPath())
}
