package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// ---------- manifest ----------

func TestEmbeddedManifestIsValidAndCoversTheDeployment(t *testing.T) {
	m, err := embeddedCompat()
	if err != nil {
		t.Fatalf("the built-in manifest must be valid: %v", err)
	}
	if m.ManifestVersion < 1 {
		t.Fatal("the built-in manifest needs a version")
	}
	for _, proto := range []int{30, 32, 33, 34, 35, 36, 37, 38} {
		if _, _, err := selectClientForProtocol(m, proto); err != nil && !strings.Contains(err.Error(), "not tested") && !strings.Contains(err.Error(), "not approved") {
			t.Fatalf("protocol %d should be known: %v", proto, err)
		}
	}
	c, ok := m.client("0.3.25")
	if !ok || c.Protocol != 32 || !c.Tested || !c.Approved {
		t.Fatalf("0.3.25 must be the approved protocol-32 client: %+v", c)
	}
	c27, ok := m.client("0.3.27")
	if !ok {
		t.Fatal("0.3.27 must be recorded")
	}
	if c27.Protocol != 33 || c27.Tested || c27.Approved {
		t.Fatalf("0.3.27 is known, not tested or approved: %+v", c27)
	}
	if c27.UpgradeRequirement == "" {
		t.Fatal("0.3.27 must state the upgrade requirement")
	}
	if _, ok := c27.assetFor("windows", "amd64"); !ok {
		t.Fatal("0.3.27 needs the Windows artifact")
	}
	if _, ok := c27.assetFor("linux", "arm64"); !ok {
		t.Fatal("0.3.27 needs the linux/arm64 artifact")
	}
	c33, ok := m.client("0.3.33")
	if !ok || c33.Protocol != 38 || c33.Tested || c33.Approved {
		t.Fatalf("0.3.33 must be recognized as protocol 38 without enabling installation: %+v", c33)
	}
	if _, ok := c33.assetFor("windows", "amd64"); !ok {
		t.Fatal("0.3.33 needs a pinned Windows CLI artifact")
	}
	if _, ok := c33.assetFor("linux", "arm64"); !ok {
		t.Fatal("0.3.33 needs a pinned Linux ARM64 CLI artifact")
	}
	for _, version := range []string{"0.3.31", "0.3.32"} {
		c, ok := m.client(version)
		if !ok || !c.RecognitionOnly || c.Tested || c.Approved || len(c.Assets) != 0 {
			t.Fatalf("%s must be a recognition-only protocol record: %+v", version, c)
		}
	}
	if defaultVer != "0.3.33" {
		t.Fatalf("fresh-device bootstrap should select 0.3.33, got %s", defaultVer)
	}
	for _, asset := range c33.Assets {
		if asset.Kind == "gui" || asset.Kind == "server" {
			continue
		}
		if pinnedOfficialChecksums[asset.Name] != asset.SHA256 {
			t.Fatalf("offline checksum differs from signed-manifest checksum for %s", asset.Name)
		}
	}
}

func TestSelectClientForProtocol(t *testing.T) {
	m, err := embeddedCompat()
	if err != nil {
		t.Fatal(err)
	}
	c, usable, err := selectClientForProtocol(m, 32)
	if err != nil || !usable || c.Version != "0.3.25" {
		t.Fatalf("protocol 32 -> 0.3.25, got %+v usable=%v err=%v", c, usable, err)
	}
	c, usable, err = selectClientForProtocol(m, 30)
	if err != nil || !usable || c.Version != "0.3.22" {
		t.Fatalf("protocol 30 -> 0.3.22, got %+v usable=%v err=%v", c, usable, err)
	}
	c, usable, err = selectClientForProtocol(m, 33)
	if err == nil || usable {
		t.Fatalf("protocol 33 must not be auto-selected: %+v usable=%v", c, usable)
	}
	if c.Version != "0.3.27" || !strings.Contains(err.Error(), "not tested") {
		t.Fatalf("the untested candidate should be named: %+v %v", c, err)
	}
	c, usable, err = selectClientForProtocol(m, 38)
	if err == nil || usable || c.Version != "0.3.33" || !strings.Contains(err.Error(), "not tested") {
		t.Fatalf("protocol 38 must be recognized but remain unapproved: %+v usable=%v err=%v", c, usable, err)
	}
	c, usable, err = selectClientForProtocol(m, 37)
	if err == nil || usable || c.Version != "0.3.31" {
		t.Fatalf("protocol 37 must be recognized but remain unapproved: %+v usable=%v err=%v", c, usable, err)
	}
	if _, _, err := selectClientForProtocol(m, 99); err == nil {
		t.Fatal("an unknown protocol must be refused, not guessed")
	}
	if _, _, err := selectClientForProtocol(m, 0); err == nil {
		t.Fatal("an unknown server protocol must be refused")
	}
}

func TestCompatManifestValidation(t *testing.T) {
	base := func() *compatManifest {
		m, err := embeddedCompat()
		if err != nil {
			t.Fatal(err)
		}
		first, _ := m.client("0.3.22")
		clients := []compatClient{first}
		for _, c := range m.Clients {
			if c.Version != first.Version {
				clients = append(clients, c)
			}
		}
		m.Clients = clients
		return m
	}
	cases := []struct {
		name   string
		mutate func(*compatManifest)
		want   string
	}{
		{"schema", func(m *compatManifest) { m.Schema = 2 }, "schema"},
		{"version", func(m *compatManifest) { m.Sequence = 0; m.ManifestVersion = 0 }, "no version"},
		{"expired", func(m *compatManifest) { m.ExpiresAt = "2020-01-01T00:00:00Z" }, "expired"},
		{"future launcher", func(m *compatManifest) { m.MinLauncherVersion = "99.0.0" }, "needs launcher"},
		{"no clients", func(m *compatManifest) { m.Clients = nil }, "no official clients"},
		{"bad version", func(m *compatManifest) { m.Clients[0].Version = "0.3" }, "invalid client version"},
		{"no protocol", func(m *compatManifest) { m.Clients[0].Protocol = 0 }, "no protocol"},
		{"foreign repo", func(m *compatManifest) { m.Clients[0].ReleaseRepo = "evil/mirror" }, "not the official repository"},
		{"no tag", func(m *compatManifest) { m.Clients[0].ReleaseTag = "main" }, "no release tag"},
		{"no assets", func(m *compatManifest) { m.Clients[0].Assets = nil }, "no artifacts"},
		{"short sha", func(m *compatManifest) { m.Clients[0].Assets[0].SHA256 = "abcd" }, "full SHA256"},
		{"path name", func(m *compatManifest) { m.Clients[0].Assets[0].Name = "../evil" }, "invalid artifact name"},
		{"platform", func(m *compatManifest) { m.Clients[0].Assets[0].OS = "plan9" }, "unsupported platform"},
		{"duplicate", func(m *compatManifest) { m.Clients = append(m.Clients, m.Clients[0]) }, "twice"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := base()
			tc.mutate(m)
			err := validateCompat(m)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
}

func TestLoadCompatPrefersSignedCacheAndIgnoresTampering(t *testing.T) {
	testHome(t)
	priv := newTestSigner(t)
	m, _ := embeddedCompat()
	m.ManifestVersion = 7
	m.Sequence = 8
	m.Clients[1].Notes = "cached copy"
	body, _ := json.Marshal(m)
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(compatCachePath(), body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath(compatCacheSigName), signBytes(priv, body), 0o600); err != nil {
		t.Fatal(err)
	}
	got, note := loadCompat()
	if note != "" {
		t.Fatalf("unexpected note: %s", note)
	}
	if got.Sequence != 8 || got.Clients[1].Notes != "cached copy" {
		t.Fatalf("the signed cache should win: %+v", got)
	}

	// Import preserved the signed snapshot. Editing the obsolete source file
	// must not roll the accepted sequence back to bootstrap.
	tampered := bytes.Replace(body, []byte("cached copy"), []byte("evil copy"), 1)
	if err := os.WriteFile(compatCachePath(), tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	got, note = loadCompat()
	if got == nil || note != "" || got.Sequence != 8 || got.Clients[1].Notes != "cached copy" {
		t.Fatalf("tampering with legacy source replaced the committed snapshot: manifest=%+v note=%q", got, note)
	}

	// A foreign signature on the obsolete source cannot replace it either.
	if err := os.WriteFile(compatCachePath(), body, 0o600); err != nil {
		t.Fatal(err)
	}
	_, rogue, _ := ed25519.GenerateKey(rand.Reader)
	if err := os.WriteFile(statePath(compatCacheSigName), signBytes(rogue, body), 0o600); err != nil {
		t.Fatal(err)
	}
	got, note = loadCompat()
	if got == nil || note != "" || got.Sequence != 8 || got.Clients[1].Notes != "cached copy" {
		t.Fatalf("foreign legacy source replaced the committed snapshot: manifest=%+v note=%q", got, note)
	}
	if err := os.WriteFile(compatBundlePath(), tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, note = loadCompat(); got != nil || note == "" {
		t.Fatal("corrupted protected legacy snapshot fell back instead of refusing")
	}
}

func TestLoadCompatIgnoresAnOlderCachedManifest(t *testing.T) {
	testHome(t)
	priv := newTestSigner(t)
	m, _ := embeddedCompat()
	m.ManifestVersion = 3
	m.Sequence = 3
	m.Clients = m.Clients[:3]
	body, _ := json.Marshal(m)
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(compatCachePath(), body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath(compatCacheSigName), signBytes(priv, body), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ := loadCompat(); got.Sequence != 7 {
		t.Fatalf("got sequence %d", got.Sequence)
	}
	if p, ok := clientProtocol("0.3.30"); !ok || p != 36 {
		t.Fatalf("older cache hid 0.3.30: %d", p)
	}
}

func TestRefreshCompatVerifiesSignatureExpiryAndRollback(t *testing.T) {
	testHome(t)
	priv := newTestSigner(t)
	m, _ := embeddedCompat()
	m.ManifestVersion = 0
	m.Sequence = 8
	bundle := makeTestCompatBundle(t, priv, m)
	f := newFakeGiteeRelease(t, "compat-8", map[string][]byte{compatBundleName: bundle})
	cfg := updateCfgGitee()

	got, note, err := refreshCompat(cfg)
	if err != nil || note != "" {
		t.Fatalf("refresh failed: %v %s", err, note)
	}
	if got.Sequence != 8 {
		t.Fatalf("got sequence %d", got.Sequence)
	}
	if _, err := os.Stat(compatBundlePath()); err != nil {
		t.Fatal("the verified manifest was not cached")
	}

	// An older manifest version is a rollback attempt.
	m.Sequence = 7
	bundle2 := makeTestCompatBundle(t, priv, m)
	f.files[compatBundleName] = bundle2
	if _, _, err := refreshCompat(cfg); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("a manifest rollback must be refused, got %v", err)
	}

	// Expired manifest.
	m.Sequence = 9
	m.ExpiresAt = "2020-01-01T00:00:00Z"
	bundle3 := makeTestCompatBundle(t, priv, m)
	f.files[compatBundleName] = bundle3
	if _, _, err := refreshCompat(cfg); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("an expired manifest must be refused, got %v", err)
	}

	// Wrong signature.
	_, rogue, _ := ed25519.GenerateKey(rand.Reader)
	f.files[compatBundleName] = makeTestCompatBundle(t, rogue, m)
	if _, _, err := refreshCompat(cfg); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("a bad signature must be refused, got %v", err)
	}
}

// ---------- client update ----------

type clientFixture struct {
	cfg       *Config
	installed *installedClients
	installs  []string
	downloads []string
	restore   func()
}

// newClientFixture wires the client-update hooks: a fixed server protocol, a
// manifest served without network, fake detection and a fake installer.
func newClientFixture(t *testing.T, protocol int, installed installedClients) *clientFixture {
	t.Helper()
	testHome(t)
	f := &clientFixture{cfg: updateCfg(), installed: &installed}
	oldConfirm := confirmUpgradeFunc
	confirmUpgradeFunc = func(string) bool { return true }
	t.Cleanup(func() { confirmUpgradeFunc = oldConfirm })
	oldDetect, oldInstall := detectClientsFunc, installOfficialArchiveFunc
	oldProbe, oldRefresh := probeServerProtocolFunc, refreshCompatFunc
	detectClientsFunc = func() installedClients { return *f.installed }
	installOfficialArchiveFunc = func(archive string) error {
		f.installs = append(f.installs, archive)
		return nil
	}
	probeServerProtocolFunc = func(*Config) (int, error) {
		if protocol <= 0 {
			return 0, errors.New("tunnel not healthy")
		}
		return protocol, nil
	}
	refreshCompatFunc = func(*Config) (*compatManifest, string, error) {
		m, err := embeddedCompat()
		return m, "", err
	}
	f.restore = func() {
		detectClientsFunc, installOfficialArchiveFunc = oldDetect, oldInstall
		probeServerProtocolFunc, refreshCompatFunc = oldProbe, oldRefresh
	}
	t.Cleanup(f.restore)
	return f
}

func TestClientUpdateIsIdempotentWhenTheRightVersionIsInstalled(t *testing.T) {
	buf := captureOutput(t)
	f := newClientFixture(t, 32, installedClients{CLIPath: "/usr/bin/ccdt", CLIVer: "0.3.25"})
	if code := runClientUpdate(f.cfg, nil, &options{clientUpdate: true}); code != 0 {
		t.Fatalf("idempotent update failed: %d\n%s", code, buf.String())
	}
	if len(f.installs) != 0 {
		t.Fatalf("the official client was reinstalled: %v", f.installs)
	}
	if !strings.Contains(buf.String(), "already installed") {
		t.Fatalf("expected an explicit no-op:\n%s", buf.String())
	}
}

func TestClientUpdateInstallsTheVerifiedArtifact(t *testing.T) {
	buf := captureOutput(t)
	f := newClientFixture(t, 32, installedClients{CLIPath: "/usr/bin/ccdt", CLIVer: "0.3.22"})
	archive := []byte("official archive fixture")
	name, err := assetNameFor(runtime.GOOS, runtime.GOARCH, "0.3.25")
	if err != nil {
		t.Skip("this platform has no official client artifact")
	}
	m, _ := embeddedCompat()
	c, _ := m.client("0.3.25")
	c.Assets = []compatAsset{{OS: runtime.GOOS, Arch: runtime.GOARCH, Name: name, SHA256: sha256Hex(archive), Size: int64(len(archive))}}
	m.Clients[1] = c
	refreshCompatFunc = func(*Config) (*compatManifest, string, error) { return m, "", nil }
	fake := newFakeRelease(t, "v0.3.25", map[string][]byte{name: archive})
	oldBase := officialDownloadBaseFunc
	officialDownloadBaseFunc = func(string, string) string { return fake.srv.URL + "/download/" }
	t.Cleanup(func() { officialDownloadBaseFunc = oldBase })

	// Detection returns the old version first, the new one after installing.
	calls := 0
	detectClientsFunc = func() installedClients {
		calls++
		if len(f.installs) == 0 {
			return installedClients{CLIPath: "/usr/bin/ccdt", CLIVer: "0.3.22"}
		}
		return installedClients{CLIPath: "/usr/bin/ccdt", CLIVer: "0.3.25"}
	}

	if err := os.MkdirAll(filepath.Dir(configPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath(), []byte(`{"expected_ccdt_version":"0.3.22","future_field":"keep"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, _ := loadConfig()

	if code := runClientUpdate(loaded, nil, &options{clientUpdate: true}); code != 0 {
		t.Fatalf("client update failed: %d\n%s", code, buf.String())
	}
	if len(f.installs) != 1 {
		t.Fatalf("the official installer should run once: %v", f.installs)
	}
	if !strings.Contains(buf.String(), "SHA256 verified") {
		t.Fatalf("the digest should be verified://n%s", buf.String())
	}
	data, _ := os.ReadFile(configPath())
	if !strings.Contains(string(data), `"expected_ccdt_version": "0.3.25"`) {
		t.Fatalf("the pin was not recorded: %s", data)
	}
	if !strings.Contains(string(data), "future_field") {
		t.Fatalf("an unknown config field was lost: %s", data)
	}
	st := loadClientState()
	if st.InstalledVersion != "0.3.25" || st.PreviousVersion != "0.3.22" {
		t.Fatalf("unexpected client state: %+v", st)
	}
}

func TestClientUpdateRefusesSHA256Mismatch(t *testing.T) {
	buf := captureOutput(t)
	f := newClientFixture(t, 32, installedClients{CLIPath: "/usr/bin/ccdt", CLIVer: "0.3.22"})
	m, _ := embeddedCompat()
	archive := []byte("official archive fixture")
	hostAsset := compatAsset{OS: runtime.GOOS, Arch: runtime.GOARCH, Name: "ccdt-0.3.25-test.tar.gz", SHA256: strings.Repeat("00", 32)}
	m.Clients[1].Assets = []compatAsset{hostAsset}
	fake := newFakeRelease(t, "v0.3.25", map[string][]byte{hostAsset.Name: archive})
	oldBase := officialDownloadBaseFunc
	officialDownloadBaseFunc = func(string, string) string { return fake.srv.URL + "/download/" }
	t.Cleanup(func() { officialDownloadBaseFunc = oldBase })
	refreshCompatFunc = func(*Config) (*compatManifest, string, error) { return m, "", nil }

	if code := runClientUpdate(f.cfg, nil, &options{clientUpdate: true}); code == 0 {
		t.Fatalf("a digest mismatch must abort:\n%s", buf.String())
	}
	if len(f.installs) != 0 {
		t.Fatal("the installer ran despite a digest mismatch")
	}
	if !strings.Contains(buf.String(), "SHA256 mismatch") {
		t.Fatalf("the reason should be explicit:\n%s", buf.String())
	}
}

func TestClientUpdateRefusesUnknownProtocol(t *testing.T) {
	buf := captureOutput(t)
	f := newClientFixture(t, 99, installedClients{CLIVer: "0.3.25"})
	if code := runClientUpdate(f.cfg, nil, &options{clientUpdate: true}); code == 0 {
		t.Fatalf("an unknown server protocol must be refused:\n%s", buf.String())
	}
	if len(f.installs) != 0 {
		t.Fatal("nothing should be installed for an unknown protocol")
	}
}

func TestClientUpdateRefusesUnapprovedOfficialVersion(t *testing.T) {
	buf := captureOutput(t)
	f := newClientFixture(t, 33, installedClients{CLIVer: "0.3.25"})
	if code := runClientUpdate(f.cfg, nil, &options{clientUpdate: true}); code == 0 {
		t.Fatalf("an unapproved official version must not be installed:\n%s", buf.String())
	}
	if len(f.installs) != 0 {
		t.Fatal("0.3.27 must not be installed while it is untested/unapproved")
	}
	if !strings.Contains(buf.String(), "upgrade requirement") && !strings.Contains(buf.String(), "not approved") {
		t.Fatalf("the reason should be explicit:\n%s", buf.String())
	}
}

func TestClientUpdateRefusesAutomaticDowngrade(t *testing.T) {
	buf := captureOutput(t)
	f := newClientFixture(t, 32, installedClients{CLIPath: "/usr/bin/ccdt", CLIVer: "0.3.27"})
	if code := runClientUpdate(f.cfg, nil, &options{clientUpdate: true}); code == 0 {
		t.Fatalf("an automatic downgrade must be refused:\n%s", buf.String())
	}
	if len(f.installs) != 0 {
		t.Fatal("the client was downgraded without --to")
	}
	if !strings.Contains(buf.String(), "--to") {
		t.Fatalf("the explicit downgrade path should be named:\n%s", buf.String())
	}
}

func TestClientUpdateOfflineKeepsTheInstalledClient(t *testing.T) {
	buf := captureOutput(t)
	f := newClientFixture(t, 0, installedClients{CLIVer: "0.3.25"}) // probe fails
	if code := runClientUpdate(f.cfg, nil, &options{clientUpdate: true}); code == 0 {
		t.Fatalf("an update without a confirmed protocol must fail:\n%s", buf.String())
	}
	if len(f.installs) != 0 {
		t.Fatal("nothing may be installed without a confirmed server protocol")
	}
	if !strings.Contains(buf.String(), "left exactly as it is") {
		t.Fatalf("the outcome should be explicit:\n%s", buf.String())
	}
}

func TestClientRollbackUsesTheRecordedVersion(t *testing.T) {
	buf := captureOutput(t)
	f := newClientFixture(t, 32, installedClients{CLIPath: "/usr/bin/ccdt", CLIVer: "0.3.27"})
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	saveClientState(clientState{InstalledVersion: "0.3.27", PreviousVersion: "0.3.25"})
	m, _ := embeddedCompat()
	archive := []byte("official archive fixture")
	hostAsset := compatAsset{OS: runtime.GOOS, Arch: runtime.GOARCH, Name: "ccdt-0.3.25-test.tar.gz", SHA256: sha256Hex(archive), Size: int64(len(archive))}
	c25, _ := m.client("0.3.25")
	c25.Assets = []compatAsset{hostAsset}
	m.Clients[1] = c25
	fake := newFakeRelease(t, "v0.3.25", map[string][]byte{hostAsset.Name: archive})
	oldBase := officialDownloadBaseFunc
	officialDownloadBaseFunc = func(string, string) string { return fake.srv.URL + "/download/" }
	t.Cleanup(func() { officialDownloadBaseFunc = oldBase })
	refreshCompatFunc = func(*Config) (*compatManifest, string, error) { return m, "", nil }
	calls := 0
	detectClientsFunc = func() installedClients {
		calls++
		if len(f.installs) == 0 {
			return installedClients{CLIPath: "/usr/bin/ccdt", CLIVer: "0.3.27"}
		}
		return installedClients{CLIPath: "/usr/bin/ccdt", CLIVer: "0.3.25"}
	}

	if code := runClientUpdate(f.cfg, nil, &options{clientUpdate: true, clientRollback: true}); code != 0 {
		t.Fatalf("client rollback failed: %d\n%s", code, buf.String())
	}
	if len(f.installs) != 1 {
		t.Fatalf("the official installer should run once: %v", f.installs)
	}
}

func TestClientRollbackRefusesWithoutRecordedVersion(t *testing.T) {
	buf := captureOutput(t)
	f := newClientFixture(t, 32, installedClients{CLIVer: "0.3.25"})
	if code := runClientUpdate(f.cfg, nil, &options{clientUpdate: true, clientRollback: true}); code == 0 {
		t.Fatalf("rollback without a record must fail:\n%s", buf.String())
	}
}

// ---------- protocol lookup ----------

func TestClientProtocolUsesTheManifest(t *testing.T) {
	testHome(t)
	if p, ok := clientProtocol("0.3.27"); !ok || p != 33 {
		t.Fatalf("0.3.27 must speak 33, got %d ok=%v", p, ok)
	}
	if p, ok := clientProtocol("0.3.25"); !ok || p != 32 {
		t.Fatalf("0.3.25 must speak 32, got %d ok=%v", p, ok)
	}
	for _, v := range []struct {
		version  string
		protocol int
	}{{"0.3.31", 37}, {"0.3.32", 38}, {"0.3.33", 38}} {
		if p, ok := clientProtocol(v.version); !ok || p != v.protocol {
			t.Fatalf("%s must speak %d, got %d ok=%v", v.version, v.protocol, p, ok)
		}
	}
	if _, ok := clientProtocol("0.1.0"); ok {
		t.Fatal("an unknown release must not be guessed")
	}
}

func TestOfficialArchiveURLIsBuiltFromValidatedFields(t *testing.T) {
	c := compatClient{ReleaseRepo: defaultRepo, ReleaseTag: "v0.3.25"}
	a := compatAsset{Name: "ccdt-0.3.25-linux-x64.tar.gz"}
	url, err := officialArchiveURL(c, a)
	if err != nil || !strings.HasPrefix(url, "https://github.com/"+defaultRepo+"/releases/download/v0.3.25/") {
		t.Fatalf("unexpected url %q err=%v", url, err)
	}
	c.ReleaseRepo = "evil/mirror"
	if _, err := officialArchiveURL(c, a); err == nil {
		t.Fatal("a foreign repository must be refused")
	}
	c.ReleaseRepo = defaultRepo
	a.Name = "../../etc/passwd"
	if _, err := officialArchiveURL(c, a); err == nil {
		t.Fatal("a path-like artifact name must be refused")
	}
}

func TestManifestExpiryIsEnforcedOnUse(t *testing.T) {
	m, _ := embeddedCompat()
	m.ExpiresAt = time.Now().Add(-time.Hour).Format(time.RFC3339)
	if err := validateCompat(m); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("an expired manifest must not be usable, got %v", err)
	}
}

func TestClientUpdateStopsWhenTheSharedTunnelIsInUse(t *testing.T) {
	buf := captureOutput(t)
	f := newClientFixture(t, 32, installedClients{CLIPath: "/usr/bin/ccdt", CLIVer: "0.3.25"})
	path, _ := leasePaths(f.cfg.localPort())
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	lease := tunnelLease{Version: leaseVersion, Port: f.cfg.localPort(), Holders: []int{os.Getpid()}}
	data, err := json.Marshal(lease)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runClientUpdate(f.cfg, nil, &options{clientUpdate: true}); code == 0 {
		t.Fatalf("update did not stop: %d\n%s", code, buf.String())
	}
	if !strings.Contains(buf.String(), "currently in use by 1 client") {
		t.Fatalf("the shared tunnel should be reported:/n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "no tunnel is closed") {
		t.Fatalf("the guarantee should be explicit:/n%s", buf.String())
	}
}
