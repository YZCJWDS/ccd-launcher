package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPreviewDispatchDoesNotWrite(t *testing.T) {
	testHome(t)
	if os.Getenv("CCD_TEST_PLAN_CHILD") == "yes" {
		t.Fatal("recursive preview")
	}
	home := t.TempDir()
	for _, args := range [][]string{{"update", "--plan"}, {"update", "--all", "--plan", "--to", "0.3.27", "-debug"}} {
		c := exec.Command(os.Args[0], "-test.run=^TestPreviewProcess$", "--")
		c.Args = append(c.Args, args...)
		c.Env = append(os.Environ(), "CCD_TEST_PLAN_CHILD=yes", "USERPROFILE="+home, "HOME="+home, "PATH="+home, "LOCALAPPDATA="+home)
		b, err := c.CombinedOutput()
		if err == nil || !strings.Contains(string(b), "read-only plan") {
			t.Fatalf("preview routing %v: %v %s", args, err, b)
		}
		files, err := os.ReadDir(home)
		if err != nil || len(files) > 0 {
			t.Fatalf("preview wrote to the home directory: %v %v", files, err)
		}
	}
}

func TestPreviewProcess(t *testing.T) {
	if os.Getenv("CCD_TEST_PLAN_CHILD") != "yes" {
		return
	}
	os.Args = append([]string{"ccd"}, os.Args[3:]...)
	main()
}

func TestNoHealthRequestBeforeCertificatePin(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, `{"status":"ok","protocolVersion":33}`)
	}))
	defer srv.Close()
	addr, _ := url.Parse(srv.URL)
	cfg := &Config{LocalBindPort: addr.Port(), CertSHA256: strings.Repeat("0", 64)}
	if p := probeTunnel(cfg); p.State != probeMismatch || requests.Load() != 0 {
		t.Fatalf("sent health before pin: %v", p.State)
	}
	cfg.CertSHA256 = sha256Hex(srv.Certificate().Raw)
	if p := probeTunnel(cfg); !p.usable() || p.Protocol != 33 || requests.Load() != 1 {
		t.Fatalf("pinned health failed: %v", p.State)
	}
}

func TestUpgradeGuardAllPaths(t *testing.T) {
	f := newClientFixture(t, 32, installedClients{CLIVer: "0.3.22"})
	refreshCompatFunc = func(*Config) (*compatManifest, string, error) {
		t.Fatal("accessed manifest before guard")
		return nil, "", nil
	}
	for _, shared := range []bool{true, false} {
		release, err := activityLock(!shared)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range []*options{{upgradeAll: true}, {clientUpdate: true}, {upgradeResume: true}, {upgradeRollback: true}, {clientUpdate: true, clientRollback: true}} {
			if err := coordinate(f.cfg, o); err == nil || !strings.Contains(err.Error(), "already running") {
				t.Fatalf("missing guard %v: %v", o, err)
			}
		}
		release()
	}
	if err := os.WriteFile(statePath(updateLockName), []byte(fmt.Sprint(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(statePath(updateLockName), past, past); err != nil {
		t.Fatal(err)
	}
	if _, err := acquireUpdateLock(); err == nil {
		t.Fatal("live lock stolen")
	}
}

func TestUpgradeConfirmationAndApproval(t *testing.T) {
	old := stdin
	defer func() { stdin = old }()
	for _, input := range []string{"", "\n", "y\n", "UPGRADE", "ROLLBACK\n"} {
		stdin = bufio.NewReader(strings.NewReader(input))
		if confirmUpgradeFunc("UPGRADE") {
			t.Fatalf("accepted %q", input)
		}
	}
	f := newClientFixture(t, 32, installedClients{CLIVer: "0.3.22"})
	m, _ := embeddedCompat()
	for _, flags := range [][2]bool{{false, true}, {true, false}, {false, false}} {
		m.Clients[2].Approved, m.Clients[2].Tested = flags[0], flags[1]
		if _, err := newUpgrade(f.cfg, m, *f.installed, 32, &options{clientTo: "0.3.27", upgradeAll: true}); err == nil {
			t.Fatal("accepted unapproved or untested explicit target")
		}
	}
	m.Clients[2].Approved, m.Clients[2].Tested = true, true
	if _, err := newUpgrade(f.cfg, m, *f.installed, 32, &options{clientTo: "0.3.27", upgradeAll: true}); err == nil {
		t.Fatal("guessed original server from client")
	}
	confirmUpgradeFunc = func(string) bool { return false }
	if err := coordinate(f.cfg, &options{upgradeAll: true}); err == nil {
		t.Fatal("ran without confirmation")
	}
	if _, err := os.Stat(upgradeJournalPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created journal after cancellation")
	}
	f.installed.GUIVer = "0.3.27"
	if _, err := newUpgrade(f.cfg, m, *f.installed, 32, &options{upgradeAll: true}); err == nil {
		t.Fatal("automatic GUI downgrade")
	}
}

// Each child starts a new launcher test process with no inherited in-memory
// plan. Persistent test files stand in for installed client program versions.
func TestUpgradeAcrossProcesses(t *testing.T) {
	home := t.TempDir()
	for _, stage := range []string{"interrupt", "decline", "resume", "rollback"} {
		c := exec.Command(os.Args[0], "-test.run=^TestUpgradeChild$")
		c.Env = append(os.Environ(), "HOME="+home, "USERPROFILE="+home, "CCD_UPGRADE_TEST_STAGE="+stage, "APPDATA="+home, "LOCALAPPDATA="+home, "XDG_CONFIG_HOME="+home)
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", stage, err, b)
		}
	}
}

func TestUpgradeChild(t *testing.T) {
	stage := os.Getenv("CCD_UPGRADE_TEST_STAGE")
	if stage == "" {
		return
	}
	home, _ := os.UserHomeDir()
	if !strings.HasPrefix(home, os.TempDir()) {
		t.Fatal("not a fixture")
	}
	cfg := updateCfg()
	m, _ := embeddedCompat()
	files := map[string][]byte{}
	for i, version := range []string{"0.3.22", "0.3.25"} {
		m.Clients[i].Protocol = 32
		m.Clients[i].Assets = nil
		for _, kind := range []string{"cli", "gui"} {
			name := kind + version + ".test"
			files[name] = []byte(name)
			m.Clients[i].Assets = append(m.Clients[i].Assets, compatAsset{OS: runtime.GOOS, Arch: runtime.GOARCH, Kind: kind, Name: name, SHA256: sha256Hex(files[name])})
		}
	}
	fake := newFakeRelease(t, "v0.3.25", files)
	officialDownloadBaseFunc = func(string, string) string { return fake.srv.URL + "/download/" }
	probeServerProtocolFunc = func(*Config) (int, error) { return 32, nil }
	refreshCompatFunc = func(*Config) (*compatManifest, string, error) { return m, "", nil }
	var ic installedClients
	file := filepath.Join(home, "versions.fixture")
	if stage == "interrupt" {
		ic = installedClients{CLIPath: "cli", GUIPath: "gui", CLIVer: "0.3.22", GUIVer: "0.3.22"}
		if err := os.MkdirAll(stateDir(), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(configPath(), []byte(`{"device_id":"test-id","future":{"nested":true}}`), 0600); err != nil {
			t.Fatal(err)
		}
	} else {
		b, err := os.ReadFile(file)
		if err != nil || json.Unmarshal(b, &ic) != nil {
			t.Fatal("cannot read fixture")
		}
	}
	detectClientsFunc = func() installedClients { return ic }
	installs := 0
	installGUIFunc = func(p string) error {
		if stage == "resume" {
			t.Fatal("repeated completed GUI installation")
		}
		installs++
		ic.GUIVer = string(readFixture(t, p)[3:9])
		return nil
	}
	installOfficialArchiveFunc = func(p string) error {
		if stage == "interrupt" {
			return errors.New("mock interruption")
		}
		installs++
		ic.CLIVer = string(readFixture(t, p)[3:9])
		return nil
	}
	confirmUpgradeFunc = func(string) bool { return stage != "decline" }
	o := &options{upgradeResume: stage == "resume" || stage == "decline", upgradeAll: stage == "interrupt", upgradeRollback: stage == "rollback"}
	err := coordinate(cfg, o)
	b, _ := json.Marshal(ic)
	if e := os.WriteFile(file, b, 0600); e != nil {
		t.Fatal(e)
	}
	j, e := loadUpgradeJournal()
	if e != nil {
		t.Fatal(e)
	}
	switch stage {
	case "interrupt":
		if err == nil || j.Stage != "install-cli" || ic.GUIVer != "0.3.25" || ic.CLIVer != "0.3.22" {
			t.Fatalf("partial install %v %+v", err, j)
		}
		if err = os.WriteFile(statePath(filepath.Join("cache", "upgrade", "0.3.25", "cli", "cli0.3.25.test")), []byte("corrupt"), 0600); err != nil {
			t.Fatal(err)
		}
	case "decline":
		if err == nil || installs != 0 {
			t.Fatal("resume not authorized")
		}
	case "resume":
		if err != nil || installs != 1 || ic.CLIVer != "0.3.25" || j.Stage != "complete" {
			t.Fatalf("resume: %v %+v", err, j)
		}
	case "rollback":
		if err != nil || installs != 2 || ic.CLIVer != "0.3.22" || ic.GUIVer != "0.3.22" || !j.Rollback || j.Stage != "complete" {
			t.Fatalf("rollback: %v %+v", err, j)
		}
	}
	data := string(readFixture(t, configPath()))
	if !strings.Contains(data, "test-id") || !strings.Contains(data, "nested") {
		t.Fatal("lost configuration")
	}
}

func readFixture(t *testing.T, p string) []byte {
	t.Helper()
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestSharedClientLinkNeverGetsStandaloneInstaller(t *testing.T) {
	f := newClientFixture(t, 32, installedClients{CLIVer: "0.3.22", GUIVer: "0.3.22"})
	dir := t.TempDir()
	gui := filepath.Join(dir, "gui")
	link := filepath.Join(dir, "ccdt")
	if err := os.WriteFile(gui, []byte("mock"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(gui, link); err != nil {
		if runtime.GOOS != "windows" {
			t.Fatal(err)
		}
		t.Log("Windows symlink unavailable; testing same-file identity")
		if err = os.Link(gui, link); err != nil {
			t.Fatal(err)
		}
	}
	f.installed.CLIPath, f.installed.GUIPath = link, gui
	m, _ := embeddedCompat()
	j, err := newUpgrade(f.cfg, m, *f.installed, 32, &options{upgradeAll: true})
	if err != nil {
		t.Fatal(err)
	}
	tasks, err := j.tasks(m, *f.installed)
	if err != nil || len(tasks) != 1 || tasks[0].kind != "gui" {
		t.Fatalf("wrong shared update plan: %v %+v", err, tasks)
	}
	if !cliSharedWithGUI(*f.installed) {
		t.Fatal("link not preserved")
	}
	before, _ := os.Readlink(link)
	asset := tasks[0].asset
	asset.SHA256 = sha256Hex([]byte("desktop"))
	asset.Size = 7
	m.Clients[1].Assets = []compatAsset{asset}
	refreshCompatFunc = func(*Config) (*compatManifest, string, error) { return m, "", nil }
	srv := newFakeRelease(t, "v0.3.25", map[string][]byte{asset.Name: []byte("desktop")})
	oldBase, oldGUI := officialDownloadBaseFunc, installGUIFunc
	t.Cleanup(func() { officialDownloadBaseFunc, installGUIFunc = oldBase, oldGUI })
	officialDownloadBaseFunc = func(string, string) string { return srv.srv.URL + "/download/" }
	guiInstalls := 0
	installGUIFunc = func(string) error {
		guiInstalls++
		f.installed.CLIVer = "0.3.25"
		f.installed.GUIVer = "0.3.25"
		return nil
	}
	if err := coordinate(f.cfg, &options{upgradeAll: true}); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Readlink(link)
	if before != after || !cliSharedWithGUI(*f.installed) || guiInstalls != 1 || len(f.installs) != 0 {
		t.Fatal("shared CLI was changed independently of GUI")
	}
}

func TestCrossProtocolRequiresFreshIndependentVersions(t *testing.T) {
	f := newClientFixture(t, 32, installedClients{CLIPath: "cli", CLIVer: "0.3.24", GUIPath: "gui", GUIVer: "0.3.23"})
	m, _ := embeddedCompat()
	// Distinct runtime fixtures on one protocol; never infer server from either.
	for _, v := range []string{"0.3.23", "0.3.24"} {
		if idx := func() int {
			for i := range m.Clients {
				if m.Clients[i].Version == v {
					return i
				}
			}
			return -1
		}(); idx >= 0 {
			m.Clients[idx].Tested, m.Clients[idx].Approved = true, true
			m.Clients[idx].RecognitionOnly = false
			m.Clients[idx].MinLauncherVersion = "1.6.0"
			m.Clients[idx].Protocol = 32 // fixture a server-approved rollback candidate for protocol 32
			m.Clients[idx].Assets = []compatAsset{{Kind: "cli", OS: runtime.GOOS, Arch: runtime.GOARCH, Name: "fixture-cli-" + v, SHA256: strings.Repeat("a", 64)}, {Kind: "gui", OS: runtime.GOOS, Arch: runtime.GOARCH, Name: "fixture-gui-" + v, SHA256: strings.Repeat("a", 64)}}
		} else {
			c := m.Clients[1]
			c.Version = v
			m.Clients = append(m.Clients, c)
		}
	}
	if c, ok := m.client("0.3.27"); ok {
		for i := range m.Clients {
			if m.Clients[i].Version == c.Version {
				m.Clients[i].Tested, m.Clients[i].Approved = true, true
			}
		}
	}
	observe := func(version string, age time.Duration) {
		data, _ := json.Marshal(map[string]any{"Endpoint": endpointID(f.cfg), "Version": version, "Checked": nowFunc().UTC().Add(-age)})
		if err := writeFileAtomic(statePath("server-observation.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	opts := &options{upgradeAll: true, clientTo: "0.3.27"}
	observe("0.3.25", 10*time.Minute)
	if _, err := newUpgrade(f.cfg, m, *f.installed, 32, opts); err == nil {
		t.Fatal("accepted stale observation")
	}
	observe("0.3.25", 0)
	j, err := newUpgrade(f.cfg, m, *f.installed, 32, opts)
	if err != nil {
		t.Fatal(err)
	}
	if j.ServerBefore != "0.3.25" || j.GUIBefore != "0.3.23" || j.CLIBefore != "0.3.24" {
		t.Fatal("lost separate versions")
	}
	if err = j.serverOK(f.cfg, m, 33); err == nil {
		t.Fatal("protocol alone cannot verify runtime")
	}
	observe("0.3.27", 0)
	if err = j.serverOK(f.cfg, m, 33); err != nil {
		t.Fatal(err)
	}
	j.Rollback = true
	observe("0.3.24", 0)
	if err = j.serverOK(f.cfg, m, 32); err == nil {
		t.Fatal("accepted wrong server rollback with same protocol")
	}
	observe("0.3.25", 0)
	if err = j.serverOK(f.cfg, m, 32); err != nil {
		t.Fatal(err)
	}
	ic := *f.installed
	ic.GUIVer = "0.3.27"
	ic.CLIVer = "0.3.27"
	tasks, err := j.tasks(m, ic)
	if err != nil || len(tasks) != 2 || tasks[0].client.Version != "0.3.23" || tasks[1].client.Version != "0.3.24" {
		t.Fatalf("incorrect rollback tasks: %v", err)
	}
}
