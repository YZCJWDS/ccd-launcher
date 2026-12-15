package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeAdminJSON(t *testing.T, a adminConn) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(configPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(a)
	if err := os.WriteFile(filepath.Join(filepath.Dir(configPath()), "admin.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func upgradeTestCfg(t *testing.T) *Config {
	t.Helper()
	testHome(t)
	cfg := defaultConfig()
	cfg.SSHKey = filepath.Join(t.TempDir(), "tunnel_key")
	return cfg
}

func TestUpgradePlanSkipsTheServerWhenTheProtocolMatches(t *testing.T) {
	cfg := upgradeTestCfg(t)
	writeAdminJSON(t, adminConn{Host: "203.0.113.9", User: "admin", Key: "/tmp/admin_key"})
	m, _ := embeddedCompat()
	oldProbe, oldDetect := probeServerProtocolFunc, detectClientsFunc
	t.Cleanup(func() { probeServerProtocolFunc, detectClientsFunc = oldProbe, oldDetect })
	probeServerProtocolFunc = func(*Config) (int, error) { return 32, nil }
	detectClientsFunc = func() installedClients { return installedClients{CLIPath: "/usr/bin/ccdt", CLIVer: "0.3.22"} }

	p, err := buildUpgradePlan(cfg, m, "0.3.25")
	if err != nil {
		t.Fatal(err)
	}
	if p.NeedServer {
		t.Fatal("the server already speaks protocol 32; it must not be upgraded")
	}
	if !p.NeedCLI || p.NeedGUI {
		t.Fatalf("expected only the CLI: %+v", p)
	}
	if strings.Join(p.Steps, ",") != "preflight,client-cli,verify" {
		t.Fatalf("unexpected steps %v", p.Steps)
	}
}

func TestUpgradePlanNeedsAnAdminConnectionForTheServer(t *testing.T) {
	cfg := upgradeTestCfg(t) // no admin.json
	m, _ := embeddedCompat()
	oldProbe, oldDetect := probeServerProtocolFunc, detectClientsFunc
	t.Cleanup(func() { probeServerProtocolFunc, detectClientsFunc = oldProbe, oldDetect })
	probeServerProtocolFunc = func(*Config) (int, error) { return 32, nil }
	detectClientsFunc = func() installedClients { return installedClients{CLIVer: "0.3.25"} }

	if _, err := buildUpgradePlan(cfg, m, "0.3.27"); err == nil || !strings.Contains(err.Error(), "management connection") {
		t.Fatalf("a server upgrade without an admin connection must fail: %v", err)
	}
}

func TestUpgradeRefusesTheTunnelAccountAndKey(t *testing.T) {
	cfg := upgradeTestCfg(t)
	writeAdminJSON(t, adminConn{Host: "203.0.113.9", User: "ccd-tunnel", Key: "/tmp/admin_key"})
	if _, err := loadAdminConn(cfg); err == nil || !strings.Contains(err.Error(), "restricted tunnel account") {
		t.Fatalf("the tunnel account must be refused: %v", err)
	}
	writeAdminJSON(t, adminConn{Host: "203.0.113.9", User: "admin", Key: cfg.SSHKey})
	if _, err := loadAdminConn(cfg); err == nil || !strings.Contains(err.Error(), "tunnel-only key") {
		t.Fatalf("the tunnel key must be refused: %v", err)
	}
}

func TestSharedCLIIsNotInstalledTwice(t *testing.T) {
	cfg := upgradeTestCfg(t)
	writeAdminJSON(t, adminConn{Host: "203.0.113.9", User: "admin", Key: "/tmp/admin_key"})
	m, _ := embeddedCompat()
	oldProbe, oldDetect := probeServerProtocolFunc, detectClientsFunc
	t.Cleanup(func() { probeServerProtocolFunc, detectClientsFunc = oldProbe, oldDetect })
	probeServerProtocolFunc = func(*Config) (int, error) { return 32, nil }
	detectClientsFunc = func() installedClients {
		return installedClients{
			CLIPath: "/opt/CC Desk Tunnel/resources/ccdt/bin/ccdt",
			CLIVer:  "0.3.25",
			GUIPath: "/opt/CC Desk Tunnel/resources/ccdt/bin/ccdt",
			GUIVer:  "0.3.25",
		}
	}
	p, err := buildUpgradePlan(cfg, m, "0.3.27")
	if err != nil {
		t.Fatal(err)
	}
	if !p.CLIShared || p.NeedCLI {
		t.Fatalf("a CLI that is the GUI's own ccdt must not get a second install: %+v", p)
	}
	if !p.NeedGUI {
		t.Fatal("the GUI must be upgraded when it carries the CLI")
	}
}

func TestUpgradeResumeSkipsFinishedStepsAndRechecksVersions(t *testing.T) {
	cfg := upgradeTestCfg(t)
	writeAdminJSON(t, adminConn{Host: "203.0.113.9", User: "admin", Key: "/tmp/admin_key"})
	m, _ := embeddedCompat()
	target, _ := m.client("0.3.27")
	plan := &upgradePlan{
		Target:     target,
		NeedServer: true,
		NeedCLI:    true,
		Steps:      []string{"preflight", "server-backup", "server-upgrade", "client-cli", "verify"},
		ServerPort: cfg.ServerPort,
	}
	j := &upgradeJournal{Target: "0.3.27", Steps: []upgradeStep{
		{Name: "preflight", Status: "done"},
		{Name: "server-backup", Status: "done"},
		{Name: "server-upgrade", Status: "done"},
		{Name: "client-cli", Status: "done"},
		{Name: "verify", Status: "pending"},
	}}
	installs, sshes := 0, 0
	oldInstall, oldSSH, oldHealth, oldDetect := installOfficialArchiveFunc, sshRunFunc, serverHealthFunc, detectClientsFunc
	t.Cleanup(func() {
		installOfficialArchiveFunc, sshRunFunc, serverHealthFunc, detectClientsFunc = oldInstall, oldSSH, oldHealth, oldDetect
	})
	installOfficialArchiveFunc = func(string) error { installs++; return nil }
	sshRunFunc = func(adminConn, string, bool) error { sshes++; return nil }
	serverHealthFunc = func(adminConn, string) (int, error) { return 33, nil }
	detectClientsFunc = func() installedClients {
		return installedClients{CLIPath: "/usr/bin/ccdt", CLIVer: "0.3.27", GUIPath: "/opt/CC Desk Tunnel/resources/ccdt/bin/ccdt", GUIVer: "0.3.27"}
	}

	if err := executeUpgrade(cfg, j, plan, nil); err != nil {
		t.Fatalf("resume failed: %v", err)
	}
	if installs != 0 || sshes != 0 {
		t.Fatalf("finished steps must not be repeated (installs=%d ssh=%d)", installs, sshes)
	}
	if st := j.step("verify"); st == nil || st.Status != "done" {
		t.Fatalf("verify did not run: %+v", st)
	}
	if data, _ := os.ReadFile(configPath()); !strings.Contains(string(data), `"expected_ccdt_version": "0.3.27"`) {
		t.Fatalf("the version pin was not migrated: %s", data)
	}
}

func TestUpgradePreflightRefusesABadDigestBeforeTheServerIsTouched(t *testing.T) {
	cfg := upgradeTestCfg(t)
	m, _ := embeddedCompat()
	target, _ := m.client("0.3.27")
	asset, _ := target.assetFor("linux", "amd64")
	fake := newFakeRelease(t, "v0.3.27", map[string][]byte{asset.Name: []byte("not the signed bytes")})
	oldBase := officialDownloadBaseFunc
	officialDownloadBaseFunc = func(string, string) string { return fake.srv.URL + "/download/" }
	t.Cleanup(func() { officialDownloadBaseFunc = oldBase })

	plan := &upgradePlan{Target: target, NeedCLI: true, CLIArchive: asset.Name, Steps: []string{"preflight"}}
	j := &upgradeJournal{Target: "0.3.27"}
	err := preflight(cfg, j, plan)
	if err == nil || !strings.Contains(err.Error(), "SHA256") {
		t.Fatalf("a digest mismatch must stop preflight: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(statePath("cache"), "upgrade", "0.3.27", asset.Name)); statErr == nil {
		t.Fatal("a rejected artifact must not be left in the cache")
	}
}

func TestUpgradeJournalIsAtomicAndReloadable(t *testing.T) {
	upgradeTestCfg(t)
	j := &upgradeJournal{Target: "0.3.27", Steps: []upgradeStep{{Name: "preflight", Status: "done"}}}
	if err := saveUpgradeJournal(j); err != nil {
		t.Fatal(err)
	}
	got, err := loadUpgradeJournal()
	if err != nil || got.Target != "0.3.27" || got.UpdatedAt == "" {
		t.Fatalf("journal round trip failed: %+v %v", got, err)
	}
	if matches, _ := filepath.Glob(filepath.Join(stateDir(), ".upgrade-journal.json.tmp-*")); len(matches) != 0 {
		t.Fatalf("temporary files left behind: %v", matches)
	}
}
