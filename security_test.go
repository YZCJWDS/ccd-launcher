package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeCcdtSettings points the official client's settings directory at a temp
// dir and writes the given JSON body into it.
func writeCcdtSettings(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)         // windows
	t.Setenv("XDG_CONFIG_HOME", dir) // linux
	if err := os.MkdirAll(filepath.Join(dir, "ccdt"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ccdt", "config.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func endpointCfg() *Config {
	return &Config{
		ServerPort: "8787",
		ServerURL:  "wss://127.0.0.1:8787/ws",
		CertSHA256: strings.Repeat("ab", 32),
	}
}

func TestEndpointIsVerifiedWhenTheClientMatchesTheTunnel(t *testing.T) {
	writeCcdtSettings(t, `{
	  "current": "wss://127.0.0.1:8787/ws",
	  "servers": [{"url": "wss://127.0.0.1:8787/ws",
	               "fingerprint": "AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB",
	               "token": {"store": "dpapi", "data": "SECRET-TOKEN-VALUE"}}]
	}`)
	v, why := verifyCcdtEndpoint(endpointCfg())
	if v != endpointVerified {
		t.Fatalf("expected a verified endpoint, got %v (%s)", v, why)
	}
	if strings.Contains(why, "SECRET-TOKEN-VALUE") {
		t.Fatal("the service token must never appear in launcher output")
	}
}

func TestEndpointIsRefusedWhenTheClientWouldUseAnotherServer(t *testing.T) {
	writeCcdtSettings(t, `{
	  "current": "wss://other.example:8787/ws",
	  "servers": [{"url": "wss://other.example:8787/ws", "fingerprint": "`+strings.Repeat("AB:", 31)+`AB"}]
	}`)
	v, why := verifyCcdtEndpoint(endpointCfg())
	if v != endpointRefused || !strings.Contains(why, "other.example") {
		t.Fatalf("expected a refusal naming the other endpoint, got %v (%s)", v, why)
	}
}

func TestEndpointIsRefusedWhenItBypassesTheTunnel(t *testing.T) {
	cfg := endpointCfg()
	cfg.ServerURL = "wss://10.0.0.5:8787/ws"
	writeCcdtSettings(t, `{
	  "current": "wss://10.0.0.5:8787/ws",
	  "servers": [{"url": "wss://10.0.0.5:8787/ws", "fingerprint": "`+strings.Repeat("AB:", 31)+`AB"}]
	}`)
	v, why := verifyCcdtEndpoint(cfg)
	if v != endpointRefused || !strings.Contains(why, "loopback") {
		t.Fatalf("a non-loopback endpoint must be refused, got %v (%s)", v, why)
	}
}

func TestEndpointIsRefusedWhenThePortIsNotTheForward(t *testing.T) {
	cfg := endpointCfg()
	cfg.ServerURL = "wss://127.0.0.1:9999/ws"
	writeCcdtSettings(t, `{
	  "current": "wss://127.0.0.1:9999/ws",
	  "servers": [{"url": "wss://127.0.0.1:9999/ws", "fingerprint": "`+strings.Repeat("AB:", 31)+`AB"}]
	}`)
	v, why := verifyCcdtEndpoint(cfg)
	if v != endpointRefused || !strings.Contains(why, "9999") {
		t.Fatalf("a port that is not the managed forward must be refused, got %v (%s)", v, why)
	}
}

func TestEndpointIsRefusedWhenTheClientPinsAnotherCertificate(t *testing.T) {
	writeCcdtSettings(t, `{
	  "current": "wss://127.0.0.1:8787/ws",
	  "servers": [{"url": "wss://127.0.0.1:8787/ws", "fingerprint": "`+strings.Repeat("CD:", 31)+`CD"}]
	}`)
	v, why := verifyCcdtEndpoint(endpointCfg())
	if v != endpointRefused || !strings.Contains(why, "fingerprint") {
		t.Fatalf("a different pinned certificate must be refused, got %v (%s)", v, why)
	}
}

func TestEndpointIsRefusedWhenTheClientHasNoCurrentServer(t *testing.T) {
	writeCcdtSettings(t, `{"current": "", "servers": [{"url": "wss://127.0.0.1:8787/ws", "fingerprint": "`+strings.Repeat("AB:", 31)+`AB"}]}`)
	if v, why := verifyCcdtEndpoint(endpointCfg()); v != endpointRefused {
		t.Fatalf("an unknown current server must be refused, got %v (%s)", v, why)
	}
}

func TestEndpointIsRefusedWhenTheSettingsAreUnreadable(t *testing.T) {
	writeCcdtSettings(t, `{"current": `)
	if v, why := verifyCcdtEndpoint(endpointCfg()); v != endpointRefused {
		t.Fatalf("unreadable settings must be refused, got %v (%s)", v, why)
	}
}

func TestEndpointWithoutAnyCredentialsIsAllowed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("CCDT_TOKEN", "")

	v, why := verifyCcdtEndpoint(endpointCfg())
	if v != endpointNoCredentials {
		t.Fatalf("a machine that is not logged in yet must not be blocked, got %v (%s)", v, why)
	}
}

func TestEndpointIsRefusedWhenATokenExistsButCannotBeVerified(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("CCDT_TOKEN", "some-token")

	v, why := verifyCcdtEndpoint(endpointCfg())
	if v != endpointRefused || !strings.Contains(why, "CCDT_TOKEN") {
		t.Fatalf("an unverifiable token path must be refused, got %v (%s)", v, why)
	}
}

// ---------- official installer guard ----------

func TestInstallCcdtRefusesToDowngradeAnInstalledClient(t *testing.T) {
	isolateHooks(t)
	findCcdtFunc = func() (string, string, bool) { return "/opt/ccdt", "0.3.25", true }
	cfg := defaultConfig()
	cfg.ExpectedCcdtVer = "0.3.22"
	cfg.ReleaseVersion = "0.3.22"

	err := installCcdt(cfg)
	if err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("installing an older pinned version over a newer client must be refused, got %v", err)
	}
}

func TestInstallCcdtIsANoOpWhenTheVersionAlreadyMatches(t *testing.T) {
	isolateHooks(t)
	findCcdtFunc = func() (string, string, bool) { return "/opt/ccdt", "0.3.22", true }
	cfg := defaultConfig()
	cfg.ExpectedCcdtVer = "0.3.22"
	cfg.ReleaseVersion = "0.3.22"

	if err := installCcdt(cfg); err != nil {
		t.Fatalf("an already installed pinned version must be a no-op, got %v", err)
	}
}

func TestInstallCcdtRefusesMixedReleaseVersions(t *testing.T) {
	isolateHooks(t)
	findCcdtFunc = func() (string, string, bool) { return "/opt/ccdt", "0.3.21", true }
	cfg := defaultConfig()
	cfg.ExpectedCcdtVer = "0.3.22"
	cfg.ReleaseVersion = "0.3.25"

	err := installCcdt(cfg)
	if err == nil || !strings.Contains(err.Error(), "release_version") {
		t.Fatalf("a manifest from another release must be refused, got %v", err)
	}
}

func TestLegacyInstallerRejectsUnapprovedPin(t *testing.T) {
	f := newClientFixture(t, 33, installedClients{})
	f.cfg.ExpectedCcdtVer, f.cfg.ReleaseVersion = "0.3.27", "0.3.27"
	if err := installCcdt(f.cfg); err == nil || !strings.Contains(err.Error(), "not approved") {
		t.Fatalf("unapproved pinned version reached installation: %v", err)
	}
}

func TestPinnedChecksumsCoverEveryPinnedArchive(t *testing.T) {
	for _, ver := range []string{"0.3.22", "0.3.25"} {
		for _, goosArch := range []string{"windows/amd64", "linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"} {
			parts := strings.Split(goosArch, "/")
			name, err := expectedArchiveName(parts[0], parts[1], ver)
			if err != nil {
				t.Fatalf("%s: %v", goosArch, err)
			}
			sum, ok := pinnedOfficialChecksums[name]
			if !ok || len(sum) != 64 {
				t.Fatalf("%s has no pinned SHA256", name)
			}
		}
	}
}
