// CCD launcher — a thin cross-platform starter for the OFFICIAL CC Desk Tunnel
// terminal client (ccdt). It does NOT modify, repackage or re-implement anything
// from the official project:
//   - ccdt is discovered as installed by the official installer, or installed
//     by downloading the OFFICIAL installer script and verifying its SHA256
//     against the official release.json before running it (version pinned to
//     the server version via the official CCDT_VERSION switch).
//   - credentials are handled exclusively by ccdt (service token typed by the
//     user on stdin) and OS mechanisms (DPAPI / user file). This launcher never
//     reads, stores or transmits any secret. Nothing is embedded.
//   - network: one SSH local port forward (strict host-key verification, no
//     bypass flags) plus TLS certificate SHA256 fingerprint pinning of the
//     server on 127.0.0.1. No server-side change of any kind.
//   - tunnel lifecycle: a tunnel spawned by this launcher instance is stopped
//     when the instance exits (no background residue). A tunnel that was
//     already running (owned by another session) is reused and left untouched.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	appName = "ccd-launcher"
	// defaultRepo is the OFFICIAL CC Desk Tunnel repository. It is public and
	// never used as an update source for the launcher itself.
	defaultRepo = "sun168567/cc-desk-tunnel"

	// defaultVer is the built-in bootstrap official client version. It is only
	// the last-resort value when neither the signed compatibility manifest nor
	// the local configuration names a version: following an official release
	// no longer requires editing this constant or rebuilding the launcher
	// (see compat.go and `ccd update --client`).
	defaultVer = "0.3.33"

	// Default official client account used by the tunnel-only key. The server
	// address, control port, TLS fingerprint and SSH host key are NOT source
	// constants: a private build injects them from packaging/deploy.local.env
	// (see deploy.go). A public build asks for them during onboarding.
	defaultTunnelUser = "ccd-tunnel"
)

// appVersion is a variable (not a constant) so a test or a release build can
// stamp it with -ldflags "-X main.appVersion=x.y.z"; the packaging script reads
// the value from this declaration.
var appVersion = "1.7.0"
var buildCommit = "dev"

type Config struct {
	SSHMode         string `json:"ssh_mode"` // "ssh" | "direct"
	SSHHost         string `json:"ssh_host"`
	SSHPort         string `json:"ssh_port"`
	SSHUser         string `json:"ssh_user"`
	SSHKey          string `json:"ssh_key"`
	ServerPort      string `json:"server_port"`
	LocalBindPort   string `json:"local_bind_port"` // optional: local forward bind port (defaults to server_port; lets the server co-exist on the same machine and avoids local port clashes)
	ServerURL       string `json:"server_url"`
	CertSHA256      string `json:"cert_sha256"` // lowercase hex, no colons (public TLS metadata)
	ExpectedCcdtVer string `json:"expected_ccdt_version"`
	ReleaseRepo     string `json:"release_repo"`
	ReleaseVersion  string `json:"release_version"`
	SetupState      string `json:"setup_state,omitempty"` // "" or "ready"; "awaiting_auth" while first-run onboarding pauses for admin auth

	// Launcher self-update. The repository and the Ed25519 public key are
	// public data; the interval and the on/off switch are user preferences.
	// launcher_repo is the GitHub mirror (empty = GitHub not used). Gitee is
	// the preferred source and has its own repository field.
	LauncherRepo     string `json:"launcher_repo"`
	GiteeRepo        string `json:"gitee_repo"`
	UpdateSource     string `json:"update_source,omitempty"`      // "gitee" (default) | "github"
	UpdateCheck      *bool  `json:"update_check,omitempty"`       // nil = enabled
	UpdateCheckHours int    `json:"update_check_hours,omitempty"` // 0 = 24h

	// Optional tuning; all default to the previous hard-coded behavior.
	SSHServerAliveInterval int    `json:"ssh_server_alive_interval,omitempty"`  // default 30
	SSHServerAliveCountMax int    `json:"ssh_server_alive_count_max,omitempty"` // default 3
	TerminalGraceSeconds   int    `json:"terminal_grace_seconds,omitempty"`     // server keeps a detached terminal this long (official default 300)
	ReconnectDisabled      bool   `json:"reconnect_disabled,omitempty"`         // opt out of automatic SSH tunnel rebuild
	EnrollUser             string `json:"enroll_user,omitempty"`                // activation-code account; empty = "ccd-enroll"
}

func (c *Config) keepaliveInterval() int {
	if c.SSHServerAliveInterval > 0 {
		return c.SSHServerAliveInterval
	}
	return 30
}

func (c *Config) keepaliveCount() int {
	if c.SSHServerAliveCountMax > 0 {
		return c.SSHServerAliveCountMax
	}
	return 3
}

// graceSeconds is only used to warn the user when a tunnel outage lasted
// longer than the server keeps a detached terminal alive. The launcher never
// changes the server's retention.
func (c *Config) graceSeconds() int {
	if c.TerminalGraceSeconds > 0 {
		return c.TerminalGraceSeconds
	}
	return 300
}

func defaultSSHKeyPath() string {
	if runtime.GOOS == "windows" {
		if up := os.Getenv("USERPROFILE"); up != "" {
			return filepath.Join(up, ".ssh", "ccd_tunnel_ed25519")
		}
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".ssh", "ccd_tunnel_ed25519")
}

func defaultConfig() *Config {
	return &Config{
		SSHMode:         "ssh",
		SSHHost:         deploySSHHost,
		SSHPort:         deploySSHPort,
		SSHUser:         deployTunnelUser,
		SSHKey:          defaultSSHKeyPath(),
		ServerPort:      deployServerPort,
		ServerURL:       deployServerURLOr(),
		CertSHA256:      deployCertSHA256,
		ExpectedCcdtVer: defaultVer,
		ReleaseRepo:     defaultRepo,
		ReleaseVersion:  defaultVer,
		LauncherRepo:    deployLauncherRepo,
		GiteeRepo:       defaultGiteeRepo,
	}
}

// localPort: which LOCAL port the forward binds and the TLS check probes.
// Defaults to server_port; a distinct local_bind_port lets the server
// co-exist on the same machine and sidesteps local port clashes.
func (c *Config) localPort() string {
	if c.LocalBindPort != "" {
		return c.LocalBindPort
	}
	return c.ServerPort
}

// stdin is ONE shared buffered reader: a fresh bufio.Reader per prompt would
// swallow buffered input and break every subsequent scripted/pasted answer.
var stdin = bufio.NewReader(os.Stdin)

func main() {
	opts, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n\n%s", err, usage())
		os.Exit(2)
	}
	switch opts.action {
	case actHelp:
		fmt.Print(usage())
		return
	case actVersion:
		fmt.Printf("%s %s (%s/%s) commit=%s\n", appName, appVersion, runtime.GOOS, runtime.GOARCH, buildCommit)
		return
	case actSessions:
		// keep the official --json output on stdout clean
		out = os.Stderr
	}

	// Even --debug must not write logs, locks or config during preview.
	if opts.action == actUpdate && opts.upgradePlan {
		cfg, _ := loadConfig()
		if cfg == nil {
			cfg = defaultConfig()
		}
		os.Exit(runUpgradePlan(cfg, opts))
	}
	log := newLogger(stateDirFunc(), opts.debug)
	log.logf("ccd %s starting action=%s build_mode=%s argv=%q", appVersion, opts.action, buildMode, os.Args[1:])

	cfg, _ := loadConfig()
	scheduleCompatRefresh(cfg)
	if opts.action == actSetup {
		cfg = runWizard(cfg)
		cfg.SetupState = "ready"
		if err := saveConfig(cfg); err != nil {
			fail("cannot write config: %v", err)
		}
		fmt.Printf("[+] configuration saved: %s\n", configPath())
		return
	}

	if opts.action == actSSHAuth {
		if cfg == nil {
			cfg = defaultConfig()
		}
		sshAuthFlow(cfg)
		return
	}
	if opts.action == actActivate {
		if cfg == nil {
			cfg = defaultConfig()
		}
		os.Exit(runActivate(cfg))
	}
	if opts.action == actInstall {
		if cfg == nil {
			cfg = defaultConfig()
		}
		unlock, err := beginUpdate(cfg)
		if err != nil {
			fail("%v", err)
		}
		err = installCcdt(cfg)
		unlock()
		if err != nil {
			fail("ccdt install failed: %v", err)
		}
		reportCcdt(cfg)
		return
	}
	if opts.action == actCheck {
		effective := cfg
		if effective == nil {
			effective = defaultConfig()
		}
		printDiagnostics(effective, log)
		return
	}
	if opts.action == actUpdate {
		if cfg == nil {
			cfg = defaultConfig()
		}
		switch {
		case opts.upgradeAll, opts.upgradeResume, opts.upgradeRollback:
			os.Exit(runCoordinated(cfg, opts))
		case opts.clientUpdate:
			os.Exit(runClientUpdate(cfg, log, opts))
		case opts.updateCheck:
			os.Exit(runUpdateCheck(cfg, log))
		default:
			os.Exit(runSelfUpdate(cfg, log))
		}
	}
	if opts.action == actRollback {
		os.Exit(runRollback(cfg, log))
	}

	if opts.needsTunnel() {
		release, err := activityLock(false)
		if err != nil {
			fail("%v", err)
		}
		defer release() // os.Exit also releases the kernel handle.
	}
	// Low-frequency, non-blocking update bookkeeping. It never prints from the
	// background, never waits for the network and never changes the outcome of
	// this run: an unreachable GitHub must not affect a working version.
	switch opts.action {
	case actLaunch, actResume, actNew, actSessions, actOpen, actVerify, actLogin, actGUI:
		cleanupUpdateLeftovers()
		maybeBackgroundUpdateCheck(cfg, log)
	}

	if opts.action == actGUI {
		os.Exit(runGUI(cfg, log, opts))
	}

	if opts.interactiveSession() {
		// one interactive CCD development session per device (a stale lock from
		// a dead process is replaced automatically)
		if !acquireSessionLock() {
			os.Exit(1)
		}
		if cfg == nil || cfg.SetupState == "awaiting_auth" {
			code := runOnboarding(cfg)
			releaseSessionLock()
			os.Exit(code)
		}
	} else if cfg == nil {
		fail("no configuration found (%s) — run `ccd` once for guided onboarding, or run `ccd -setup`", configPath())
	}

	// ccdt presence + version vs expected (server) version
	ccdPath, ver, found := findCcdtFunc()
	if !found {
		outln("[!] official ccdt not found on this machine.")
		outf("    run: %s -install-ccdt   (verifies SHA256 using bundled offline package or official release, pins version %s)\n", os.Args[0], cfg.ExpectedCcdtVer)
		releaseSessionLock()
		os.Exit(1)
	}
	if ver == "" {
		outln("[!] client protocol unknown: the installed ccdt did not report an exact version.")
		releaseSessionLock()
		os.Exit(1)
	}
	if ver != cfg.ExpectedCcdtVer {
		if cmp, ok := compareVersions(ver, cfg.ExpectedCcdtVer); ok && cmp > 0 {
			outf("[i] installed ccdt %s is newer than the pinned version %s.\n", ver, cfg.ExpectedCcdtVer)
			outf("    the launcher never downgrades or replaces an installed official client; run `%s -setup` to pin %s instead.\n", os.Args[0], ver)
		} else {
			outf("[!] installed ccdt %s is older than the pinned version %s.\n", ver, cfg.ExpectedCcdtVer)
			outf("    `%s -install-ccdt` installs the pinned official version (SHA256 verified); it never runs on its own.\n", os.Args[0])
			if !confirm("continue with the installed client anyway?", false) {
				releaseSessionLock()
				os.Exit(1)
			}
		}
	}

	// The official client connects to its "last connected" server, which is not
	// necessarily the one this launcher verified. Refuse to start it otherwise.
	if opts.action != actLogin {
		switch verdict, why := verifyCcdtEndpoint(cfg); verdict {
		case endpointRefused:
			outf("[!] endpoint check failed: %s\n", why)
			outln("    the official client was NOT started.")
			releaseSessionLock()
			os.Exit(1)
		case endpointNoCredentials:
			outf("[i] %s\n", why)
		default:
			if opts.debug {
				outf("[i] %s\n", why)
			}
		}
	}

	switch opts.action {
	case actLogin, actVerify:
		st, h := ensureTunnelHandle(cfg)
		if st != tsHealthy || checkProtocol(cfg, h, ver, log) != protoEqual {
			cleanupTunnel(cfg, h)
			os.Exit(1)
		}
		if opts.action == actLogin {
			code := loginOnce(cfg, ccdPath)
			cleanupTunnel(cfg, h)
			os.Exit(code)
		}
		outln("[✓] verify-only: SSH forwarding, server TLS fingerprint and /health verified; not launching ccdt.")
		cleanupTunnel(cfg, h)
		return
	}

	if cfg.SSHMode == "ssh" && cfg.SSHKey != "" {
		if _, err := os.Stat(cfg.SSHKey); errors.Is(err, os.ErrNotExist) {
			outf("[!] SSH private key missing: %s\n", cfg.SSHKey)
			if confirm("generate a new device SSH key and print CCD-Admin.exe authorization instructions now?", true) {
				cfg.SetupState = "awaiting_auth"
				code := runOnboarding(cfg)
				releaseSessionLock()
				os.Exit(code)
			}
			releaseSessionLock()
			os.Exit(1)
		}
	}

	// resolve the project BEFORE opening a tunnel so a bad path exits cleanly
	dir, err := resolveProject(opts.projectDir)
	if err != nil {
		releaseSessionLock()
		fail("%v", err)
	}

	st, h := ensureTunnelHandle(cfg)
	if st != tsHealthy {
		cleanupTunnel(cfg, h)
		releaseSessionLock()
		os.Exit(1)
	}
	if checkProtocol(cfg, h, ver, log) != protoEqual {
		outln("[!] not starting the official client: protocol compatibility was not verified.")
		cleanupTunnel(cfg, h)
		releaseSessionLock()
		os.Exit(1)
	}

	sup := startSupervisor(cfg, h, log)
	outf("[*] launching official ccdt (v%s) in %s\n", ver, dir)
	outln("    (a tunnel this session opened is closed on exit; an existing tunnel is reused and left alone)")
	code := launchInteractive(ccdPath, dir, opts.ccdtArgs())
	sup.Stop()
	for _, line := range sup.summary() {
		outln(line)
	}
	cleanupTunnel(cfg, h)
	releaseSessionLock()
	os.Exit(code)
}

// ---------- tunnel lifecycle ----------
// Shared tunnel lease management and ensureTunnelHandle/cleanupTunnel live in tunnel_lease.go.

// ---------- config ----------

func configPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		fail("no home directory: %v", err)
	}
	return filepath.Join(home, ".ccd", "config.json")
}

func loadConfig() (*Config, bool) {
	data, err := os.ReadFile(configPath())
	if err != nil {
		return nil, false
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		fail("config unreadable (%s): %v — fix or delete it, then run -setup", configPath(), err)
	}
	return &cfg, false
}

func saveConfig(cfg *Config) error {
	if cfg.ReleaseRepo == "" {
		cfg.ReleaseRepo = defaultRepo
	}
	if cfg.LauncherRepo == "" {
		cfg.LauncherRepo = launcherRepoDefault()
	}
	if cfg.GiteeRepo == "" {
		cfg.GiteeRepo = defaultGiteeRepo
	}
	if cfg.ReleaseVersion == "" {
		cfg.ReleaseVersion = defaultVer
	}
	if cfg.ExpectedCcdtVer == "" {
		cfg.ExpectedCcdtVer = defaultVer
	}
	data, err := configJSON(cfg)
	if err != nil {
		return err
	}
	backupConfig()
	return writeFileAtomic(configPath(), data, 0o600)
}

func runWizard(old *Config) *Config {

	fmt.Println("=== CCD launcher first-time configuration (no secrets are stored here) ===")
	if old != nil {
		fmt.Println("    (existing values shown in brackets; Enter keeps them)")
	}
	ask := func(prompt, def string) string {
		if def != "" {
			fmt.Printf("%s [%s]: ", prompt, def)
		} else {
			fmt.Printf("%s: ", prompt)
		}
		line, _ := stdin.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}

	cfg := *defaultConfig()
	if old != nil {
		cfg = *old
	}

	cfg.SSHMode = strings.ToLower(ask("connection mode: ssh (tunnel from this machine) or direct (running on the server itself)", cfg.SSHMode))
	if cfg.SSHMode != "ssh" && cfg.SSHMode != "direct" {
		fail("ssh_mode must be ssh or direct")
	}
	if cfg.SSHMode == "ssh" {
		cfg.SSHHost = ask("SSH host (server public IP used for management)", cfg.SSHHost)
		cfg.SSHPort = ask("SSH port", cfg.SSHPort)
		cfg.SSHUser = ask("SSH user", cfg.SSHUser)
		defKey := cfg.SSHKey
		if defKey == "" && runtime.GOOS == "windows" {
			defKey = filepath.Join(os.Getenv("USERPROFILE"), ".ssh", "ccd_tunnel_ed25519")
		}
		if defKey == "" {
			home, _ := os.UserHomeDir()
			defKey = filepath.Join(home, ".ssh", "ccd_tunnel_ed25519")
		}
		cfg.SSHKey = ask("SSH private key path (path only; the key itself stays yours)", defKey)
	}
	cfg.ServerPort = ask("server control port on 127.0.0.1", cfg.ServerPort)
	defURL := fmt.Sprintf("wss://127.0.0.1:%s/ws", cfg.ServerPort)
	if cfg.ServerURL == "" {
		cfg.ServerURL = defURL
	}
	cfg.ServerURL = ask("server URL for ccdt", cfg.ServerURL)
	fmt.Println("server TLS certificate SHA256 fingerprint — get it over a trusted SSH channel on the server:")
	fmt.Println("  openssl x509 -in <data-dir>/tls/control.crt -noout -fingerprint -sha256")
	fp := ask("paste fingerprint (colon or hex form)", cfg.CertSHA256)
	cfg.CertSHA256 = normalizeFingerprint(fp)
	if len(cfg.CertSHA256) != 64 {
		fail("fingerprint must be 64 hex characters, got %d", len(cfg.CertSHA256))
	}
	cfg.ExpectedCcdtVer = ask("expected ccdt version (== server version)", cfg.ExpectedCcdtVer)
	cfg.ReleaseVersion = ask("release version to install from", cfg.ReleaseVersion)
	return &cfg
}

func normalizeFingerprint(s string) string {
	return strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s)))
}

// ---------- ccdt discovery / version ----------

// findCcdtFunc is a test hook; production uses the real discovery below.
var findCcdtFunc = findCcdt

func findCcdt() (path, version string, found bool) {
	var cands []string
	if runtime.GOOS == "windows" {
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			cands = append(cands,
				filepath.Join(local, "Programs", "ccdt", "ccdt.cmd"),
				filepath.Join(local, "Programs", "CC Desk Tunnel", "resources", "ccdt", "ccdt.cmd"),
			)
		}
	} else {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			cands = append(cands,
				filepath.Join(home, ".local", "bin", "ccdt"),
				filepath.Join(home, ".local", "share", "ccdt", "bin", "ccdt"),
			)
		}
		cands = append(cands, "/opt/CC Desk Tunnel/resources/ccdt/bin/ccdt")
	}
	if p, err := exec.LookPath("ccdt"); err == nil {
		cands = append(cands, p)
	}
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, ccdtVersion(c), true
		}
	}
	return "", "", false
}

var verRe = regexp.MustCompile(`(?im)^ccdt[ \t]+v?([0-9]+\.[0-9]+\.[0-9]+)(?:\s|$)`)

// ccdtCommand builds the argv for the official client. It never concatenates a
// shell string: on Windows the installed ccdt.cmd is only a shim that runs the
// bundled node.exe against ccdt.mjs, so the launcher invokes those two directly
// and keeps every argument structured. The cmd.exe fallback exists only for an
// installation without the bundled runtime.
func ccdtCommand(ccdPath string, args ...string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		dir := filepath.Dir(ccdPath)
		node := filepath.Join(dir, "node.exe")
		mjs := filepath.Join(dir, "ccdt.mjs")
		if isFile(node) && isFile(mjs) {
			return exec.Command(node, append([]string{mjs}, args...)...)
		}
		ext := strings.ToLower(filepath.Ext(ccdPath))
		if ext == ".cmd" || ext == ".bat" {
			return exec.Command("cmd", append([]string{"/d", "/c", ccdPath}, args...)...)
		}
	}
	return exec.Command(ccdPath, args...)
}

func ccdtVersion(path string) string {
	out, err := ccdtCommand(path, "--version").CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	m := verRe.FindSubmatch(out)
	if m == nil {
		return ""
	}
	return string(m[1])
}

func reportCcdt(cfg *Config) {
	p, v, found := findCcdtFunc()
	if !found {
		outln("[!] ccdt: NOT installed")
		return
	}
	status := "OK"
	if v != cfg.ExpectedCcdtVer {
		status = "MISMATCH (expected " + cfg.ExpectedCcdtVer + ")"
	}
	outf("[i] ccdt: %s\n    version %s — %s\n", p, v, status)
}

// ---------- official installer entry ----------

type releaseFile struct {
	Name string `json:"name"`
	SHA  string `json:"sha256"`
	Size int64  `json:"size"`
}

// pinnedOfficialChecksums pins the official ccdt archives this launcher is
// willing to install offline. Values are the SHA256 digests published with the
// official release (release.json / SHA256SUMS of the named tag).
var pinnedOfficialChecksums = map[string]string{
	"ccdt-0.3.22-windows-x64.zip":    "5a1d07cad752df7df9ab54706cb4445d84c0e690a7c5fa7861eb537b4ab9b5ca",
	"ccdt-0.3.22-linux-x64.tar.gz":   "5e99b5c6aed900cda4cb3cdf16cac3ead1b248301d64c4801655fb0b93cec3de",
	"ccdt-0.3.22-linux-arm64.tar.gz": "2e4d9e4e8353bad60d6212f07d707765c8980d92196e16d3e2e6af2042769175",
	"ccdt-0.3.22-mac-x64.tar.gz":     "b148dda34562dee95f86f5f9cb434089fffd9724c60cd60b905e4efe5edbdc74",
	"ccdt-0.3.22-mac-arm64.tar.gz":   "ee07633a10e064fe841b2d917116777cacc88524d6a1697cc19809f3edaf6cf0",
	"ccdt-0.3.25-windows-x64.zip":    "c56bdca98f488719e8f92bfe19fc94f4068535e59263319e9f90b8b1d724ca59",
	"ccdt-0.3.25-linux-x64.tar.gz":   "4b5ad0ef52fe23bf04b5097477c0e412c86ab8a24e1f0f12534be3c010b494ba",
	"ccdt-0.3.25-linux-arm64.tar.gz": "976f8dbdb6a4b8d5ff407ffba2ab731c021d1ab6068246e222e3dff00a82ffe2",
	"ccdt-0.3.25-mac-x64.tar.gz":     "4a112c56b76ded8432668e7b77eb765f7839cc5aea4bac28c68336d39bf27150",
	"ccdt-0.3.25-mac-arm64.tar.gz":   "28e59e85fb381110d2ef009e9331c2f470a45dd5814f0148e6a90225f9c4ded7",
	"ccdt-0.3.33-windows-x64.zip":    "670ed1f60b84f9f35ca461c1f2d277d6ead6ca0e90296072819e19b49cdccbc9",
	"ccdt-0.3.33-linux-x64.tar.gz":   "56609d63b23abc8344f5b696e355bab3ec22bf4b6ebd1df2d4d64c202703af3b",
	"ccdt-0.3.33-linux-arm64.tar.gz": "e6aede31d1ee968d82191666d2c538c09ebc26fa98da31b5ef9ab716da17f227",
	"ccdt-0.3.33-mac-x64.tar.gz":     "8f3254fa51478cce81379151eee8d45551e3652499580b328929f12c2bc6ae0e",
	"ccdt-0.3.33-mac-arm64.tar.gz":   "8f3d1e4752c049fd9a0abf8ee2c8689fe60ed6332eaf456c71a1699abc7e30963",
}

func expectedArchiveName(goos, goarch, ver string) (string, error) {
	switch goos + "/" + goarch {
	case "windows/amd64":
		return fmt.Sprintf("ccdt-%s-windows-x64.zip", ver), nil
	case "linux/amd64":
		return fmt.Sprintf("ccdt-%s-linux-x64.tar.gz", ver), nil
	case "linux/arm64":
		return fmt.Sprintf("ccdt-%s-linux-arm64.tar.gz", ver), nil
	case "darwin/amd64":
		return fmt.Sprintf("ccdt-%s-mac-x64.tar.gz", ver), nil
	case "darwin/arm64":
		return fmt.Sprintf("ccdt-%s-mac-arm64.tar.gz", ver), nil
	default:
		return "", fmt.Errorf("unsupported OS/arch for offline ccdt package: %s/%s", goos, goarch)
	}
}

func parseSHA256SUMSLine(sums []byte, fileName string) string {
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		target := strings.TrimPrefix(fields[1], "*")
		if target == fileName && len(fields[0]) == 64 {
			return strings.ToLower(fields[0])
		}
	}
	return ""
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func expectedOfflineArchiveSHA(dir, archiveName string) (string, bool) {
	if pinned, ok := pinnedOfficialChecksums[archiveName]; ok {
		return pinned, true
	}
	for _, cand := range []string{
		filepath.Join(dir, "SHA256SUMS"),
		filepath.Join(filepath.Dir(dir), "SHA256SUMS"),
	} {
		if data, err := os.ReadFile(cand); err == nil {
			if want := parseSHA256SUMSLine(data, archiveName); want != "" {
				return want, true
			}
		}
	}
	return "", false
}

func findOfflineCcdtInDirs(archiveName string, dirs []string) (archivePath, sha string, found bool, err error) {
	seen := make(map[string]bool)
	for _, d := range dirs {
		if strings.TrimSpace(d) == "" {
			continue
		}
		abs, aerr := filepath.Abs(d)
		if aerr != nil {
			continue
		}
		if seen[abs] {
			continue
		}
		seen[abs] = true
		cand := filepath.Join(abs, archiveName)
		st, serr := os.Stat(cand)
		if serr != nil || st.IsDir() {
			continue
		}
		want, ok := expectedOfflineArchiveSHA(abs, archiveName)
		if !ok {
			continue
		}
		got, herr := fileSHA256(cand)
		if herr != nil {
			return "", "", true, fmt.Errorf("cannot hash %s: %w", cand, herr)
		}
		if !strings.EqualFold(got, want) {
			return "", "", true, fmt.Errorf("offline archive %s SHA256 mismatch: got %s want %s — ABORTED", cand, got, want)
		}
		return cand, got, true, nil
	}
	return "", "", false, nil
}

func offlineSearchDirs() []string {
	var dirs []string
	if env := strings.TrimSpace(os.Getenv("CCD_OFFLINE_DIR")); env != "" {
		dirs = append(dirs, env)
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		dirs = append(dirs,
			exeDir,
			filepath.Join(exeDir, "official"),
			filepath.Join(exeDir, "payload"),
			filepath.Join(exeDir, "installers"),
			filepath.Join(exeDir, "..", "official"),
			filepath.Join(exeDir, "..", "payload"),
			filepath.Join(exeDir, "..", "installers"),
			filepath.Join(exeDir, "..", "dist"),
			filepath.Join(exeDir, "..", "share", "ccd", "official"),
			filepath.Join(exeDir, "..", "share", "ccd"),
		)
	}
	return dirs
}

func installFromOfflineArchive(archivePath string) error {
	dir, err := os.MkdirTemp("", "ccd-offline-install-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	var unpack *exec.Cmd
	if runtime.GOOS == "windows" {
		tarExe := filepath.Join(os.Getenv("WINDIR"), "System32", "tar.exe")
		if _, err := os.Stat(tarExe); err != nil {
			tarExe = "tar.exe"
		}
		unpack = exec.Command(tarExe, "-xf", archivePath, "-C", dir)
	} else {
		unpack = exec.Command("tar", "-xzf", archivePath, "-C", dir)
	}
	unpack.Stdout, unpack.Stderr = os.Stdout, os.Stderr
	if err := unpack.Run(); err != nil {
		return fmt.Errorf("failed to unpack %s: %w", archivePath, err)
	}

	var run *exec.Cmd
	if runtime.GOOS == "windows" {
		script := filepath.Join(dir, "ccdt", "install.ps1")
		if _, err := os.Stat(script); err != nil {
			return fmt.Errorf("offline archive missing ccdt\\install.ps1")
		}
		run = exec.Command("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script)
	} else {
		script := filepath.Join(dir, "ccdt", "install.sh")
		if _, err := os.Stat(script); err != nil {
			return fmt.Errorf("offline archive missing ccdt/install.sh")
		}
		run = exec.Command("sh", script)
	}
	run.Stdin, run.Stdout, run.Stderr = os.Stdin, os.Stdout, os.Stderr
	return run.Run()
}

// installCcdt installs the pinned official client. It never replaces an
// installed client with an older one and never runs on its own: this is only
// reached from an explicit `-install-ccdt`.
func installCcdt(cfg *Config) error {
	ic := detectClientsFunc()
	if cliSharedWithGUI(ic) {
		if ic.CLIVer == cfg.ExpectedCcdtVer && ic.CLIVer != "" {
			return nil
		}
		return errors.New("the desktop client owns the CLI; use ccd update --client to preserve the link")
	}
	if ic.CLIPath != "" && ic.CLIVer == "" {
		return errors.New("installed CLI version unknown; refusing replacement")
	}
	if curPath, curVer := ic.CLIPath, ic.CLIVer; curVer != "" {
		if cmp, ok := compareVersions(curVer, cfg.ExpectedCcdtVer); ok {
			if cmp == 0 {
				fmt.Printf("[i] official ccdt %s is already installed (%s) — nothing to do.\n", curVer, curPath)
				return nil
			}
			if cmp > 0 {
				return fmt.Errorf("refusing to downgrade: installed ccdt %s (%s) is newer than the pinned version %s — this launcher never downgrades or replaces an installed official client; update expected_ccdt_version with `ccd -setup` if the newer version is the one you want to pin", curVer, curPath, cfg.ExpectedCcdtVer)
			}
		}
	}
	if cfg.ReleaseVersion != cfg.ExpectedCcdtVer {
		return fmt.Errorf("refusing to install: release_version %s and expected_ccdt_version %s differ, so the official manifest and the pinned version would not match — fix one of them with `ccd -setup`", cfg.ReleaseVersion, cfg.ExpectedCcdtVer)
	}
	m, _ := loadCompat()
	if m == nil || cfg.ReleaseRepo != defaultRepo {
		return errors.New("a trusted compatibility manifest and the official repository are required")
	}
	if _, err := approvedVersion(m, cfg.ExpectedCcdtVer); err != nil {
		return err
	}
	if ic.GUIPath != "" && ic.GUIVer != cfg.ExpectedCcdtVer {
		return errors.New("the desktop version differs; use a coordinated client update")
	}
	if archiveName, err := expectedArchiveName(runtime.GOOS, runtime.GOARCH, cfg.ExpectedCcdtVer); err == nil {
		if archivePath, sha, found, oerr := findOfflineCcdtInDirs(archiveName, offlineSearchDirs()); oerr != nil {
			return oerr
		} else if found {
			fmt.Printf("[+] verified offline official package %s (SHA256: %s)\n", archivePath, sha)
			fmt.Println("[*] installing ccdt offline ...")
			return installFromOfflineArchive(archivePath)
		}
	}

	installer := "install-ccdt.sh"
	if runtime.GOOS == "windows" {
		installer = "install-ccdt.ps1"
	}
	base := fmt.Sprintf("https://github.com/%s/releases/download/v%s", cfg.ReleaseRepo, cfg.ReleaseVersion)

	fmt.Println("[*] offline package not bundled nearby; fetching official release manifest (release.json) ...")
	manifest, err := httpGet(base + "/release.json")
	if err != nil {
		return fmt.Errorf("cannot read release.json: %w", err)
	}
	var rel struct {
		Version string        `json:"version"`
		Files   []releaseFile `json:"files"`
	}
	if err := json.Unmarshal(manifest, &rel); err != nil {
		return fmt.Errorf("release.json unreadable: %w", err)
	}
	var want *releaseFile
	for i := range rel.Files {
		if rel.Files[i].Name == installer {
			want = &rel.Files[i]
		}
	}
	if want == nil {
		return fmt.Errorf("%s not listed in official release.json", installer)
	}
	fmt.Printf("[*] downloading official installer %s (pinning version %s) ...\n", installer, cfg.ExpectedCcdtVer)
	script, err := httpGet(base + "/" + installer)
	if err != nil {
		return fmt.Errorf("cannot download installer: %w", err)
	}
	sum := sha256.Sum256(script)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, want.SHA) {
		return fmt.Errorf("installer SHA256 mismatch: got %s want %s — ABORTED", got, want.SHA)
	}
	fmt.Printf("[+] installer SHA256 verified: %s\n", got)

	dir, err := os.MkdirTemp("", "ccd-install-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	dst := filepath.Join(dir, installer)
	if err := os.WriteFile(dst, script, 0o700); err != nil {
		return err
	}

	var c *exec.Cmd
	env := append(os.Environ(), "CCDT_VERSION="+cfg.ExpectedCcdtVer)
	if runtime.GOOS == "windows" {
		c = exec.Command("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", dst)
	} else {
		c = exec.Command("sh", dst)
	}
	c.Env = env
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	fmt.Println("[*] running OFFICIAL installer (it downloads the package and verifies it against the release SHA256SUMS) ...")
	return c.Run()
}

func httpGet(url string) ([]byte, error) {
	client := &http.Client{Timeout: 90 * time.Second}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		resp, err := client.Get(url)
		if err != nil {
			lastErr = err
			time.Sleep(2 * time.Second)
			continue
		}
		data, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			lastErr = err
			time.Sleep(2 * time.Second)
			continue
		}
		if resp.StatusCode != 200 {
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
			time.Sleep(2 * time.Second)
			continue
		}
		return data, nil
	}
	return nil, lastErr
}

// ---------- tunnel state ----------
// Probing lives in tunnel_probe.go; starting, ownership and reconnection in
// tunnel_manager.go.

func findSSH() (string, error) {
	if runtime.GOOS == "windows" {
		cands := []string{
			`C:\Program Files\Git\usr\bin\ssh.exe`,
			filepath.Join(os.Getenv("WINDIR"), "System32", "OpenSSH", "ssh.exe"),
		}
		for _, c := range cands {
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				return c, nil
			}
		}
		if p, err := exec.LookPath("ssh"); err == nil {
			return p, nil
		}
		return "", errors.New("no ssh.exe found (Git for Windows or Windows OpenSSH)")
	}
	return exec.LookPath("ssh")
}

// ---------- single instance (one dev session per device) ----------

var sessionLockTaken bool

func acquireSessionLock() bool {
	p := filepath.Join(filepath.Dir(configPath()), "session.lock")
	if data, err := os.ReadFile(p); err == nil {
		var pid int
		if _, _ = fmt.Sscanf(strings.TrimSpace(string(data)), "%d", &pid); pid > 0 && processAlive(pid) {
			fmt.Printf("[!] 已有一个 CCD 开发会话在运行 (PID %d)。", pid)
			fmt.Println("本启动器不会结束其他会话或关闭它们的隧道；请先退出该会话，或结束对应进程后再启动。")
			return false
		}
	}
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, []byte(fmt.Sprint(os.Getpid())), 0o600); err != nil {
		return true // cannot write the lock: proceed without it rather than block the user
	}
	sessionLockTaken = true
	return true
}

func releaseSessionLock() {
	if !sessionLockTaken {
		return
	}
	sessionLockTaken = false
	_ = os.Remove(filepath.Join(filepath.Dir(configPath()), "session.lock"))
}

// ---------- pre-seeded SSH host key pinning ----------

// ensureKnownHosts pins the server SSH HOST public key before the first
// connection so host-key verification stays fully enforced (nothing is
// auto-accepted); the pinned key was taken from the operator's trusted
// known_hosts. Only applied for the pre-seeded server address.
func ensureKnownHosts(cfg *Config) {
	line := strings.TrimSpace(deployKnownHostsLine)
	if cfg.SSHMode != "ssh" || line == "" || cfg.SSHHost != deploySSHHost {
		return
	}
	token := knownHostsToken(line)
	if token == "" {
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	dir := filepath.Join(home, ".ssh")
	kh := filepath.Join(dir, "known_hosts")
	data, _ := os.ReadFile(kh)
	if strings.Contains(string(data), token) {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(kh, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	if _, err := f.WriteString(line + "\n"); err == nil {
		fmt.Printf("[+] server SSH host key pinned in %s (host-key verification stays ON)\n", kh)
	}
}

// ---------- first-run onboarding (one command does everything) ----------

func formatRestrictedAuthLine(pubLine, port, devName string) string {
	fields := strings.Fields(strings.TrimSpace(pubLine))
	keyPart := strings.TrimSpace(pubLine)
	if len(fields) >= 2 {
		keyPart = fields[0] + " " + fields[1]
	}
	comment := strings.TrimSpace(devName)
	if comment != "" {
		return fmt.Sprintf("restrict,port-forwarding,permitopen=\"127.0.0.1:%s\",command=\"/bin/false\" %s %s", port, keyPart, comment)
	}
	return fmt.Sprintf("restrict,port-forwarding,permitopen=\"127.0.0.1:%s\",command=\"/bin/false\" %s", port, keyPart)
}

func runOnboarding(existing *Config) int {
	var cfg *Config
	if existing != nil {
		cfg = existing
		fmt.Println("=== CCD 继续首次设备初始化 ===")
		fmt.Printf("[1/5] 已加载配置 %s（mode=%s user=%s key=%s）\n", configPath(), cfg.SSHMode, cfg.SSHUser, cfg.SSHKey)
	} else {
		fmt.Println("=== CCD 首次运行初始化 ===")
		fmt.Println("    公开连接参数已预置（服务器地址/端口/版本/证书指纹/SSH 主机公钥）。全程无秘密经手：")
		fmt.Println("    服务凭据稍后由你亲自键入（直达官方 ccdt 的 stdin）；SSH 私钥在本机独立生成、永不上传。")

		cfg = defaultConfig()
		cfg.SetupState = "awaiting_auth"
		defKey := cfg.SSHKey

		fmt.Printf("\n[1/5] SSH 账户 [%s]（服务器专用隧道账户，高级用户可改）：", cfg.SSHUser)
		line, _ := stdin.ReadString('\n')
		if s := strings.TrimSpace(line); s != "" {
			cfg.SSHUser = s
		}
		if cfg.SSHHost == "" {
			fmt.Print("      服务器地址（SSH 主机名或 IP，只用于本机建立回环隧道）：")
			line, _ = stdin.ReadString('\n')
			cfg.SSHHost = strings.TrimSpace(line)
			if cfg.SSHHost == "" {
				fail("服务器地址不能为空")
			}
		}
		if cfg.CertSHA256 == "" {
			fmt.Println("      服务器 TLS 证书 SHA256 指纹（在服务器上经可信 SSH 通道获取）：")
			fmt.Println("        openssl x509 -in <数据目录>/tls/control.crt -noout -fingerprint -sha256")
			fmt.Print("      粘贴指纹（带冒号或纯十六进制）：")
			line, _ = stdin.ReadString('\n')
			cfg.CertSHA256 = normalizeFingerprint(line)
			if !validFingerprint(cfg.CertSHA256) {
				fail("指纹必须是 64 位十六进制字符")
			}
		}
		fmt.Printf("      本机隧道专用私钥路径 [%s]：", defKey)
		line, _ = stdin.ReadString('\n')
		if s := strings.TrimSpace(line); s != "" {
			defKey = s
		}
		cfg.SSHKey = defKey
		if err := saveConfig(cfg); err != nil {
			fail("cannot write config: %v", err)
		}
		fmt.Printf("      配置已写入 %s（只含公开数据）\n", configPath())
	}

	fmt.Println("\n[2/5] 官方 ccdt 检测与安装")
	_, curVer, found := findCcdtFunc()
	if !found || curVer != cfg.ExpectedCcdtVer {
		msg := "未检测到官方 ccdt。现在安装（SHA256 校验，优先使用本地离线包，版本固定）？"
		if found {
			msg = fmt.Sprintf("当前 ccdt 版本 %s 与期望 %s 不一致。现在安装固定版本？", curVer, cfg.ExpectedCcdtVer)
		}
		if confirm(msg, true) {
			if err := installCcdt(cfg); err != nil {
				fail("ccdt install failed: %v", err)
			}
			reportCcdt(cfg)
		} else {
			fmt.Printf("[i] 稍后运行 %s -install-ccdt，然后重新执行本向导。\n", os.Args[0])
			return 1
		}
	} else {
		reportCcdt(cfg)
	}

	if cfg.SSHMode == "ssh" {
		fmt.Println("\n[3/5] 本机设备授权（一次性）")
		defName, _ := os.Hostname()
		if defName == "" {
			defName = "ccd-device"
		}
		fmt.Println("授权方式：")
		fmt.Println("  1) 激活码自助注册（推荐：管理端 CCD-Admin → 5) 签发激活码；设备自行注册，管理电脑无需在线）")
		fmt.Println("  2) 本机生成公钥，由管理端 CCD-Admin → 2) 添加设备授权（原有方式）")
		fmt.Print("选择 [1]: ")
		choice, _ := stdin.ReadString('\n')
		authorized := false
		if c := strings.TrimSpace(choice); c == "" || c == "1" {
			authorized = activationFlow(cfg)
		}
		if !authorized {
			var devName string
			if _, err := os.Stat(cfg.SSHKey); errors.Is(err, os.ErrNotExist) {
				fmt.Printf("[i] 设备名称 [%s]（写入 SSH 公钥与管理端备注，便于识别）：", defName)
				line, _ := stdin.ReadString('\n')
				devName = strings.TrimSpace(line)
				if devName == "" {
					devName = defName
				}
				keygen, err := findSSHKeygen()
				if err != nil {
					fail("%v", err)
				}
				fmt.Printf("[*] 正在为本设备独立生成 Ed25519 隧道私钥 %s（口令由 ssh-keygen 原生询问，可直接回车留空）\n", cfg.SSHKey)
				_ = os.MkdirAll(filepath.Dir(cfg.SSHKey), 0o700)
				kg := exec.Command(keygen, "-t", "ed25519", "-C", devName, "-f", cfg.SSHKey)
				kg.Stdin, kg.Stdout, kg.Stderr = os.Stdin, os.Stdout, os.Stderr
				if err := kg.Run(); err != nil {
					fail("keygen failed: %v", err)
				}
			} else {
				fmt.Printf("[i] 检测到本机已存在隧道密钥：%s\n", cfg.SSHKey)
				fmt.Printf("[i] 设备名称 [%s]（写入授权备注，便于 CCD-Admin.exe 识别）：", defName)
				line, _ := stdin.ReadString('\n')
				devName = strings.TrimSpace(line)
				if devName == "" {
					devName = defName
				}
			}
			pub, err := os.ReadFile(cfg.SSHKey + ".pub")
			if err != nil {
				fail("cannot read %s.pub: %v", cfg.SSHKey, err)
			}
			pubLine := strings.TrimSpace(string(pub))
			authLine := formatRestrictedAuthLine(pubLine, cfg.ServerPort, devName)
			fmt.Println("[i] 新设备 SSH 公钥已就绪，请通过管理端完成一次性授权（二选一）：")
			fmt.Println("    A. 推荐（管理电脑运行现有 CCD-Admin.exe → 选择 2) 添加设备授权）：")
			fmt.Println("       设备名称填：" + devName)
			fmt.Println("       粘贴下方公钥：")
			fmt.Println("       " + pubLine)
			fmt.Println("    B. 备用（手动追加到服务器隧道账户 authorized_keys）：")
			fmt.Println("       " + authLine)
			fmt.Println("    （私钥保留在本机，永不打包或上传）")
			if !confirm("已在 CCD-Admin.exe 或服务器完成本设备公钥授权？", false) {
				cfg.SetupState = "awaiting_auth"
				_ = saveConfig(cfg)
				fmt.Println("[i] 完成授权后重新运行本启动器即可从此步继续（配置与密钥已保留）。")
				return 1
			}
		}
	}

	fmt.Println("\n[4/5] 隧道验证与官方服务凭据登录")
	var h *tunnelHandle
	for attempt := 1; ; attempt++ {
		ensureKnownHosts(cfg)
		st, hh := ensureTunnelHandle(cfg)
		h = hh
		if st == tsHealthy {
			break
		}
		cleanupTunnel(cfg, h)
		fmt.Printf("[!] 隧道未就绪（第 %d 次，状态 %s）。请确认已在 CCD-Admin.exe → 1) 中看到本设备公钥，然后可重试。\n", attempt, st)
		if !confirm("重试连接？", true) {
			cfg.SetupState = "awaiting_auth"
			_ = saveConfig(cfg)
			fmt.Println("[i] 配置已保存；完成授权后重新运行本启动器继续。")
			return 1
		}
	}
	ccdPath, clientVer, found := findCcdtFunc()
	if !found {
		cleanupTunnel(cfg, h)
		fail("ccdt not found after install step")
	}
	if checkProtocol(cfg, h, clientVer, nil) != protoEqual {
		cleanupTunnel(cfg, h)
		return 1
	}
	if code := loginOnce(cfg, ccdPath); code != 0 {
		cleanupTunnel(cfg, h)
		return code
	}
	cfg.SetupState = "ready"
	if err := saveConfig(cfg); err != nil {
		cleanupTunnel(cfg, h)
		fail("cannot update config: %v", err)
	}

	fmt.Println("\n[5/5] 选择项目并启动")
	dir, err := resolveProject("")
	if err != nil {
		cleanupTunnel(cfg, h)
		fmt.Printf("[i] %v\n", err)
		return 0
	}
	fmt.Printf("[*] launching official ccdt in %s\n", dir)
	code := launchInteractive(ccdPath, dir, nil)
	cleanupTunnel(cfg, h)
	return code
}

// ---------- one-time ssh authorization ----------

func sshAuthFlow(cfg *Config) {
	if cfg.SSHMode != "ssh" {
		fail("-ssh-auth applies to ssh mode")
	}
	keygen, err := findSSHKeygen()
	if err != nil {
		fail("%v", err)
	}

	fmt.Println("SSH authorization style for this device:")
	fmt.Printf("  1) tunnel-only restricted key  [RECOMMENDED for new devices]\n")
	fmt.Printf("     the key may ONLY open the 127.0.0.1:%s forward — no shell, no other forwarding,\n", cfg.ServerPort)
	fmt.Printf("     no admin rights on the server (authorized_keys line uses restrict/port-forwarding/permitopen)\n")
	fmt.Println("  2) full-access key (management-style, like a normal personal key)")
	fmt.Print("choose [1/2]: ")
	choice, _ := stdin.ReadString('\n')
	choice = strings.TrimSpace(choice)

	var keyPath, authLine string
	if choice == "2" {
		defKey := cfg.SSHKey
		if defKey == "" {
			home, _ := os.UserHomeDir()
			defKey = filepath.Join(home, ".ssh", "id_ed25519")
		}
		fmt.Printf("private key path [%s]: ", defKey)
		k, _ := stdin.ReadString('\n')
		keyPath = strings.TrimSpace(k)
		if keyPath == "" {
			keyPath = defKey
		}
	} else {
		home, _ := os.UserHomeDir()
		defKey := filepath.Join(home, ".ssh", "ccd_tunnel_ed25519")
		if runtime.GOOS == "windows" {
			defKey = filepath.Join(os.Getenv("USERPROFILE"), ".ssh", "ccd_tunnel_ed25519")
		}
		fmt.Printf("tunnel-only private key path [%s]: ", defKey)
		k, _ := stdin.ReadString('\n')
		keyPath = strings.TrimSpace(k)
		if keyPath == "" {
			keyPath = defKey
		}
	}

	if _, err := os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
		fmt.Printf("[*] generating a new SSH key at %s (passphrase prompt is native ssh-keygen)\n", keyPath)
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
			fail("cannot create .ssh directory: %v", err)
		}
		c := exec.Command(keygen, "-t", "ed25519", "-f", keyPath)
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := c.Run(); err != nil {
			fail("keygen failed: %v", err)
		}
	}
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		fail("cannot read %s.pub: %v", keyPath, err)
	}
	pubLine := strings.TrimSpace(string(pub))

	if choice == "2" {
		authLine = pubLine
	} else {
		devName, _ := os.Hostname()
		if devName == "" {
			devName = "ccd-device"
		}
		authLine = formatRestrictedAuthLine(pubLine, cfg.ServerPort, devName)
	}

	fmt.Println()
	fmt.Println("[i] 方式 A（推荐）：在管理电脑运行 CCD-Admin.exe → 2) 添加设备授权，粘贴本机公钥：")
	fmt.Println("    " + pubLine)
	fmt.Println("[i] 方式 B（手动写入服务器 authorized_keys 的完整受限授权行）：")
	fmt.Println("    " + authLine)
	fmt.Println()

	if cfg.SSHUser == defaultTunnelUser {
		cfg.SSHKey = keyPath
		if err := saveConfig(cfg); err != nil {
			fail("cannot update config: %v", err)
		}
		fmt.Printf("[+] ssh_key 已更新为 %s；请在 CCD-Admin.exe 完成授权后直接运行启动器。\n", keyPath)
		return
	}

	fmt.Printf("[*] authorizing this machine on %s@%s (native ssh will ask for the server password once,\n", cfg.SSHUser, cfg.SSHHost)
	fmt.Println("    or will use an existing management key if one is already authorized).")
	if !confirm("append this line now?", false) {
		fmt.Println("[i] skipped. Append the line shown above manually, then run -setup to point ssh_key at:")
		fmt.Println("    " + keyPath)
		return
	}
	sshExe, err := findSSH()
	if err != nil {
		fail("%v", err)
	}
	ensureKnownHosts(cfg)
	remoteCmd := "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
	args := []string{}
	if cfg.SSHPort != "" && cfg.SSHPort != "22" {
		args = append(args, "-p", cfg.SSHPort)
	}
	args = append(args, fmt.Sprintf("%s@%s", cfg.SSHUser, cfg.SSHHost), remoteCmd)
	c := exec.Command(sshExe, args...)
	c.Stdin = io.MultiReader(strings.NewReader(authLine+"\n"), os.Stdin)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		fail("ssh authorization failed: %v", err)
	}
	cfg.SSHKey = keyPath
	if err := saveConfig(cfg); err != nil {
		fail("cannot update config: %v", err)
	}
	fmt.Printf("[+] public key installed; ssh_key now points at %s\n", keyPath)
	if choice != "2" {
		fmt.Println("[i] this key can only forward to 127.0.0.1:" + cfg.ServerPort + " — even if it leaks, it grants no shell access.")
	}
}

func findSSHKeygen() (string, error) {
	if runtime.GOOS == "windows" {
		if ssh, err := findSSH(); err == nil {
			kg := filepath.Join(filepath.Dir(ssh), "ssh-keygen.exe")
			if st, err := os.Stat(kg); err == nil && !st.IsDir() {
				return kg, nil
			}
		}
		return exec.LookPath("ssh-keygen")
	}
	return exec.LookPath("ssh-keygen")
}

// ---------- login (official ccdt login; token typed by the user) ----------

func loginOnce(cfg *Config, ccdPath string) int {
	fp := colonFingerprint(cfg.CertSHA256)
	fmt.Println("[*] running official `ccdt login` — paste your SERVICE TOKEN when asked (it goes to ccdt via stdin; the launcher never reads it).")
	c := ccdtCommand(ccdPath, "login", cfg.ServerURL, "--fingerprint", fp, "--token-stdin")
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		fmt.Printf("[!] ccdt login failed: %v\n", err)
		return 1
	}
	return 0
}

func colonFingerprint(hexFP string) string {
	hexFP = normalizeFingerprint(hexFP)
	var b strings.Builder
	for i, r := range []rune(hexFP) {
		if i > 0 && i%2 == 0 {
			b.WriteRune(':')
		}
		b.WriteRune(r)
	}
	return strings.ToUpper(b.String())
}

// ---------- project resolution & check ----------

func resolveProject(flagDir string) (string, error) {
	if flagDir != "" {
		if !isDir(flagDir) {
			return "", fmt.Errorf("project directory does not exist: %s", flagDir)
		}
		return filepath.Abs(flagDir)
	}
	cwd, _ := os.Getwd()
	exe, err := os.Executable()
	exeDir := ""
	if err == nil {
		exeDir = filepath.Dir(exe)
	}
	if isDir(cwd) && !sameDir(cwd, exeDir) {
		return filepath.Abs(cwd)
	}

	outf("project directory to open (Enter to cancel): ")
	line, _ := stdin.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return "", errors.New("cancelled")
	}
	if !isDir(line) {
		return "", fmt.Errorf("project directory does not exist: %s", line)
	}
	return filepath.Abs(line)
}

// protocolVerdict is the outcome of comparing the protocol number the server
// reports over /health with the one the installed client speaks.
type protocolVerdict int

const (
	protoUnknown     protocolVerdict = iota
	protoEqual                       // same wire protocol
	protoClientOlder                 // client cannot talk to this server: hard stop
	protoClientNewer                 // never allow an implicit server upgrade
)

// checkProtocol compares the protocol number the server reports over /health
// with the installed client's exact mapping. Only an equality permits launch.
func checkProtocol(cfg *Config, h *tunnelHandle, clientVer string, log *Logger) protocolVerdict {
	if h == nil || !h.probe.usable() || h.probe.Protocol <= 0 {
		outln("[!] server protocol unknown: a verified TLS /health result is required.")
		return protoUnknown
	}
	serverProto := h.probe.Protocol
	if state, err := loadProtocolTrustState(); err != nil {
		outln("[!] protocol trust state is unreadable; refusing to start.")
		return protoUnknown
	} else if reason, revoked := state.Revoked[clientVer]; revoked {
		outf("[!] ccdt %s is revoked: %s; refusing to start.\n", orUnknownVersion(clientVer), reason)
		return protoUnknown
	}
	clientProto, known := clientProtocol(clientVer)
	if !known && clientVer != "" {
		m, _, err := refreshIndependentCompat(cfg)
		if err != nil {
			outf("[!] signed compatibility refresh failed: %v\n", err)
		} else {
			clientProto, known, _ = defaultProtocolResolver.ResolveClient(m, clientVer)
		}
	}
	if !known {
		outf("[!] client protocol unknown for ccdt %s; server protocol %d. No trusted mapping; refusing to guess.\n", orUnknownVersion(clientVer), serverProto)
		log.logf("protocol unknown: server=%d client=%s", serverProto, clientVer)
		return protoUnknown
	}
	switch {
	case serverProto > clientProto:
		outf("[!] protocol mismatch: the server speaks protocol %d, the installed ccdt %s speaks %d.\n", serverProto, clientVer, clientProto)
		outln("    refusing launch: check the installed client and server versions with your administrator.")
		log.logf("protocol mismatch (client older): server=%d client=%s(%d)", serverProto, clientVer, clientProto)
		return protoClientOlder
	case serverProto < clientProto:
		outf("[!] protocol mismatch: the server speaks protocol %d, the installed ccdt %s speaks %d.\n", serverProto, clientVer, clientProto)
		outln("    refusing launch: the launcher will not upgrade the server or downgrade the client.")
		log.logf("protocol mismatch (client newer): server=%d client=%s(%d)", serverProto, clientVer, clientProto)
		return protoClientNewer
	default:
		outf("[i] server protocol %d matches ccdt %s (wire protocol compatible; this does NOT imply feature parity).\n", serverProto, clientVer)
		log.logf("protocol ok: server=%d client=%s(%d)", serverProto, clientVer, clientProto)
		return protoEqual
	}
}

// printDiagnostics is the layered read-only report behind `ccd -check`. It
// starts nothing and kills nothing: it only inspects configuration, the
// installed client, the local port and the tunnel lease.
func printDiagnostics(cfg *Config, log *Logger) {
	outf("=== CCD launcher diagnostics (%s/%s, launcher %s) ===\n", runtime.GOOS, runtime.GOARCH, appVersion)

	outln("[1] configuration")
	outf("    file            : %s\n", configPath())
	if _, err := os.Stat(configPath()); err != nil {
		outln("    status          : MISSING — run `ccd` for guided onboarding, or `ccd -setup` (defaults shown below)")
	} else {
		outln("    status          : present")
	}
	outf("    mode            : %s\n", cfg.SSHMode)
	outf("    server url      : %s\n", cfg.ServerURL)
	outf("    local forward   : 127.0.0.1:%s -> 127.0.0.1:%s\n", cfg.localPort(), cfg.ServerPort)
	outf("    expected ccdt   : %s (pinned; the launcher never upgrades ccdt by itself)\n", cfg.ExpectedCcdtVer)
	outf("    pinned TLS fp   : %s\n", cfg.CertSHA256)

	outln("[2] official ccdt client")
	reportCcdt(cfg)
	verdict, why := verifyCcdtEndpoint(cfg)
	outf("    endpoint        : %s — %s\n", verdict, why)
	if _, clientVer, found := findCcdtFunc(); found && clientVer != "" {
		if spoken, ok := clientProtocol(clientVer); ok {
			outf("    client protocol : %d (from the verified compatibility manifest / official history)\n", spoken)
		} else {
			outf("    client protocol : unknown for ccdt %s (newest known %d)\n", clientVer, highestKnownProtocol())
		}
	}

	outln("[3] ssh")
	if cfg.SSHMode == "ssh" {
		if _, err := os.Stat(cfg.SSHKey); err == nil {
			outf("    private key     : %s (present; never read or logged)\n", cfg.SSHKey)
		} else {
			outf("    private key     : %s (MISSING — run `ccd -ssh-auth`)\n", cfg.SSHKey)
		}
		outf("    account         : %s@%s\n", cfg.SSHUser, cfg.SSHHost)
		outf("    keepalive       : ServerAliveInterval=%d ServerAliveCountMax=%d\n", cfg.keepaliveInterval(), cfg.keepaliveCount())
	} else {
		outln("    direct mode: no ssh tunnel is used")
	}

	outln("[4] local port and tunnel (read-only probe — nothing is started, nothing is killed)")
	pr := probeFunc(cfg)
	outf("    listeners       : %d (loopback only: %v, owning pid: %s)\n", len(pr.Listeners), pr.LoopbackOnly, pidOrUnknown(pr.OwnerPID))
	outf("    probe state     : %s\n", describeProbe(pr))
	switch pr.State {
	case probeHealthy:
		outln("    TLS fingerprint : verified against the pinned value")
		outf("    server protocol : %d (adapter %s)\n", pr.Protocol, orNone(pr.Adapter))
	case probeMismatch:
		outln("    TLS fingerprint : MISMATCH — a different service answers on this port; nothing was killed")
	default:
		outln("    TLS fingerprint : not verified (no pinned server behind the port right now)")
	}

	jsonPath, _ := leasePaths(cfg.localPort())
	lease, hasLease := readTunnelLease(jsonPath)
	if !hasLease {
		outln("    lease           : none — any tunnel on this port is treated as externally owned and is never closed by the launcher")
	} else {
		own, why := verifyLeaseOwnership(lease, cfg, pr)
		outf("    lease           : ssh pid %d, %d live holder(s)\n", lease.PID, len(pruneHolders(lease.Holders, 0, lease.HolderStarts)))
		outf("    ownership       : %s (%s)\n", own, why)
	}

	st := loadRuntimeState()
	outln("[5] tunnel history")
	outf("    reconnects      : %d\n", st.Reconnects)
	outf("    last disconnect : %s\n", orNone(st.LastDisconnect))
	outf("    last recovery   : %s\n", orNone(st.LastRecovery))
	outf("    last error      : %s (%s)\n", orNone(st.LastError), orNone(st.LastErrorAt))
	outf("    terminal grace  : %ds server-side retention (the launcher never changes it)\n", cfg.graceSeconds())

	outln("[6] launcher log")
	outf("    file            : %s (%d bytes x %d, credentials scrubbed, enabled with `ccd -debug`)\n", log.path, log.maxSize, log.maxFiles)

	printUpdateDiagnostics(cfg, pr.Protocol)
}

func pidOrUnknown(pid int) string {
	if pid <= 0 {
		return "unknown"
	}
	return itoa(pid)
}

// ---------- small helpers ----------

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func sameDir(a, b string) bool {
	if b == "" {
		return false
	}
	ra, ea := filepath.Abs(a)
	rb, eb := filepath.Abs(b)
	if ea != nil || eb != nil {
		return false
	}
	return strings.EqualFold(ra, rb) || ra == rb
}

func confirm(prompt string, def bool) bool {

	suffix := "[y/N]"
	if def {
		suffix = "[Y/n]"
	}
	outf("%s %s: ", prompt, suffix)
	line, _ := stdin.ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	if line == "" {
		return def
	}
	return strings.HasPrefix(line, "y")
}

func fail(format string, a ...interface{}) {
	outf("[!] "+format+"\n", a...)
	os.Exit(1)
}
