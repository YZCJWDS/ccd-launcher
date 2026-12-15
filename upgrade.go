package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Coordinated official upgrade (ccd update --all).
//
// One plan moves the server, the CLI and the GUI to the same official version,
// in that order, using only the official mechanisms:
//   - the server is upgraded with `cc-desk-tunnel upgrade --from <archive>` over
//     an ADMIN SSH session (never the restricted ccd-tunnel account), after the
//     official data backup;
//   - clients are installed from the official archives listed in the signed
//     compatibility manifest;
//   - on Ubuntu the CLI is left as the desktop client's own ccdt when it already
//     points there, so the standalone archive is not installed twice.
//
// Everything is downloaded and verified BEFORE the server is touched. Progress
// is written to ~/.ccd/upgrade-journal.json after every step, so a lost network
// or a closed terminal is resumed with `ccd update --resume`, which re-reads the
// real versions and skips what is already done.

const upgradeJournalName = "upgrade-journal.json"

type upgradeStep struct {
	Name     string `json:"name"`
	Status   string `json:"status"` // pending | running | done | skipped | failed
	Detail   string `json:"detail,omitempty"`
	Started  string `json:"started,omitempty"`
	Finished string `json:"finished,omitempty"`
}

type upgradeJournal struct {
	ID           string            `json:"id"`
	Target       string            `json:"target"`
	From         string            `json:"from,omitempty"`
	CreatedAt    string            `json:"created_at"`
	UpdatedAt    string            `json:"updated_at"`
	Steps        []upgradeStep     `json:"steps"`
	Cache        map[string]string `json:"cache,omitempty"`
	ServerBackup string            `json:"server_backup,omitempty"`
	LastError    string            `json:"last_error,omitempty"`
}

func upgradeJournalPath() string { return statePath(upgradeJournalName) }

func loadUpgradeJournal() (*upgradeJournal, error) {
	data, err := os.ReadFile(upgradeJournalPath())
	if err != nil {
		return nil, err
	}
	var j upgradeJournal
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, err
	}
	return &j, nil
}

func saveUpgradeJournal(j *upgradeJournal) error {
	if j == nil {
		return nil
	}
	j.UpdatedAt = nowFunc().UTC().Format(time.RFC3339)
	data, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(upgradeJournalPath(), append(data, '\n'), 0o600)
}

func (j *upgradeJournal) step(name string) *upgradeStep {
	for i := range j.Steps {
		if j.Steps[i].Name == name {
			return &j.Steps[i]
		}
	}
	return nil
}

func (j *upgradeJournal) mark(name, status, detail string) {
	st := j.step(name)
	if st == nil {
		j.Steps = append(j.Steps, upgradeStep{Name: name})
		st = &j.Steps[len(j.Steps)-1]
	}
	st.Status = status
	if detail != "" {
		st.Detail = detail
	}
	now := nowFunc().UTC().Format(time.RFC3339)
	if status == "running" {
		st.Started = now
	} else {
		st.Finished = now
	}
	_ = saveUpgradeJournal(j)
}

// ---------- admin connection ----------

type adminConn struct {
	Host string `json:"ssh_host"`
	Port string `json:"ssh_port"`
	User string `json:"ssh_user"`
	Key  string `json:"ssh_key"`
}

// loadAdminConn reads the connection CCD-Admin already stores. The launcher
// never uses the restricted tunnel account for management, and never the
// tunnel key.
func loadAdminConn(cfg *Config) (adminConn, error) {
	var a adminConn
	data, err := os.ReadFile(filepath.Join(filepath.Dir(configPath()), "admin.json"))
	if err != nil {
		return a, errors.New("no management connection is configured (~/.ccd/admin.json): run CCD-Admin once, or set it up by hand")
	}
	if err := json.Unmarshal(data, &a); err != nil {
		return a, fmt.Errorf("~/.ccd/admin.json is unreadable: %w", err)
	}
	if a.Host == "" || a.User == "" || a.Key == "" {
		return a, errors.New("~/.ccd/admin.json needs ssh_host, ssh_user and ssh_key")
	}
	if a.Port == "" {
		a.Port = "22"
	}
	if strings.EqualFold(a.User, defaultTunnelUser) {
		return a, errors.New("the management account must not be the restricted tunnel account (ccd-tunnel); server upgrades need an admin account")
	}
	if cfg != nil && a.Key == cfg.SSHKey {
		return a, errors.New("the management key must not be the tunnel-only key; use the admin key")
	}
	return a, nil
}

func sshBaseArgs(a adminConn, tty bool) []string {
	args := []string{
		"-i", a.Key, "-p", a.Port,
		"-o", "StrictHostKeyChecking=yes",
		"-o", "ServerAliveInterval=15",
	}
	if tty {
		args = append(args, "-t")
	}
	return append(args, a.User+"@"+a.Host)
}

var (
	sshRunFunc       = realSSHRun
	sshOutputFunc    = realSSHOutput
	scpFunc          = realSCP
	installGUIFunc   = realInstallGUI
	confirmAllFunc   = confirmUpgradePhrase
	serverHealthFunc = realServerProtocol
)

func realSSHRun(a adminConn, cmd string, tty bool) error {
	ssh, err := findSSH()
	if err != nil {
		return err
	}
	c := exec.Command(ssh, append(sshBaseArgs(a, tty), cmd)...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c.Run()
}

func realSSHOutput(a adminConn, cmd string) (string, error) {
	ssh, err := findSSH()
	if err != nil {
		return "", err
	}
	c := exec.Command(ssh, append(sshBaseArgs(a, false), cmd)...)
	out, err := c.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func realSCP(a adminConn, local, remote string) error {
	scp := "scp"
	if ssh, err := findSSH(); err == nil {
		cand := filepath.Join(filepath.Dir(ssh), "scp")
		if isFile(cand) {
			scp = cand
		}
	}
	c := exec.Command(scp, "-i", a.Key, "-P", a.Port, "-o", "StrictHostKeyChecking=yes", local, a.User+"@"+a.Host+":"+remote)
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("scp failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func realServerProtocol(a adminConn, port string) (int, error) {
	out, err := sshOutputFunc(a, fmt.Sprintf("curl -sk --max-time 10 https://127.0.0.1:%s/health", port))
	if err != nil {
		return 0, fmt.Errorf("cannot read /health on the server: %w (%s)", err, out)
	}
	var payload struct {
		ProtocolVersion int `json:"protocolVersion"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		return 0, fmt.Errorf("unreadable /health answer: %w", err)
	}
	if payload.ProtocolVersion == 0 {
		return 0, errors.New("the server did not report a protocol version")
	}
	return payload.ProtocolVersion, nil
}

func realInstallGUI(archive string) error {
	if runtimeIsWindows() {
		c := exec.Command(archive)
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		return c.Run()
	}
	// Ubuntu: the official deb, overwrite install. sudo is never silent: if it
	// would prompt, the command is printed for the user to run.
	c := exec.Command("sudo", "-n", "dpkg", "-i", archive)
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sudo dpkg -i failed (%s); run it yourself: sudo dpkg -i %s", strings.TrimSpace(string(out)), archive)
	}
	return nil
}

func runtimeIsWindows() bool { return os.PathSeparator == '\\' }

func confirmUpgradePhrase(target string) bool {
	outf("Type UPGRADE %s to authorize the server and client upgrade: ", target)
	line, _ := stdin.ReadString('\n')
	return strings.TrimSpace(line) == "UPGRADE "+target
}

// ---------- plan ----------

type upgradePlan struct {
	Target      compatClient
	ServerNow   int
	CLINow      string
	GUINow      string
	CLIShared   bool
	NeedServer  bool
	NeedCLI     bool
	NeedGUI     bool
	Steps       []string
	CLIArchive  string
	GUIArchive  string
	SrvArchive  string
	ServerPath  string
	ServerPort  string
	Admin       adminConn
	FromVersion string
}

func newestApproved(m *compatManifest) (compatClient, bool) {
	var best compatClient
	found := false
	for _, c := range m.Clients {
		if !c.Approved {
			continue
		}
		if !found {
			best, found = c, true
			continue
		}
		if cmp, ok := compareVersions(c.Version, best.Version); ok && cmp > 0 {
			best = c
		}
	}
	return best, found
}

func buildUpgradePlan(cfg *Config, m *compatManifest, targetVersion string) (*upgradePlan, error) {
	p := &upgradePlan{ServerPort: cfg.ServerPort}
	var target compatClient
	if targetVersion != "" {
		c, ok := m.client(targetVersion)
		if !ok {
			return nil, fmt.Errorf("official %s is not in the verified compatibility manifest", targetVersion)
		}
		if !c.Approved {
			return nil, fmt.Errorf("official %s is not approved for use", c.Version)
		}
		if !c.Tested {
			outf("[!] official %s is approved but not yet runtime-tested; the coordinated upgrade is the test, keep the rollback ready\n", c.Version)
		}
		target = c
	} else {
		c, ok := newestApproved(m)
		if !ok {
			return nil, errors.New("the compatibility manifest has no approved official version")
		}
		if !c.Tested {
			return nil, fmt.Errorf("official %s is approved but not tested; name it explicitly with --to %s", c.Version, c.Version)
		}
		target = c
	}
	p.Target = target

	ic := detectClientsFunc()
	p.CLINow, p.GUINow = ic.CLIVer, ic.GUIVer
	p.CLIShared = cliSharedWithGUI(ic)
	if proto, err := probeServerProtocolFunc(cfg); err == nil {
		p.ServerNow = proto
	}

	if p.ServerNow != target.Protocol {
		p.NeedServer = true
	}
	if p.CLINow != "" && p.CLINow != target.Version && !p.CLIShared {
		p.NeedCLI = true
	}
	if p.GUINow != "" && p.GUINow != target.Version {
		p.NeedGUI = true
	}
	if p.CLIShared {
		p.NeedCLI = false
	}

	if p.NeedServer {
		a, err := loadAdminConn(cfg)
		if err != nil {
			return nil, err
		}
		p.Admin = a
		asset, ok := target.serverAsset()
		if !ok {
			return nil, fmt.Errorf("official %s has no server archive in the manifest", target.Version)
		}
		p.SrvArchive = asset.Name
	}
	if p.NeedCLI {
		asset, ok := target.assetFor(runtimeGOOS(), runtimeGOARCH())
		if !ok {
			return nil, fmt.Errorf("official %s has no CLI archive for %s/%s", target.Version, runtimeGOOS(), runtimeGOARCH())
		}
		p.CLIArchive = asset.Name
	}
	if p.NeedGUI {
		asset, ok := target.guiAssetFor(runtimeGOOS(), runtimeGOARCH())
		if !ok {
			return nil, fmt.Errorf("official %s has no desktop installer for %s/%s", target.Version, runtimeGOOS(), runtimeGOARCH())
		}
		p.GUIArchive = asset.Name
	}

	p.Steps = []string{"preflight"}
	if p.NeedServer {
		p.Steps = append(p.Steps, "server-backup", "server-upgrade")
	}
	if p.NeedCLI {
		p.Steps = append(p.Steps, "client-cli")
	}
	if p.NeedGUI {
		p.Steps = append(p.Steps, "client-gui")
	}
	p.Steps = append(p.Steps, "verify")
	return p, nil
}

func cliSharedWithGUI(ic installedClients) bool {
	if ic.CLIPath == "" || ic.GUIPath == "" {
		return false
	}
	isGUICcdt := func(p string) bool {
		p = strings.ToLower(filepath.ToSlash(p))
		return strings.Contains(p, "/resources/ccdt/") || strings.Contains(p, "cc desk tunnel")
	}
	if isGUICcdt(ic.CLIPath) {
		return true
	}
	// On Ubuntu ~/.local/bin/ccdt is a symlink the desktop client owns; resolve
	// it so the standalone archive is not installed on top of the shared copy.
	if resolved, err := filepath.EvalSymlinks(ic.CLIPath); err == nil && isGUICcdt(resolved) {
		return true
	}
	if target, err := os.Readlink(ic.CLIPath); err == nil && isGUICcdt(target) {
		return true
	}
	return false
}

func (p *upgradePlan) print() {
	outf("[i] official target: %s (protocol %d, %s)\n", p.Target.Version, p.Target.Protocol, p.Target.ReleaseTag)
	outf("    server  : protocol %s -> %d\n", protocolOrUnknown(p.ServerNow), p.Target.Protocol)
	outf("    ccdt    : %s -> %s%s\n", orUnknownVersion(p.CLINow), p.Target.Version, sharedNote(p.CLIShared))
	outf("    GUI     : %s -> %s\n", orUnknownVersion(p.GUINow), guiTarget(p))
	if p.NeedServer {
		outf("    admin   : %s@%s (key %s)\n", p.Admin.User, p.Admin.Host, p.Admin.Key)
	}
	outf("    steps   : %s\n", strings.Join(p.Steps, " -> "))
}

func sharedNote(shared bool) string {
	if shared {
		return " (carried by the GUI; no separate CLI install)"
	}
	return ""
}

func guiTarget(p *upgradePlan) string {
	if p.GUINow == "" {
		return "not installed (left alone)"
	}
	return p.Target.Version
}

func protocolOrUnknown(p int) string {
	if p <= 0 {
		return "unknown"
	}
	return fmt.Sprint(p)
}

// ---------- preflight ----------

func upgradeCacheDir(target string) (string, error) {
	dir, err := ensureStateDir()
	if err != nil {
		return "", err
	}
	dir = filepath.Join(dir, "cache", "upgrade", target)
	return dir, os.MkdirAll(dir, 0o700)
}

// preflight downloads and verifies every artifact before the server is touched.
func preflight(cfg *Config, j *upgradeJournal, p *upgradePlan) error {
	dir, err := upgradeCacheDir(p.Target.Version)
	if err != nil {
		return err
	}
	if j.Cache == nil {
		j.Cache = map[string]string{}
	}
	download := func(name string) (string, error) {
		if path, ok := j.Cache[name]; ok && isFile(path) {
			if sha, err := fileSHA256(path); err == nil && sha == assetSHA(p.Target, name) {
				return path, nil
			}
		}
		url, err := officialAssetURL(p.Target, name)
		if err != nil {
			return "", err
		}
		dst := filepath.Join(dir, name)
		size, sha, err := downloadToFile(url, dst, maxReleaseDownloadBytes)
		if err != nil {
			return "", err
		}
		want := assetSHA(p.Target, name)
		if !strings.EqualFold(sha, want) {
			_ = os.Remove(dst)
			return "", fmt.Errorf("%s: SHA256 %s does not match the manifest (%s)", name, sha, want)
		}
		if a, ok := assetByName(p.Target, name); ok && a.Size > 0 && size != a.Size {
			return "", fmt.Errorf("%s: downloaded %d bytes, manifest says %d", name, size, a.Size)
		}
		j.Cache[name] = dst
		_ = saveUpgradeJournal(j)
		return dst, nil
	}
	if p.NeedCLI {
		if _, err := download(p.CLIArchive); err != nil {
			return err
		}
	}
	if p.NeedGUI {
		if _, err := download(p.GUIArchive); err != nil {
			return err
		}
	}
	if p.NeedServer {
		path, err := download(p.SrvArchive)
		if err != nil {
			return err
		}
		remote := fmt.Sprintf("/tmp/ccd-server-%s.tar.gz", p.Target.Version)
		outf("[*] uploading the verified server archive to %s ...\n", p.Admin.Host)
		if err := scpFunc(p.Admin, path, remote); err != nil {
			return err
		}
		out, err := sshOutputFunc(p.Admin, fmt.Sprintf("sha256sum %s | awk '{print $1}'", remote))
		if err != nil {
			return fmt.Errorf("cannot verify the uploaded archive: %w", err)
		}
		want := assetSHA(p.Target, p.SrvArchive)
		if !strings.EqualFold(strings.TrimSpace(out), want) {
			return fmt.Errorf("the uploaded server archive has SHA256 %s, expected %s — ABORTED", strings.TrimSpace(out), want)
		}
		p.ServerPath = remote
		outf("[+] server archive verified on the host: %s\n", want)
	}
	return nil
}

func assetSHA(c compatClient, name string) string {
	if a, ok := assetByName(c, name); ok {
		return a.SHA256
	}
	return ""
}

func assetByName(c compatClient, name string) (compatAsset, bool) {
	for _, a := range c.Assets {
		if a.Name == name {
			return a, true
		}
	}
	return compatAsset{}, false
}

// ---------- execute ----------

func executeUpgrade(cfg *Config, j *upgradeJournal, p *upgradePlan, log *Logger) error {
	for _, name := range p.Steps {
		st := j.step(name)
		if st != nil && (st.Status == "done" || st.Status == "skipped") {
			continue
		}
		if done, why := upgradeStepSatisfied(cfg, p, name); done {
			j.mark(name, "skipped", why)
			outf("[=] %s already satisfied: %s\n", name, why)
			continue
		}
		j.mark(name, "running", "")
		outf("[*] %s\n", name)
		var err error
		switch name {
		case "preflight":
			err = preflight(cfg, j, p)
		case "server-backup":
			err = serverBackupStep(j, p)
		case "server-upgrade":
			err = serverUpgradeStep(cfg, j, p)
		case "client-cli":
			err = clientCLIStep(j, p)
		case "client-gui":
			err = clientGUIStep(j, p)
		case "verify":
			err = verifyUpgradeStep(cfg, j, p)
		}
		if err != nil {
			j.mark(name, "failed", err.Error())
			j.LastError = err.Error()
			_ = saveUpgradeJournal(j)
			return fmt.Errorf("%s: %w", name, err)
		}
		j.mark(name, "done", "")
	}
	return nil
}

func upgradeStepSatisfied(cfg *Config, p *upgradePlan, name string) (bool, string) {
	switch name {
	case "server-upgrade":
		proto, err := serverHealthFunc(p.Admin, p.ServerPort)
		if err == nil && proto == p.Target.Protocol {
			return true, fmt.Sprintf("the server already reports protocol %d", proto)
		}
	case "client-cli":
		ic := detectClientsFunc()
		if ic.CLIVer == p.Target.Version {
			return true, "ccdt " + ic.CLIVer + " is installed"
		}
	case "client-gui":
		ic := detectClientsFunc()
		if ic.GUIVer == p.Target.Version {
			return true, "the desktop client carries ccdt " + ic.GUIVer
		}
	}
	return false, ""
}

func serverBackupStep(j *upgradeJournal, p *upgradePlan) error {
	name := fmt.Sprintf("/tmp/ccd-backup-%s.tar.gz", nowFunc().Format("20060102-150405"))
	if err := sshRunFunc(p.Admin, fmt.Sprintf("sudo cc-desk-tunnel backup %s", name), true); err != nil {
		return fmt.Errorf("the official backup failed: %w", err)
	}
	j.ServerBackup = name
	return nil
}

func serverUpgradeStep(cfg *Config, j *upgradeJournal, p *upgradePlan) error {
	if p.ServerPath == "" {
		return errors.New("the server archive was not uploaded in preflight")
	}
	if err := sshRunFunc(p.Admin, fmt.Sprintf("sudo cc-desk-tunnel upgrade --from %s", p.ServerPath), true); err != nil {
		return fmt.Errorf("the official server upgrade failed: %w", err)
	}
	deadline := nowFunc().Add(5 * time.Minute)
	for {
		proto, err := serverHealthFunc(p.Admin, p.ServerPort)
		if err == nil && proto == p.Target.Protocol {
			return nil
		}
		if nowFunc().After(deadline) {
			return fmt.Errorf("the server did not report protocol %d within 5 minutes: %v", p.Target.Protocol, err)
		}
		time.Sleep(5 * time.Second)
	}
}

func clientCLIStep(j *upgradeJournal, p *upgradePlan) error {
	path := j.Cache[p.CLIArchive]
	if !isFile(path) {
		return errors.New("the CLI archive is missing from the cache")
	}
	if err := installOfficialArchiveFunc(path); err != nil {
		return err
	}
	ic := detectClientsFunc()
	if ic.CLIVer != p.Target.Version {
		return fmt.Errorf("after installation ccdt reports %s, expected %s", orUnknownVersion(ic.CLIVer), p.Target.Version)
	}
	return nil
}

func clientGUIStep(j *upgradeJournal, p *upgradePlan) error {
	path := j.Cache[p.GUIArchive]
	if !isFile(path) {
		return errors.New("the desktop installer is missing from the cache")
	}
	if err := installGUIFunc(path); err != nil {
		return err
	}
	ic := detectClientsFunc()
	if ic.GUIVer != p.Target.Version {
		return fmt.Errorf("after installation the desktop client carries ccdt %s, expected %s", orUnknownVersion(ic.GUIVer), p.Target.Version)
	}
	return nil
}

func verifyUpgradeStep(cfg *Config, j *upgradeJournal, p *upgradePlan) error {
	proto, err := serverHealthFunc(p.Admin, p.ServerPort)
	if p.NeedServer && (err != nil || proto != p.Target.Protocol) {
		return fmt.Errorf("server protocol is %d (%v), expected %d", proto, err, p.Target.Protocol)
	}
	ic := detectClientsFunc()
	if ic.CLIVer != "" && ic.CLIVer != p.Target.Version && !p.CLIShared {
		return fmt.Errorf("ccdt is %s, expected %s", ic.CLIVer, p.Target.Version)
	}
	if ic.GUIVer != "" && ic.GUIVer != p.Target.Version {
		return fmt.Errorf("the desktop client carries ccdt %s, expected %s", ic.GUIVer, p.Target.Version)
	}
	pinClientVersion(cfg, p.Target.Version)
	return nil
}

// ---------- commands ----------

func runUpgradeAll(cfg *Config, log *Logger, opts *options) int {
	if busy, why := interactiveSessionBusy(); busy {
		outf("[!] %s\n", why)
		return 1
	}
	unlock, err := acquireUpdateLock()
	if err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	defer unlock()
	_ = migrateConfig(cfg)

	manifest, note, err := refreshCompatFunc(cfg)
	if err != nil {
		manifest, _ = loadCompat()
		outf("[i] could not refresh the signed manifest (%v); using the verified local one\n", err)
	}
	if note != "" {
		outf("[i] %s\n", note)
	}
	if manifest == nil {
		outln("[!] no usable compatibility manifest — nothing is changed")
		return 1
	}
	plan, err := buildUpgradePlan(cfg, manifest, opts.clientTo)
	if err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	if !plan.NeedServer && !plan.NeedCLI && !plan.NeedGUI {
		outf("[+] everything is already at official %s — nothing to do.\n", plan.Target.Version)
		return 0
	}
	plan.print()
	outln("")
	outln("[!] the server upgrade replaces the running container: active sessions are interrupted.")
	outln("    The official backup runs first and the previous program stays available for rollback.")
	if !confirmAllFunc(plan.Target.Version) {
		outln("[i] cancelled; nothing was changed.")
		return 1
	}

	j := &upgradeJournal{
		ID:        fmt.Sprintf("%s-%d", plan.Target.Version, nowFunc().Unix()),
		Target:    plan.Target.Version,
		From:      plan.CLINow,
		CreatedAt: nowFunc().UTC().Format(time.RFC3339),
	}
	for _, s := range plan.Steps {
		j.Steps = append(j.Steps, upgradeStep{Name: s, Status: "pending"})
	}
	if err := saveUpgradeJournal(j); err != nil {
		outf("[!] cannot write the upgrade journal: %v\n", err)
		return 1
	}
	if err := executeUpgrade(cfg, j, plan, log); err != nil {
		outf("[!] %v\n", err)
		outln("[i] progress is saved. Fix the cause, then run: ccd update --resume")
		printRollbackHints(j, plan)
		return 1
	}
	outf("[+] official %s is installed on the server and on this machine.\n", plan.Target.Version)
	outln("[i] rollback: ccd update --rollback")
	return 0
}

func runUpgradeResume(cfg *Config, log *Logger, opts *options) int {
	j, err := loadUpgradeJournal()
	if err != nil {
		outln("[!] no saved upgrade to resume")
		return 1
	}
	outf("[i] resuming official %s (saved %s)\n", j.Target, j.UpdatedAt)
	manifest, _, err := refreshCompatFunc(cfg)
	if err != nil {
		manifest, _ = loadCompat()
	}
	if manifest == nil {
		outln("[!] no usable compatibility manifest")
		return 1
	}
	plan, err := buildUpgradePlan(cfg, manifest, j.Target)
	if err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	outln("[i] re-checking the real versions before continuing ...")
	if !confirm("continue the upgrade?", true) {
		return 1
	}
	if err := executeUpgrade(cfg, j, plan, log); err != nil {
		outf("[!] %v\n", err)
		outln("[i] progress is saved. Run: ccd update --resume")
		return 1
	}
	outf("[+] official %s is installed.\n", j.Target)
	return 0
}

func runUpgradeRollback(cfg *Config, log *Logger, opts *options) int {
	j, err := loadUpgradeJournal()
	if err != nil || j.From == "" {
		outln("[!] no upgrade journal to roll back")
		return 1
	}
	outf("[i] rolling back the coordinated upgrade to %s (from %s)\n", j.From, j.Target)
	outln("[!] the server rollback re-installs the previous official version and restarts the container.")
	if !confirm("roll back the server and clients now?", false) {
		printRollbackHints(j, nil)
		return 1
	}
	if j.ServerBackup != "" {
		outf("[i] pre-upgrade data backup on the server: %s\n", j.ServerBackup)
	}
	a, err := loadAdminConn(cfg)
	if err != nil {
		outf("[!] %v\n", err)
		printRollbackHints(j, nil)
		return 1
	}
	cmd := fmt.Sprintf("CC_DESK_TUNNEL_VERSION=%s sudo cc-desk-tunnel upgrade", j.From)
	if err := sshRunFunc(a, cmd, true); err != nil {
		outf("[!] server rollback failed: %v\n", err)
		return 1
	}
	outf("[+] server rollback command completed; verify with: ccd -v\n")
	outln("[i] clients: reinstall official " + j.From + " with: ccd update --client --to " + j.From)
	return 0
}

func printRollbackHints(j *upgradeJournal, p *upgradePlan) {
	if j == nil {
		return
	}
	outln("[i] rollback plan:")
	if j.ServerBackup != "" {
		outf("    server data backup : %s\n", j.ServerBackup)
	}
	if j.From != "" {
		outf("    server            : CC_DESK_TUNNEL_VERSION=%s sudo cc-desk-tunnel upgrade\n", j.From)
		outf("    clients           : ccd update --client --to %s\n", j.From)
	}
}

// runtimeGOOS/runtimeGOARCH are indirections so tests can pretend a platform.
func runtimeGOOS() string   { return goosFunc() }
func runtimeGOARCH() string { return goarchFunc() }

var (
	goosFunc   = func() string { return runtime.GOOS }
	goarchFunc = func() string { return runtime.GOARCH }
)
