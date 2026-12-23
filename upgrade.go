package main

import (
	"crypto/sha256"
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

// A journal records intent, never executable commands, file paths to install,
// administrator credentials or a cached authorization. Re-discover actual
// versions and recompute all downloads from the trusted manifest on each run.
type upgradeJournal struct {
	Schema         int       `json:"schema"`
	Endpoint       string    `json:"endpoint"`
	ServerBefore   string    `json:"server_before"`
	ProtocolBefore int       `json:"protocol_before"`
	GUIBefore      string    `json:"gui_before"`
	CLIBefore      string    `json:"cli_before"`
	Shared         bool      `json:"shared"`
	Layout         string    `json:"layout"`
	Target         string    `json:"target"`
	TargetProtocol int       `json:"target_protocol"`
	Rollback       bool      `json:"rollback"`
	Stage          string    `json:"stage"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func upgradeJournalPath() string { return statePath("upgrade-journal.json") }

func (j *upgradeJournal) checkpoint(stage string) error {
	j.Stage, j.UpdatedAt = stage, nowFunc().UTC()
	data, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(upgradeJournalPath(), append(data, '\n'), 0600)
}

func loadUpgradeJournal() (*upgradeJournal, error) {
	b, err := os.ReadFile(upgradeJournalPath())
	if err != nil {
		return nil, err
	}
	var j upgradeJournal
	if json.Unmarshal(b, &j) != nil || j.Schema != 2 || j.Endpoint == "" || j.Target == "" || j.ProtocolBefore <= 0 || j.TargetProtocol <= 0 || j.Layout == "" || j.Stage == "" || (j.ProtocolBefore != j.TargetProtocol && j.ServerBefore == "") {
		return nil, errors.New("invalid or legacy journal: manual reconciliation required; no version will be inferred")
	}
	return &j, nil
}

func endpointID(cfg *Config) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(cfg.SSHHost+"\x00"+cfg.ServerPort+"\x00"+cfg.CertSHA256)))
}

// CCD-Admin may record a fresh exact runtime version on the management
// machine. This observation cannot authorize an install or a server operation.
func observedServer(cfg *Config, protocol int, m *compatManifest) string {
	var r struct {
		Endpoint, Version string
		Checked           time.Time
	}
	b, err := os.ReadFile(statePath("server-observation.json"))
	if err != nil || json.Unmarshal(b, &r) != nil || r.Endpoint != endpointID(cfg) {
		return ""
	}
	if age := nowFunc().Sub(r.Checked); age < 0 || age > 5*time.Minute {
		return ""
	}
	c, ok := m.client(r.Version)
	if !ok || c.Protocol != protocol {
		return ""
	}
	return r.Version
}

func permitted(c compatClient) error {
	if state, err := loadProtocolTrustState(); err != nil {
		return errors.New("protocol revocation state is unreadable")
	} else if reason, revoked := state.Revoked[c.Version]; revoked {
		return fmt.Errorf("official %s is revoked: %s", c.Version, reason)
	} else if state.MaxSequence != 0 {
		resolved := protocolStore().Resolve(c.Version)
		if !resolved.Known || resolved.Revoked || resolved.Protocol != c.Protocol {
			return fmt.Errorf("official %s has no currently usable trusted mapping: %s", c.Version, resolved.Reason)
		}
	}
	if c.Revoked {
		if c.RevocationReason != "" {
			return fmt.Errorf("official %s is revoked: %s", c.Version, c.RevocationReason)
		}
		return fmt.Errorf("official %s is revoked", c.Version)
	}
	if !c.Approved || !c.Tested {
		return fmt.Errorf("official %s is %s", c.Version, approvalState(c))
	}
	if c.MinLauncherVersion != "" {
		if cmp, ok := compareVersions(appVersion, c.MinLauncherVersion); !ok || cmp < 0 {
			return fmt.Errorf("official %s requires launcher %s", c.Version, c.MinLauncherVersion)
		}
	}
	return nil
}

func approvedVersion(m *compatManifest, v string) (compatClient, error) {
	c, ok := m.client(v)
	if !ok {
		return c, fmt.Errorf("unknown official version %q", v)
	}
	return c, permitted(c)
}

func cliSharedWithGUI(ic installedClients) bool {
	if ic.CLIPath == "" || ic.GUIPath == "" {
		return false
	}
	if filepath.Clean(ic.CLIPath) == filepath.Clean(ic.GUIPath) {
		return true
	}
	a, err := os.Stat(ic.CLIPath)
	if err != nil {
		return false
	}
	b, err := os.Stat(ic.GUIPath)
	return err == nil && os.SameFile(a, b)
}

func clientLayout(ic installedClients) (string, error) {
	if ic.CLIVer == "" || (ic.GUIPath != "" && ic.GUIVer == "") {
		return "", errors.New("an installed client cannot be identified; refusing replacement")
	}
	if cliSharedWithGUI(ic) && ic.CLIVer != ic.GUIVer {
		return "", errors.New("shared CLI and GUI versions disagree")
	}
	link, err := os.Readlink(ic.CLIPath)
	if err == nil && !cliSharedWithGUI(ic) && ic.GUIPath == "" && strings.Contains(filepath.ToSlash(link), "/resources/ccdt/") {
		return "", errors.New("cannot verify desktop symlink ownership")
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(ic.CLIPath+"\x00"+ic.GUIPath+"\x00"+link))), nil
}

func runUpgradePlan(cfg *Config, opts *options) int {
	outln("[i] read-only plan: local signed manifest and existing loopback listener only")
	m, note := loadCompat()
	if note != "" {
		outln(note)
	}
	if m == nil {
		return 1
	}
	ic := detectClientsFunc()
	outf("    CLI %s, GUI %s, shared=%t\n", orUnknownVersion(ic.CLIVer), orUnknownVersion(ic.GUIVer), cliSharedWithGUI(ic))
	if opts.clientTo != "" {
		if _, err := approvedVersion(m, opts.clientTo); err != nil {
			outf("[!] %v\n", err)
			return 1
		}
	}
	if !validFingerprint(cfg.CertSHA256) {
		outln("[!] no certificate pin; server NOT_VERIFIED")
		return 1
	}
	pr := probeTunnel(cfg)
	if !pr.usable() || !pr.LoopbackOnly || pr.Protocol <= 0 {
		outln("[!] no verified existing tunnel; server NOT_VERIFIED")
		return 1
	}
	j, err := newUpgrade(cfg, m, ic, pr.Protocol, opts)
	if err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	j.describe()
	tasks, err := j.tasks(m, ic)
	if err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	if j.ProtocolBefore != j.TargetProtocol {
		outln("    wait for the administrator to change and verify the server")
	}
	for _, task := range tasks {
		outf("    verify and install %s: %s\n", task.kind, task.asset.Name)
	}
	if len(tasks) == 0 && j.ProtocolBefore == j.TargetProtocol {
		outln("    nothing to install")
	}
	return 0
}

func newUpgrade(cfg *Config, m *compatManifest, ic installedClients, proto int, opts *options) (*upgradeJournal, error) {
	var target compatClient
	var err error
	if opts.clientTo != "" {
		target, err = approvedVersion(m, opts.clientTo)
	} else {
		target, _, err = selectClientForProtocol(m, proto)
	}
	if err != nil {
		return nil, err
	}
	if proto <= 0 {
		return nil, errors.New("server protocol unknown")
	}
	if opts.clientUpdate && proto != target.Protocol {
		return nil, errors.New("client does not match the server protocol")
	}
	for _, v := range []string{ic.CLIVer, ic.GUIVer} {
		if v == "" {
			continue
		}
		cmp, ok := compareVersions(v, target.Version)
		if !ok {
			return nil, errors.New("unreadable client version")
		}
		if cmp > 0 && !(opts.clientUpdate && opts.clientTo != "") {
			return nil, errors.New("automatic downgrade refused; only an explicit client --to or rollback can downgrade")
		}
	}
	layout, err := clientLayout(ic)
	if err != nil {
		return nil, err
	}
	j := &upgradeJournal{Schema: 2, Endpoint: endpointID(cfg), ServerBefore: observedServer(cfg, proto, m), ProtocolBefore: proto, GUIBefore: ic.GUIVer, CLIBefore: ic.CLIVer, Layout: layout, Shared: cliSharedWithGUI(ic), Target: target.Version, TargetProtocol: target.Protocol}
	if proto != target.Protocol && j.ServerBefore == "" {
		return nil, errors.New("cross-protocol change requires fresh CCD-Admin --record-server-version; no server change attempted")
	}
	return j, nil
}

func (j *upgradeJournal) goals() (int, string, string) {
	if j.Rollback {
		return j.ProtocolBefore, j.GUIBefore, j.CLIBefore
	}
	gui := ""
	if j.GUIBefore != "" {
		gui = j.Target
	}
	return j.TargetProtocol, gui, j.Target
}

func (j *upgradeJournal) describe() {
	p, g, c := j.goals()
	outf("    original: server %s (protocol %d), GUI %s, CLI %s\n", orUnknownVersion(j.ServerBefore), j.ProtocolBefore, orUnknownVersion(j.GUIBefore), j.CLIBefore)
	outf("    required: server protocol %d (separate administrator), GUI %s, CLI %s, shared=%t\n", p, orUnknownVersion(g), c, j.Shared)
}

var confirmUpgradeFunc = func(phrase string) bool {
	outf("Type %s to authorize this operation: ", phrase)
	line, err := stdin.ReadString('\n')
	return err == nil && strings.TrimSpace(line) == phrase
}

var installGUIFunc = func(archive string) error {
	var c *exec.Cmd
	if runtime.GOOS == "windows" {
		c = exec.Command(archive)
	} else {
		c = exec.Command("sudo", "-n", "dpkg", "-i", archive)
	}
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c.Run()
}

func runCoordinated(cfg *Config, o *options) int {
	if o.upgradePlan {
		return runUpgradePlan(cfg, o)
	}
	if err := coordinate(cfg, o); err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	return 0
}

func coordinate(cfg *Config, o *options) error {
	unlock, err := beginUpdate(cfg)
	if err != nil {
		return err
	}
	defer unlock()
	prior, err := loadUpgradeJournal()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	rollback := o.upgradeRollback || o.clientRollback
	resume := o.upgradeResume
	if !resume && !rollback && prior != nil && prior.Stage != "complete" {
		return errors.New("unfinished upgrade; use --resume or --rollback")
	}
	if (resume || o.upgradeRollback) && prior == nil {
		return errors.New("no saved coordinated upgrade")
	}
	if resume && prior.Stage == "complete" {
		return errors.New("no incomplete upgrade")
	}
	if prior != nil && prior.Endpoint != endpointID(cfg) {
		return errors.New("journal belongs to another deployment")
	}
	m, note, err := refreshCompatFunc(cfg)
	if err != nil {
		m, note = loadCompat()
		outln("[i] using the verified local compatibility manifest")
	}
	if note != "" {
		outln(note)
	}
	if m == nil {
		return errors.New("no usable manifest")
	}
	if _, _, err = protocolStore().Load(); err != nil {
		return err
	}
	if err = validateCompat(m); err != nil {
		return err
	}
	proto, err := probeServerProtocolFunc(cfg)
	if err != nil || proto <= 0 {
		return errors.New("cannot verify server protocol; the installed client is left exactly as it is")
	}
	ic := detectClientsFunc()
	j := prior
	action := "UPGRADE"
	if resume || (rollback && prior != nil) {
		action = "RESUME"
		if rollback {
			if prior.Rollback && prior.Stage == "complete" {
				return errors.New("already rolled back")
			}
			j.Rollback = true
		}
		if j.Rollback {
			action = "ROLLBACK"
		}
		if o.clientRollback && j.ProtocolBefore != j.TargetProtocol {
			return errors.New("cross-protocol rollback requires coordinated --rollback")
		}
	} else {
		opts := *o
		if o.clientRollback {
			st := loadClientState()
			if st.PreviousVersion == "" || st.InstalledVersion != ic.CLIVer || ic.GUIVer != "" {
				return errors.New("no reliable previous CLI-only installation recorded")
			}
			opts.clientTo = st.PreviousVersion
			action = "ROLLBACK"
		}
		j, err = newUpgrade(cfg, m, ic, proto, &opts)
		if err != nil {
			return err
		}
		if proto == j.TargetProtocol && ic.CLIVer == j.Target && (ic.GUIVer == "" || ic.GUIVer == j.Target) {
			outln("[+] already installed; nothing to do")
			return nil
		}
	}
	j.describe()
	tasks, err := j.tasks(m, ic)
	if err != nil {
		return err
	}
	expected, gui, cli := j.goals()
	if !confirmUpgradeFunc(fmt.Sprintf("%s CLI=%s GUI=%s PROTOCOL=%d", action, cli, orUnknownVersion(gui), expected)) {
		return errors.New("not authorized; cancelled")
	}
	if err = updateAllowed(cfg); err != nil {
		return err
	}
	if err = j.checkpoint("preflight"); err != nil {
		return err
	}
	if err = j.execute(cfg, m, proto, tasks); err != nil {
		return fmt.Errorf("%w; progress saved at %s, run ccd update --resume or --rollback after correction", err, j.Stage)
	}
	outln("[+] verified the server protocol and local client versions")
	return nil
}
