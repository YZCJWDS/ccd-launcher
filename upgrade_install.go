package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type componentTask struct {
	kind   string
	client compatClient
	asset  compatAsset
	path   string
}

func (j *upgradeJournal) checkLayout(ic installedClients) error {
	layout, err := clientLayout(ic)
	if err != nil {
		return err
	}
	if layout != j.Layout || j.Shared != cliSharedWithGUI(ic) || (ic.GUIVer == "") != (j.GUIBefore == "") {
		return errors.New("client layout or symlink changed; inspect installation before continuing")
	}
	if (ic.CLIVer != j.CLIBefore && ic.CLIVer != j.Target) || (ic.GUIVer != j.GUIBefore && ic.GUIVer != j.Target) {
		return errors.New("client changed outside the saved plan; refusing replacement")
	}
	return nil
}

func (j *upgradeJournal) tasks(m *compatManifest, ic installedClients) ([]componentTask, error) {
	if err := j.checkLayout(ic); err != nil {
		return nil, err
	}
	protocol, gui, cli := j.goals()
	var tasks []componentTask
	for _, item := range []struct{ kind, have, want string }{{"gui", ic.GUIVer, gui}, {"cli", ic.CLIVer, cli}} {
		if item.want == "" {
			continue
		}
		c, err := approvedVersion(m, item.want)
		if err != nil {
			return nil, err
		}
		if c.Protocol != protocol {
			return nil, fmt.Errorf("%s %s does not match server protocol %d; cannot safely restore this combination", item.kind, item.want, protocol)
		}
		if item.want == item.have || (j.Shared && item.kind == "cli") {
			continue
		}
		a, ok := c.assetForKind(item.kind, runtime.GOOS, runtime.GOARCH)
		if !ok {
			return nil, fmt.Errorf("missing %s installer for %s on %s/%s", item.kind, c.Version, runtime.GOOS, runtime.GOARCH)
		}
		tasks = append(tasks, componentTask{kind: item.kind, client: c, asset: a})
	}
	return tasks, nil
}

func verifiedArchive(path string, a compatAsset) bool {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || (a.Size > 0 && st.Size() != a.Size) {
		return false
	}
	sha, err := fileSHA256(path)
	return err == nil && strings.EqualFold(sha, a.SHA256)
}

func (t *componentTask) prepare() error {
	dir := statePath(filepath.Join("cache", "upgrade", t.client.Version, t.kind))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	t.path = filepath.Join(dir, t.asset.Name)
	if verifiedArchive(t.path, t.asset) {
		return nil
	}
	url, err := officialArchiveURL(t.client, t.asset)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(dir, ".download-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	staged := filepath.Join(tmp, t.asset.Name)
	if _, _, err = downloadToFile(url, staged, maxReleaseDownloadBytes); err != nil {
		return err
	}
	if !verifiedArchive(staged, t.asset) {
		return fmt.Errorf("SHA256 mismatch or invalid size: %s", t.asset.Name)
	}
	outf("[+] SHA256 verified: %s\n", t.asset.Name)
	return os.Rename(staged, t.path)
}

func (j *upgradeJournal) serverOK(cfg *Config, m *compatManifest, proto int) error {
	want, _, _ := j.goals()
	if proto != want {
		return fmt.Errorf("waiting for separate VPS administrator: need protocol %d, got %d; launcher never changes the server", want, proto)
	}
	if j.ProtocolBefore != j.TargetProtocol {
		exact := j.Target
		if j.Rollback {
			exact = j.ServerBefore
		}
		if observedServer(cfg, proto, m) != exact {
			return fmt.Errorf("need fresh CCD-Admin verification of server %s", exact)
		}
	}
	return nil
}

func (j *upgradeJournal) execute(cfg *Config, m *compatManifest, proto int, tasks []componentTask) error {
	for i := range tasks {
		if err := tasks[i].prepare(); err != nil {
			return err
		}
	}
	if err := j.checkpoint("server-verification"); err != nil {
		return err
	}
	if err := j.serverOK(cfg, m, proto); err != nil {
		return err
	}
	for _, t := range tasks {
		if err := updateAllowed(cfg); err != nil {
			return err
		}
		current, err := probeServerProtocolFunc(cfg)
		if err != nil {
			return err
		}
		if err := j.serverOK(cfg, m, current); err != nil {
			return err
		}
		now := detectClientsFunc()
		if err := j.checkLayout(now); err != nil {
			return err
		}
		if t.kind == "gui" && now.GUIVer == t.client.Version || t.kind == "cli" && now.CLIVer == t.client.Version {
			continue
		}
		if err := j.checkpoint("install-" + t.kind); err != nil {
			return err
		}
		if !verifiedArchive(t.path, t.asset) {
			return errors.New("archive verification failed immediately before installation")
		}
		if t.kind == "gui" {
			err = installGUIFunc(t.path)
		} else {
			err = installOfficialArchiveFunc(t.path)
		}
		if err != nil {
			return fmt.Errorf("%s installer failed: %w", t.kind, err)
		}
		after := detectClientsFunc()
		if err := j.checkLayout(after); err != nil {
			return err
		}
		if t.kind == "gui" && after.GUIVer != t.client.Version || t.kind == "cli" && after.CLIVer != t.client.Version {
			return fmt.Errorf("%s version not confirmed after installation", t.kind)
		}
	}
	if err := j.checkpoint("verify"); err != nil {
		return err
	}
	actual, err := probeServerProtocolFunc(cfg)
	if err != nil {
		return err
	}
	if err := j.serverOK(cfg, m, actual); err != nil {
		return err
	}
	after := detectClientsFunc()
	if err := j.checkLayout(after); err != nil {
		return err
	}
	protocol, gui, cli := j.goals()
	if after.CLIVer != cli || after.GUIVer != gui {
		return errors.New("final client verification failed; leaving configuration unchanged")
	}
	if err := pinClientVersion(cfg, cli); err != nil {
		return fmt.Errorf("cannot record client pin: %w", err)
	}
	previous := j.CLIBefore
	if j.Rollback {
		previous = j.Target
	}
	if err := saveClientState(clientState{InstalledVersion: cli, PreviousVersion: previous, Protocol: protocol, InstalledAt: nowFunc().UTC().Format(time.RFC3339)}); err != nil {
		return err
	}
	return j.checkpoint("complete")
}
