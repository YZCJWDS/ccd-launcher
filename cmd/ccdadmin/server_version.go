package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Only the running server program is evidence. Never return the process list,
// environment, container configuration or logs to the administrator's device.
const runtimeQuery = `set -eu
ids=$(sudo -n docker ps --filter 'name=cc-desk-tunnel' --filter 'label=com.docker.compose.service=proxy' --format '{{.ID}}')
set -- $ids
[ "$#" -eq 1 ] || exit 1
sudo -n docker top "$1" -eo args | sed -nE 's|^.*/data/program/([0-9]+\.[0-9]+\.[0-9]+)/apps/server/src/main\.ts([[:space:]].*)?$|\1|p' | sort -u`

type tunnelProfile struct {
	Host string `json:"ssh_host"`
	User string `json:"ssh_user"`
	Key  string `json:"ssh_key"`
	Port string `json:"server_port"`
	Pin  string `json:"cert_sha256"`
}

func validateManager(a *adminConfig, t tunnelProfile) error {
	if a == nil || t.Host == "" || t.Host != a.SSHHost || a.SSHUser == "" || strings.HasPrefix(a.SSHUser, "-") || strings.EqualFold(a.SSHUser, preTunnelUser) || strings.EqualFold(a.SSHUser, t.User) || strings.EqualFold(a.SSHUser, a.TunnelUser) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(t.Pin) || t.Port == "" || t.Port != a.TunnelPort {
		return errors.New("a matching separate administration profile is required")
	}
	admin, e1 := os.Stat(a.SSHKey)
	tunnel, e2 := os.Stat(t.Key)
	if e1 != nil || e2 != nil || !admin.Mode().IsRegular() || !tunnel.Mode().IsRegular() || os.SameFile(admin, tunnel) {
		return errors.New("separate management and tunnel identities are required")
	}
	return nil
}

func recordServerVersion(a *adminConfig) error {
	dir := filepath.Dir(adminConfigPath())
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return err
	}
	var t tunnelProfile
	if err = json.Unmarshal(data, &t); err != nil {
		return err
	}
	if err = validateManager(a, t); err != nil {
		return err
	}
	out, err := sshRun(a, runtimeQuery)
	v := strings.TrimSpace(out)
	if err != nil || !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(v) {
		return errors.New("exact server runtime NOT_VERIFIED; no observation saved")
	}
	id := sha256.Sum256([]byte(t.Host + "\x00" + t.Port + "\x00" + t.Pin))
	b, err := json.Marshal(struct {
		Endpoint, Version string
		Checked           time.Time
	}{fmt.Sprintf("%x", id), v, time.Now().UTC()})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".server-observation-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	cerr := tmp.Close()
	if err != nil {
		return err
	}
	if cerr != nil {
		return cerr
	}
	if err = os.Rename(tmp.Name(), filepath.Join(dir, "server-observation.json")); err != nil {
		return err
	}
	fmt.Printf("Server runtime: %s. Local observation valid for five minutes; launcher must independently verify the TLS pin and protocol.\n", v)
	return nil
}
