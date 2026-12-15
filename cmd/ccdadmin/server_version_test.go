package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecordRequiresSeparateManagementIdentity(t *testing.T) {
	dir := t.TempDir()
	cfg := tunnelProfile{Host: "host.invalid", User: "tunnel", Key: filepath.Join(dir, "tunnel"), Port: "8787", Pin: strings.Repeat("a", 64)}
	admin := &adminConfig{SSHHost: cfg.Host, SSHUser: "admin", SSHKey: filepath.Join(dir, "admin"), TunnelPort: cfg.Port}
	for _, path := range []string{cfg.Key, admin.SSHKey} {
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := validateManager(admin, cfg); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{cfg.User, preTunnelUser, ""} {
		a := *admin
		a.SSHUser = bad
		if validateManager(&a, cfg) == nil {
			t.Fatal("accepted tunnel identity")
		}
	}
	args := strings.Join(sshArgs(admin, runtimeQuery), " ")
	if !strings.Contains(args, "StrictHostKeyChecking=yes") || !strings.Contains(args, "BatchMode=yes") {
		t.Fatal("missing SSH guards")
	}
	admin.SSHKey = filepath.Join(dir, "alias")
	if err := os.Link(cfg.Key, admin.SSHKey); err != nil {
		t.Fatal(err)
	}
	if validateManager(admin, cfg) == nil {
		t.Fatal("accepted hardlink to tunnel identity")
	}
}
