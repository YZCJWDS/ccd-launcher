//go:build integration

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// No launcher, sockets or credentials. Only run private copies of the test
// executable. Every helper exits on its own even if registration is refused.
func ownershipHarness(t *testing.T, root string) *harness {
	t.Helper()
	return &harness{
		t: t, root: root, binDir: filepath.Join(root, "bin"),
		winDir: filepath.Join(root, "windir"),
		sshLog: filepath.Join(root, "ssh.log"),
		guiLog: filepath.Join(root, "gui.log"),
	}
}

func fixtureCommand(path, role string) *exec.Cmd {
	c := exec.Command(path, "-test.run=^TestHarnessProcessFixture$")
	c.Env = []string{"HARNESS_FIXTURE=" + role, "SystemRoot=" + os.Getenv("SystemRoot")}
	return c
}

func TestHarnessProcessFixture(t *testing.T) {
	role := os.Getenv("HARNESS_FIXTURE")
	if role == "" {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	switch role {
	case "launcher":
		h := ownershipHarness(t, filepath.Dir(filepath.Dir(exe)))
		if exe != h.launcherPath() {
			t.Fatal("unexpected fixture executable")
		}
		for _, child := range []string{"gui", "ssh"} {
			c := fixtureCommand(h.imagePath(child), child)
			c.Env = append(c.Env, "MOCK_REGISTRY="+h.registryDir())
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			go c.Wait()
		}
	case "gui", "ssh":
		name := fmt.Sprintf("%s-%d-fixture", role, os.Getpid())
		if err := os.WriteFile(filepath.Join(os.Getenv("MOCK_REGISTRY"), name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	case "decoy":
		// The test closes stdin after checking that the decoy was left alone.
		go func() { time.Sleep(20 * time.Second); os.Exit(125) }()
		_, _ = os.Stdin.Read(make([]byte, 1))
		return
	}
	time.Sleep(15 * time.Second)
}

func TestHarnessOwnership(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := ownershipHarness(t, root)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), exeName("ssh"))
	for _, path := range []string{h.launcherPath(), h.guiPath(), h.sshPath(), outside} {
		if err := copyFile(exe, path); err != nil {
			t.Fatal(err)
		}
	}
	// Register decoy waits before the harness cleanup. Both must still be
	// waiting for stdin after fault injection AND cleanup, despite forged logs.
	var decoys []*exec.Cmd
	var logData string
	for _, path := range []string{outside, h.sshPath()} {
		decoy := fixtureCommand(path, "decoy")
		in, err := decoy.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := decoy.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			in.Close()
			if err := decoy.Wait(); err != nil {
				t.Errorf("decoy did not exit normally: %v", err)
			}
		})
		decoys = append(decoys, decoy)
		logData += fmt.Sprintf("start pid=%d\n", decoy.Process.Pid)
	}
	for _, log := range []string{h.sshLog, h.guiLog} {
		if err := os.WriteFile(log, []byte(logData), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h.watchMocks()
	c := fixtureCommand(h.launcherPath(), "launcher")
	done := h.start(c, "launcher")
	waitFor(t, "two verified children", 5*time.Second, func() bool { return len(h.owned()) == 3 })
	launcher := h.launcher(c)
	live := h.liveSSH()
	if len(live) != 1 || live[0].parent != launcher {
		t.Fatal("wrong launch attribution")
	}
	ssh := live[0]
	for _, name := range []string{"ssh--1-invalid", "launcher-1-invalid", "gui-4294967297-overflow",
		fmt.Sprintf("ssh-%d-duplicate", ssh.proc.Pid), fmt.Sprintf("gui-%d-wrong", ssh.proc.Pid)} {
		if err := h.registerMock(name); err == nil {
			t.Fatalf("accepted ticket %q", name)
		}
	}
	// A PID and even a matching image do not establish launcher parentage.
	for _, decoy := range decoys {
		pid := strconv.Itoa(decoy.Process.Pid)
		if err := h.registerMock("ssh-" + pid + "-forged"); err == nil {
			t.Error("accepted unrelated child")
		}
	}
	// Exercise the real signal gate with a non-signalling callback on refusal.
	refuse := func(p *harnessProcess) {
		t.Helper()
		called := false
		err := h.act(p, func() error { called = true; return nil })
		if err == nil || called {
			t.Error("unverified process reached action")
		}
	}
	saved := *ssh
	refuse(&saved)
	ssh.start++
	refuse(ssh)
	ssh.start = 0
	refuse(ssh)
	ssh.start = saved.start
	ssh.role = "gui"
	refuse(ssh)
	ssh.role = saved.role
	ssh.parent = nil
	refuse(ssh)
	ssh.parent = launcher
	direct := fixtureCommand(h.sshPath(), "direct-ssh")
	h.start(direct, "direct-ssh")
	h.stopMocks("gui")
	h.stopLauncher(c)
	if err := <-done; err == nil || !h.alive(ssh) {
		t.Fatal("expected only the surviving pinned ssh")
	}
	refuse(launcher)
	h.stopMocks("ssh")
	if err := h.stop(ssh); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("repeated stop = %v, want already exited", err)
	}
	if !h.alive(h.directChild(direct, "direct-ssh")) {
		t.Fatal("SSH fault injection stopped the unmanaged forward")
	}
}
