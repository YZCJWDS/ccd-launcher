//go:build integration && !windows

package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Isolate the foreground pair, but never broadcast to a numeric group ID.
func startCLIInOwnProcessGroup(t *testing.T, h *harness) (*exec.Cmd, chan error, *bytes.Buffer) {
	t.Helper()
	c := h.command(h.projectDir, map[string]string{"MOCK_CCDT_HOLD": "1"})
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	buf := &bytes.Buffer{}
	c.Stdout, c.Stderr = buf, buf
	done := h.start(c, "launcher")

	waitFor(t, "the official client to start", 30*time.Second, func() bool { return h.ccdtStarted() })
	time.Sleep(500 * time.Millisecond) // let the launcher install its handler
	return c, done, buf
}

func assertSignalExitIsClean(t *testing.T, h *harness, c *exec.Cmd, done chan error, out *bytes.Buffer, wantCode int) {
	t.Helper()
	select {
	case err := <-done:
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("the launcher did not exit cleanly: %v\n%s", err, out.String())
		}
		if ee.ExitCode() != wantCode {
			t.Fatalf("launcher exit code = %d, want %d\n%s", ee.ExitCode(), wantCode, out.String())
		}
	case <-time.After(30 * time.Second):
		h.stopLauncher(c)
		t.Fatalf("the launcher did not exit after the signal\n%s", out.String())
	}

	if !strings.Contains(out.String(), "tunnel opened by this session has been closed") {
		t.Fatalf("the tunnel must be closed on exit, got:\n%s", out.String())
	}
	if _, err := os.Stat(h.leasePath()); !os.IsNotExist(err) {
		t.Fatal("the lease must be released after the signal")
	}
	h.assertNoSSH()
}

func (h *harness) signalCLI(c *exec.Cmd, sig syscall.Signal) {
	h.t.Helper()
	launcher := h.launcher(c)
	targets := []*harnessProcess{launcher}
	if sig == syscall.SIGINT {
		// Preserve the group-isolation assertion without signalling the group.
		live := h.liveSSH()
		if len(live) != 1 {
			h.t.Fatal("expected one active mock forward")
		}
		ssh := live[0]
		if pgid, err := syscall.Getpgid(ssh.proc.Pid); err != nil || pgid != ssh.proc.Pid || !h.alive(ssh) {
			h.t.Fatal("mock ssh must have its own process group")
		}
		targets = append(targets, h.consoleClient(launcher))
	}
	for _, p := range targets {
		if pgid, err := syscall.Getpgid(p.proc.Pid); err != nil || pgid != launcher.proc.Pid {
			h.t.Fatalf("cannot verify %s foreground group", p.role)
		}
		if err := h.act(p, func() error { return p.proc.Signal(sig) }); err != nil {
			h.t.Fatalf("cannot signal %s: %v", p.role, err)
		}
	}
}

// TestIntegrationSIGINTCtrlCExitsCleanly is the POSIX equivalent of the Windows
// console-interrupt test: the whole foreground group gets SIGINT, the official
// client handles it and exits with 130, the launcher survives long enough to run
// its cleanup and then exits with the client's code.
func TestIntegrationSIGINTCtrlCExitsCleanly(t *testing.T) {
	h := newHarness(t)
	c, done, out := startCLIInOwnProcessGroup(t, h)

	h.signalCLI(c, syscall.SIGINT)

	assertSignalExitIsClean(t, h, c, done, out, 130)
}

// TestIntegrationSIGTERMExitsCleanly: kill / service stop. The launcher forwards
// SIGTERM to the official client, waits for it and closes the tunnel it opened.
func TestIntegrationSIGTERMExitsCleanly(t *testing.T) {
	h := newHarness(t)
	c, done, out := startCLIInOwnProcessGroup(t, h)

	h.signalCLI(c, syscall.SIGTERM)

	assertSignalExitIsClean(t, h, c, done, out, 143)
}

// TestIntegrationSIGHUPExitsCleanly: the terminal was closed. Same orderly
// shutdown as SIGTERM — no orphaned forward, no leftover lease.
func TestIntegrationSIGHUPExitsCleanly(t *testing.T) {
	h := newHarness(t)
	c, done, out := startCLIInOwnProcessGroup(t, h)

	h.signalCLI(c, syscall.SIGHUP)

	assertSignalExitIsClean(t, h, c, done, out, 143)
}
