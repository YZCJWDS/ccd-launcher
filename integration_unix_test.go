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

// startCLIInOwnProcessGroup starts the launcher in its own process group, so a
// signal sent to that group reaches the launcher and the official client it
// spawned — exactly what a terminal Ctrl+C does — and can never reach the test
// binary itself. The mock ssh forward runs in a group of its own
// (setTunnelProcAttr), so it is never disturbed by these signals.
func startCLIInOwnProcessGroup(t *testing.T, h *harness) (*exec.Cmd, chan error, *bytes.Buffer) {
	t.Helper()
	c := h.command(h.projectDir, map[string]string{"MOCK_CCDT_HOLD": "1"})
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	buf := &bytes.Buffer{}
	c.Stdout, c.Stderr = buf, buf
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()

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
		_ = c.Process.Kill()
		t.Fatalf("the launcher did not exit after the signal\n%s", out.String())
	}

	if !strings.Contains(out.String(), "tunnel opened by this session has been closed") {
		t.Fatalf("the tunnel must be closed on exit, got:\n%s", out.String())
	}
	if _, err := os.Stat(h.leasePath()); !os.IsNotExist(err) {
		t.Fatal("the lease must be released after the signal")
	}
	for _, pid := range h.sshPIDs() {
		if processAlive(pid) {
			t.Fatalf("tunnel process %d survived the signal\n%s", pid, out.String())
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

	if err := syscall.Kill(-c.Process.Pid, syscall.SIGINT); err != nil {
		_ = c.Process.Kill()
		t.Fatalf("cannot signal the launcher's process group: %v", err)
	}

	assertSignalExitIsClean(t, h, c, done, out, 130)
}

// TestIntegrationSIGTERMExitsCleanly: kill / service stop. The launcher forwards
// SIGTERM to the official client, waits for it and closes the tunnel it opened.
func TestIntegrationSIGTERMExitsCleanly(t *testing.T) {
	h := newHarness(t)
	c, done, out := startCLIInOwnProcessGroup(t, h)

	if err := syscall.Kill(c.Process.Pid, syscall.SIGTERM); err != nil {
		_ = c.Process.Kill()
		t.Fatalf("cannot signal the launcher: %v", err)
	}

	assertSignalExitIsClean(t, h, c, done, out, 143)
}

// TestIntegrationSIGHUPExitsCleanly: the terminal was closed. Same orderly
// shutdown as SIGTERM — no orphaned forward, no leftover lease.
func TestIntegrationSIGHUPExitsCleanly(t *testing.T) {
	h := newHarness(t)
	c, done, out := startCLIInOwnProcessGroup(t, h)

	if err := syscall.Kill(c.Process.Pid, syscall.SIGHUP); err != nil {
		_ = c.Process.Kill()
		t.Fatalf("cannot signal the launcher: %v", err)
	}

	assertSignalExitIsClean(t, h, c, done, out, 143)
}
