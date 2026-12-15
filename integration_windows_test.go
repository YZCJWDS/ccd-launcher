//go:build integration && windows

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

var procGenerateConsoleCtrlEvent = kernel32.NewProc("GenerateConsoleCtrlEvent")

const ctrlBreakEvent = 1

// TestIntegrationCtrlCExitsCleanly sends a real console control event to the
// launcher's process group. The launcher must survive it (so it can run its
// cleanup), the official client receives it natively and exits, and the tunnel
// this session opened must be closed with no residue.
func TestIntegrationCtrlCExitsCleanly(t *testing.T) {
	h := newHarness(t)

	c := h.command(h.projectDir, map[string]string{"MOCK_CCDT_HOLD": "1"})
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	done := h.start(c, "launcher")

	waitFor(t, "the official client to start", 30*time.Second, func() bool { return h.ccdtStarted() })
	time.Sleep(500 * time.Millisecond) // let the launcher install its handler

	// The console API requires the group ID. Keep both verified handles open
	// across delivery so the private group leader's ID cannot be recycled.
	launcher := h.launcher(c)
	client := h.consoleClient(launcher)
	var delivered uintptr
	err := h.act(client, func() error {
		return h.act(launcher, func() error {
			if launcher.proc.Pid <= 0 || c.SysProcAttr.CreationFlags&syscall.CREATE_NEW_PROCESS_GROUP == 0 {
				return syscall.EINVAL
			}
			delivered, _, _ = procGenerateConsoleCtrlEvent.Call(uintptr(ctrlBreakEvent), uintptr(launcher.proc.Pid))
			return nil
		})
	})
	if err != nil {
		t.Fatalf("cannot verify console group: %v", err)
	}
	if delivered == 0 {
		h.stopLauncher(c)
		t.Skip("GenerateConsoleCtrlEvent is unavailable here (no console attached to the test process)")
	}

	select {
	case err := <-done:
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("the launcher did not exit cleanly: %v\n%s", err, out.String())
		}
		if ee.ExitCode() != 130 {
			t.Fatalf("launcher exit code = %d, want the client's 130\n%s", ee.ExitCode(), out.String())
		}
	case <-time.After(30 * time.Second):
		h.stopLauncher(c)
		t.Fatalf("the launcher did not exit after the console interrupt\n%s", out.String())
	}

	if !strings.Contains(out.String(), "tunnel opened by this session has been closed") {
		t.Fatalf("the tunnel must be closed on exit, got:\n%s", out.String())
	}
	if _, err := os.Stat(h.leasePath()); !os.IsNotExist(err) {
		t.Fatal("the lease must be released after the console interrupt")
	}
	h.assertNoSSH()
}
