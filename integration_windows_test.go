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
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()

	waitFor(t, "the official client to start", 30*time.Second, func() bool { return h.ccdtStarted() })
	time.Sleep(500 * time.Millisecond) // let the launcher install its handler

	r, _, _ := procGenerateConsoleCtrlEvent.Call(uintptr(ctrlBreakEvent), uintptr(c.Process.Pid))
	if r == 0 {
		_ = c.Process.Kill()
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
		_ = c.Process.Kill()
		t.Fatalf("the launcher did not exit after the console interrupt\n%s", out.String())
	}

	if !strings.Contains(out.String(), "tunnel opened by this session has been closed") {
		t.Fatalf("the tunnel must be closed on exit, got:\n%s", out.String())
	}
	if _, err := os.Stat(h.leasePath()); !os.IsNotExist(err) {
		t.Fatal("the lease must be released after the console interrupt")
	}
	for _, pid := range h.sshPIDs() {
		if processAlive(pid) {
			t.Fatalf("tunnel process %d survived the console interrupt", pid)
		}
	}
}
