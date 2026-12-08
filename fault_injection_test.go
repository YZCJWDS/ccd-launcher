//go:build integration

// Isolated fault injection. Every scenario runs against the mock ssh / mock
// CCDT server on loopback-only test ports with an isolated HOME; nothing here
// touches the production network, the real VPS, a real Claude session or any
// real credential.
//
// What the launcher itself guarantees is asserted here. What depends on the
// OFFICIAL CCDT server (terminal retention, resuming the original terminal) is
// explicitly NOT asserted: a rebuilt SSH forward is not a recovered terminal.
package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func (h *harness) breakFile() string { return filepath.Join(h.root, "break") }

func (h *harness) failFile() string { return filepath.Join(h.root, "fail-count") }

func (h *harness) setBroken(broken bool) {
	h.t.Helper()
	if broken {
		if err := os.WriteFile(h.breakFile(), []byte("1"), 0o600); err != nil {
			h.t.Fatal(err)
		}
		return
	}
	_ = os.Remove(h.breakFile())
}

func (h *harness) queueStartFailures(n int) {
	h.t.Helper()
	if err := os.WriteFile(h.failFile(), []byte(strconv.Itoa(n)), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) faultEnv(extra map[string]string) map[string]string {
	env := map[string]string{
		"MOCK_SSH_BREAK_FILE": h.breakFile(),
		"MOCK_SSH_FAIL_FILE":  h.failFile(),
	}
	for k, v := range extra {
		env[k] = v
	}
	return env
}

// startGUI launches `ccd -gui` and returns the command plus a channel that
// receives the launcher's exit.
func (h *harness) startGUI(extra map[string]string) (*exec.Cmd, chan error, *bytes.Buffer) {
	h.t.Helper()
	c := h.command(h.projectDir, h.faultEnv(extra), "-gui")
	buf := &bytes.Buffer{}
	c.Stdout, c.Stderr = buf, buf
	if err := c.Start(); err != nil {
		h.t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	return c, done, buf
}

// waitGUIStarted waits until the official GUI really runs — not merely until
// the tunnel process was spawned, which happens earlier in the flow.
func (h *harness) waitGUIStarted() {
	h.t.Helper()
	waitFor(h.t, "the GUI to start", 30*time.Second, func() bool {
		data, err := os.ReadFile(h.guiLog)
		return err == nil && len(data) > 0
	})
}

func (h *harness) waitTunnelCount(n int, d time.Duration) {
	h.t.Helper()
	waitFor(h.t, "at least "+strconv.Itoa(n)+" tunnel start(s)", d, func() bool {
		return h.sshStarts() >= n
	})
}

func (h *harness) killSSHPIDs() {
	h.t.Helper()
	for _, pid := range h.sshPIDs() {
		if pid > 0 && processAlive(pid) {
			killHard(pid)
		}
	}
}

// ---------- 1: the ssh child dies during a live session ----------

func TestFaultSSHDiesDuringASessionAndIsRebuilt(t *testing.T) {
	h := newHarness(t)
	c, done, out := h.startGUI(map[string]string{"MOCK_GUI_LIFETIME_MS": "60000"})
	h.waitGUIStarted()

	h.killSSHPIDs()

	// the supervisor must rebuild the forward without disturbing the session
	h.waitTunnelCount(2, 60*time.Second)

	killMockGUI(t, h)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the launcher exited with %v\n%s", err, out.String())
		}
	case <-time.After(60 * time.Second):
		_ = c.Process.Kill()
		t.Fatalf("the launcher never exited\n%s", out.String())
	}
	for _, pid := range h.sshPIDs() {
		if processAlive(pid) {
			t.Fatalf("tunnel process %d survived the last holder\n%s", pid, out.String())
		}
	}
}

// ---------- 2 / 4: the forward listens but the backend is unreachable ----------

func TestFaultForwardListensButBackendIsUnreachable(t *testing.T) {
	h := newHarness(t)
	c, done, out := h.startGUI(map[string]string{"MOCK_GUI_LIFETIME_MS": "90000"})
	h.waitGUIStarted()

	// the forward keeps listening, but every connection is reset
	h.setBroken(true)
	h.waitTunnelCount(2, 90*time.Second) // the supervisor noticed and rebuilt

	// recovery: once the backend answers again, a client must get a usable tunnel
	h.setBroken(false)
	res := h.run(h.projectDir, h.faultEnv(nil), "-v")
	if res.code != 0 {
		t.Fatalf("the tunnel must recover once the backend answers again: %d\n%s\n%s",
			res.code, res.stdout, res.stderr)
	}

	killMockGUI(t, h)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the launcher exited with %v\n%s", err, out.String())
		}
	case <-time.After(60 * time.Second):
		_ = c.Process.Kill()
		t.Fatalf("the launcher never exited\n%s", out.String())
	}
}

// ---------- 3: the backend answers, but /health is not ok ----------

func TestFaultBackendHealthFails(t *testing.T) {
	h := newHarness(t)
	atomic.StoreInt32(&h.unhealthy, 1)

	res := h.run(h.projectDir, nil, "-v")
	if res.code == 0 {
		t.Fatalf("verify must fail when /health is not ok\nstdout:\n%s", res.stdout)
	}
	if h.ccdtStarted() {
		t.Fatal("the official client must never be started behind an unhealthy backend")
	}
	if !strings.Contains(res.stdout+res.stderr, "tunnel failed") &&
		!strings.Contains(res.stdout+res.stderr, "unhealthy") {
		t.Fatalf("expected an unhealthy diagnostic, got:\n%s\n%s", res.stdout, res.stderr)
	}
	for _, pid := range h.sshPIDs() {
		if processAlive(pid) {
			t.Fatalf("tunnel process %d was left running", pid)
		}
	}

	// the backend becomes available again: the very next run must succeed
	atomic.StoreInt32(&h.unhealthy, 0)
	res = h.run(h.projectDir, nil, "-v")
	if res.code != 0 {
		t.Fatalf("the launcher must recover once the backend answers again: %d\n%s\n%s",
			res.code, res.stdout, res.stderr)
	}
}

// ---------- 5: several failed reconnects, then recovery ----------

func TestFaultRecoveryAfterSeveralFailedReconnects(t *testing.T) {
	h := newHarness(t)
	c, done, out := h.startGUI(map[string]string{"MOCK_GUI_LIFETIME_MS": "120000"})
	h.waitGUIStarted()

	h.killSSHPIDs()
	h.queueStartFailures(2) // the next two rebuild attempts fail

	waitFor(t, "the queued rebuild failures to be consumed", 120*time.Second, func() bool {
		data, err := os.ReadFile(h.failFile())
		return err == nil && strings.TrimSpace(string(data)) == "0"
	})
	h.waitTunnelCount(4, 120*time.Second) // 1 initial + 2 failed + 1 that worked

	killMockGUI(t, h)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the launcher exited with %v\n%s", err, out.String())
		}
	case <-time.After(60 * time.Second):
		_ = c.Process.Kill()
		t.Fatalf("the launcher never exited\n%s", out.String())
	}
	if !strings.Contains(out.String(), "自动重建") {
		t.Fatalf("the session summary must report the rebuilds, got:\n%s", out.String())
	}
}

// ---------- 6: several clients notice the failure at the same time ----------

func TestFaultTwoClientsNoticeTheFailureSimultaneously(t *testing.T) {
	h := newHarness(t)
	c1, done1, out1 := h.startGUI(map[string]string{"MOCK_GUI_LIFETIME_MS": "90000"})
	c2, done2, out2 := h.startGUI(map[string]string{"MOCK_GUI_LIFETIME_MS": "90000"})

	waitFor(t, "both GUIs", 30*time.Second, func() bool {
		data, err := os.ReadFile(h.guiLog)
		return err == nil && strings.Count(string(data), "start pid=") >= 2
	})
	h.waitTunnelCount(1, 30*time.Second)
	time.Sleep(2 * time.Second)
	if got := h.sshStarts(); got != 1 {
		t.Fatalf("both clients must share one tunnel, got %d starts", got)
	}

	h.killSSHPIDs()
	h.waitTunnelCount(2, 90*time.Second)
	// the exclusivity window must keep the second client from rebuilding too
	time.Sleep(8 * time.Second)
	if got := h.sshStarts(); got != 2 {
		t.Fatalf("only one client may rebuild the tunnel, got %d starts", got)
	}

	killMockGUI(t, h)
	for i, pair := range []struct {
		c    *exec.Cmd
		done chan error
		out  *bytes.Buffer
	}{{c1, done1, out1}, {c2, done2, out2}} {
		select {
		case err := <-pair.done:
			if err != nil {
				t.Fatalf("launcher %d exited with %v\n%s", i, err, pair.out.String())
			}
		case <-time.After(60 * time.Second):
			_ = pair.c.Process.Kill()
			t.Fatalf("launcher %d never exited\n%s", i, pair.out.String())
		}
	}
	for _, pid := range h.sshPIDs() {
		if processAlive(pid) {
			t.Fatalf("tunnel process %d survived the last holder\n%s\n%s", pid, out1.String(), out2.String())
		}
	}
}

// ---------- 8: a new client joins while the tunnel is being rebuilt ----------

func TestFaultNewClientJoinsDuringReconnect(t *testing.T) {
	h := newHarness(t)
	c, done, out := h.startGUI(map[string]string{"MOCK_GUI_LIFETIME_MS": "90000"})
	h.waitGUIStarted()

	h.killSSHPIDs()
	h.setBroken(true) // the supervisor's rebuild attempts keep failing
	time.Sleep(7 * time.Second)

	// a new client must still be able to obtain a working tunnel
	h.setBroken(false)
	res := h.run(h.projectDir, h.faultEnv(nil), "-v")
	if res.code != 0 {
		t.Fatalf("a client joining during a reconnect must still succeed: %d\n%s\n%s",
			res.code, res.stdout, res.stderr)
	}

	killMockGUI(t, h)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the launcher exited with %v\n%s", err, out.String())
		}
	case <-time.After(60 * time.Second):
		_ = c.Process.Kill()
		t.Fatalf("the launcher never exited\n%s", out.String())
	}
	for _, pid := range h.sshPIDs() {
		if processAlive(pid) {
			t.Fatalf("tunnel process %d survived the last holder\n%s", pid, out.String())
		}
	}
}

// ---------- 7: the last client exits while a reconnect is in flight ----------

func TestFaultLastClientExitsDuringReconnect(t *testing.T) {
	h := newHarness(t)
	c, done, out := h.startGUI(map[string]string{"MOCK_GUI_LIFETIME_MS": "90000"})
	h.waitGUIStarted()

	h.killSSHPIDs()
	h.setBroken(true)
	time.Sleep(7 * time.Second) // the supervisor is retrying

	killMockGUI(t, h)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the launcher exited with %v\n%s", err, out.String())
		}
	case <-time.After(60 * time.Second):
		_ = c.Process.Kill()
		t.Fatalf("a user exit during a reconnect must not hang\n%s", out.String())
	}
	for _, pid := range h.sshPIDs() {
		if processAlive(pid) {
			t.Fatalf("no tunnel may be left behind after the last holder exits (pid %d)\n%s", pid, out.String())
		}
	}
}

// ---------- 9: the next start after an abnormal launcher exit ----------

func TestFaultNextStartAfterAbnormalLauncherExit(t *testing.T) {
	h := newHarness(t)
	c, _, _ := h.startGUI(map[string]string{"MOCK_GUI_LIFETIME_MS": "60000"})
	h.waitGUIStarted()

	// the launcher is killed outright: no cleanup runs
	killHard(c.Process.Pid)
	_, _ = c.Process.Wait()

	// the forward itself survives (it is deliberately outside the launcher's
	// kill-on-close job so other sessions keep working)
	var survivor int
	for _, pid := range h.sshPIDs() {
		if processAlive(pid) {
			survivor = pid
		}
	}
	if survivor == 0 {
		t.Skip("this platform kills the forward together with the launcher")
	}

	res := h.run(h.projectDir, h.faultEnv(nil), "-v")
	if res.code != 0 {
		t.Fatalf("the next start must adopt the surviving tunnel: %d\n%s\n%s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "reusing") {
		t.Fatalf("expected the surviving tunnel to be reused, got:\n%s", res.stdout)
	}
	if got := h.sshStarts(); got != 1 {
		t.Fatalf("the surviving tunnel must not be rebuilt, got %d starts", got)
	}
	if processAlive(survivor) {
		t.Fatalf("the adopted tunnel must be closed when the last holder exits\nstdout:\n%s\nstderr:\n%s",
			res.stdout, res.stderr)
	}
	if _, err := os.Stat(h.leasePath()); !os.IsNotExist(err) {
		t.Fatal("the stale lease must be cleaned up")
	}
}
