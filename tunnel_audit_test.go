package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ---------- helpers ----------

// newTestSupervisor builds a supervisor that is driven synchronously, so the
// test can inspect its fields without racing the reconnect goroutine.
func newTestSupervisor(t *testing.T, cfg *Config, h *tunnelHandle) *supervisor {
	t.Helper()
	return &supervisor{
		cfg:    cfg,
		log:    newLogger(t.TempDir(), false),
		h:      h,
		state:  loadRuntimeState(),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
		exitCh: h.wait,
	}
}

func startSleeper(t *testing.T) *exec.Cmd {
	t.Helper()
	var c *exec.Cmd
	if runtime.GOOS == "windows" {
		c = exec.Command("ping", "-n", "60", "127.0.0.1")
	} else {
		c = exec.Command("sleep", "60")
	}
	c.Stdout, c.Stderr = io.Discard, io.Discard
	if err := c.Start(); err != nil {
		t.Skipf("cannot start a helper process on this machine: %v", err)
	}
	t.Cleanup(func() {
		_ = c.Process.Kill()
		_, _ = c.Process.Wait()
	})
	return c
}

// ---------- 3: pid reuse / termination TOCTOU ----------

func TestTerminateVerifiedRechecksIdentityRightBeforeSignalling(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18810")

	killed := 0
	signalled := false
	procKillFunc = func(int) { killed++; signalled = true }
	procAliveFunc = func(int) bool { return !signalled }
	procIsSSHFunc = func(int) bool { return true }
	procStartFunc = func(int) (int64, bool) { return 4242, true }

	// an ssh process, alive, same start time — but forwarding something else
	procCmdlineFunc = func(int) (string, bool) {
		return "ssh -N -L 127.0.0.1:1:127.0.0.1:2 somebody@else", true
	}
	terminateVerified(90110, 4242, cfg)
	if killed != 0 {
		t.Fatal("an ssh process with a foreign command line must never be signalled")
	}

	// our forward, but the pid was recycled between the decision and the signal
	procCmdlineFunc = func(int) (string, bool) { return fakeCmdline(cfg), true }
	procStartFunc = func(int) (int64, bool) { return 9999, true }
	terminateVerified(90110, 4242, cfg)
	if killed != 0 {
		t.Fatal("a recycled pid must never be signalled")
	}

	// the process died in the meantime
	procStartFunc = func(int) (int64, bool) { return 4242, true }
	procAliveFunc = func(int) bool { return false }
	terminateVerified(90110, 4242, cfg)
	if killed != 0 {
		t.Fatal("a process that is already gone must never be signalled")
	}

	// genuinely ours: exactly one signal
	procAliveFunc = func(int) bool { return !signalled }
	terminateVerified(90110, 4242, cfg)
	if killed != 1 {
		t.Fatalf("our own live forward must be signalled exactly once, got %d", killed)
	}
}

// ---------- 11: the real kill path, on a real process ----------

func TestTerminateVerifiedReallyStopsARealMatchingProcess(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18813")
	c := startSleeper(t)
	pid := c.Process.Pid

	start, ok := processStartTime(pid)
	if !ok {
		t.Skip("process start time is unavailable on this platform")
	}

	killed := 0
	procKillFunc = func(p int) { killed++; defaultKillPID(p) }
	procAliveFunc = processAlive
	procStartFunc = processStartTime
	procIsSSHFunc = func(p int) bool { return p == pid }
	procCmdlineFunc = func(int) (string, bool) { return fakeCmdline(cfg), true }

	// a start time that no longer matches must never reach the kill call
	terminateVerified(pid, start+1, cfg)
	if killed != 0 || !processAlive(pid) {
		t.Fatal("a pid whose start time changed must never be signalled")
	}

	terminateVerified(pid, start, cfg)
	if killed != 1 {
		t.Fatalf("expected exactly one signal, got %d", killed)
	}
	if processAlive(pid) {
		t.Fatal("the process must really be gone after terminateVerified")
	}
}

// ---------- 12: v1.4.0 residual tunnels and old leases ----------

func TestLegacyV140LeaseIsReusedButNeverAdoptedOrDeleted(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18809")
	f := newFakeTunnel(cfg, 90109)
	f.install(t)
	f.up = true

	jsonPath, _ := leasePaths(cfg.localPort())
	// a v1.4.0 lease: {pid, port, holders} — no version, no start time, no signature
	if err := os.WriteFile(jsonPath, []byte(`{"pid":90109,"port":"18809","holders":[90109,90001]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	st, h := ensureTunnelHandle(cfg)
	if st != tsHealthy || h.owned || h.leased || !h.reused {
		t.Fatalf("a legacy lease must never grant ownership: st=%q h=%+v", st, h)
	}
	if _, err := os.Stat(jsonPath); err != nil {
		t.Fatalf("a lease this launcher cannot verify must be preserved for its owner: %v", err)
	}

	cleanupTunnel(cfg, h)
	if f.killCount() != 0 {
		t.Fatalf("a tunnel recorded by an older launcher must never be killed, killed=%v", f.killedPIDs())
	}
}

// ---------- 10: an outage longer than the server keeps a terminal ----------

// The launcher can only rebuild the SSH forward; whether the detached terminal
// behind it survived is the official server's decision. When the outage is
// longer than the server's retention the launcher must say so instead of
// reporting a plain recovery.
func TestOutageLongerThanTerminalRetentionIsReported(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18821")
	cfg.TerminalGraceSeconds = 300

	s := newTestSupervisor(t, cfg, &tunnelHandle{port: cfg.localPort()})

	s.downSince = time.Now().Add(-10 * time.Second)
	s.onHealthy()
	if s.terminalLikelyGone {
		t.Fatal("a short outage must not be reported as a lost terminal")
	}

	s.downSince = time.Now().Add(-301 * time.Second)
	s.onHealthy()
	if !s.terminalLikelyGone {
		t.Fatal("an outage longer than the retention must be reported")
	}
	summary := strings.Join(s.summary(), "\n")
	if !strings.Contains(summary, "原终端可能已经退出") {
		t.Fatalf("the user must be told the original terminal may be gone, got %q", summary)
	}
	if !strings.Contains(summary, "ccd -r") {
		t.Fatalf("the summary must point at the official resume commands, got %q", summary)
	}
}

// ---------- 7: a forward rebuilt by a peer must still be closed ----------

// A joiner records the ssh pid it saw. If a peer rebuilds the forward later,
// that pid is dead while the tunnel is alive under a new one: the last holder
// must close the process the CURRENT lease describes, never its stale snapshot.
func TestCleanupClosesTheTunnelAPeerRebuilt(t *testing.T) {
	isolateHooks(t)
	tempStateDir(t)
	cfg := testConfig("18820")

	const oldPID, newPID, peer = 90120, 90121, 90220
	live := map[int]bool{os.Getpid(): true, oldPID: true, peer: true}
	starts := map[int]int64{oldPID: 4242, newPID: 5555}
	current := oldPID
	killed := []int{}

	probeFunc = func(*Config) probeResult {
		return probeResult{
			State:        probeHealthy,
			Protocol:     30,
			Listeners:    []listenerEntry{{Addr: "127.0.0.1", Port: 18820, PID: current, Loopback: true}},
			LoopbackOnly: true,
			OwnerPID:     current,
		}
	}
	procAliveFunc = func(pid int) bool { return live[pid] }
	procIsSSHFunc = func(pid int) bool { return pid == oldPID || pid == newPID }
	procStartFunc = func(pid int) (int64, bool) { s, ok := starts[pid]; return s, ok }
	procCmdlineFunc = func(int) (string, bool) { return fakeCmdline(cfg), true }
	procKillFunc = func(pid int) { killed = append(killed, pid); delete(live, pid) }
	tunnelStartFunc = func(*Config) (*startedTunnel, error) {
		t.Fatal("this instance joined an existing tunnel and must not start one")
		return nil, nil
	}

	jsonPath, _ := leasePaths(cfg.localPort())
	if err := writeTunnelLease(jsonPath, tunnelLease{
		Version:   leaseVersion,
		PID:       oldPID,
		Port:      cfg.localPort(),
		OwnerPID:  peer,
		SSHStart:  starts[oldPID],
		Signature: leaseSignature(cfg),
		Holders:   []int{peer},
	}); err != nil {
		t.Fatal(err)
	}

	st, h := ensureTunnelHandle(cfg)
	if st != tsHealthy || !h.owned || h.sshPID != oldPID {
		t.Fatalf("expected to adopt the managed tunnel: st=%q h=%+v", st, h)
	}

	// the peer rebuilds the forward, then exits; we are the last holder
	delete(live, oldPID)
	live[newPID] = true
	current = newPID
	delete(live, peer)
	if err := writeTunnelLease(jsonPath, tunnelLease{
		Version:       leaseVersion,
		PID:           newPID,
		Port:          cfg.localPort(),
		OwnerPID:      peer,
		SSHStart:      starts[newPID],
		Signature:     leaseSignature(cfg),
		Holders:       []int{peer, os.Getpid()},
		LastRebuildBy: peer,
		LastRebuildAt: time.Now().Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	cleanupTunnel(cfg, h)

	if len(killed) != 1 || killed[0] != newPID {
		t.Fatalf("the last holder must close the tunnel the lease now describes, killed=%v", killed)
	}
	if _, err := os.Stat(jsonPath); !os.IsNotExist(err) {
		t.Fatal("the lease must be removed once the last holder closed the tunnel")
	}
}

// ---------- 7: last holder exits while a new holder joins ----------

func TestCleanupLeavesTheTunnelRunningWhenTheLockIsHeld(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18812")
	f := newFakeTunnel(cfg, 90112)
	f.install(t)
	cleanupWaitFunc = func() time.Duration { return 300 * time.Millisecond }

	var buf bytes.Buffer
	out = &buf

	st, h := ensureTunnelHandle(cfg)
	if st != tsHealthy || !h.owned || !h.leased {
		t.Fatalf("unexpected ensure result: st=%q h=%+v", st, h)
	}

	jsonPath, lockPath := leasePaths(cfg.localPort())
	// a new holder joins and takes the lock at the very moment this one exits
	f.setLive(90212, true)
	if err := os.WriteFile(lockPath, []byte("90212"), 0o600); err != nil {
		t.Fatal(err)
	}

	cleanupTunnel(cfg, h)

	if f.killCount() != 0 {
		t.Fatalf("without the lock the tunnel must be left running, killed=%v", f.killedPIDs())
	}
	if _, err := os.Stat(jsonPath); err != nil {
		t.Fatalf("the lease must survive so the joining holder can still prove ownership: %v", err)
	}
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("a lock held by a live process must never be removed: %v", err)
	}
	if !strings.Contains(buf.String(), "leaving the tunnel running") {
		t.Fatalf("the user must be told the tunnel was left running, got %q", buf.String())
	}
}

// ---------- 8 / 9: cancellation and the 30 s exclusivity window ----------

func TestWithTunnelLockStopCancelsWhileWaiting(t *testing.T) {
	isolateHooks(t)
	tempStateDir(t)
	procAliveFunc = func(pid int) bool { return pid == 90215 }

	_, lockPath := leasePaths("18815")
	if err := os.WriteFile(lockPath, []byte("90215"), 0o600); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	go func() {
		time.Sleep(150 * time.Millisecond)
		close(stop)
	}()

	began := time.Now()
	called := false
	err := withTunnelLockStop("18815", 30*time.Second, stop, func() error { called = true; return nil })
	if err == nil {
		t.Fatal("expected the wait to be cancelled")
	}
	if called {
		t.Fatal("a cancelled wait must never run the callback")
	}
	if time.Since(began) > 5*time.Second {
		t.Fatal("cancellation must not wait for the full lock timeout")
	}
	if _, serr := os.Stat(lockPath); serr != nil {
		t.Fatalf("a live lock must never be removed by a cancelled wait: %v", serr)
	}
}

func TestSupervisorCancelsRebuildWhenTheUserExits(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18814")
	f := newFakeTunnel(cfg, 90114)
	f.install(t)

	_, lockPath := leasePaths(cfg.localPort())
	f.setLive(90214, true) // another instance holds the lock while we rebuild
	if err := os.WriteFile(lockPath, []byte("90214"), 0o600); err != nil {
		t.Fatal(err)
	}

	h := &tunnelHandle{owned: true, port: cfg.localPort(), sshPID: 90114, wait: make(chan error, 1)}
	sup := startSupervisor(cfg, h, newLogger(t.TempDir(), false))
	h.wait <- errors.New("exit status 1")

	time.Sleep(300 * time.Millisecond) // let the supervisor reach the lock wait

	stopped := make(chan struct{})
	go func() { sup.Stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop must not wait for the full lock timeout when the user exits")
	}

	if f.startCount() != 0 {
		t.Fatalf("a cancelled rebuild must not start a tunnel, starts=%d", f.startCount())
	}
	if f.killCount() != 0 {
		t.Fatalf("a cancelled rebuild must not signal anything, killed=%v", f.killedPIDs())
	}
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("a lock held by a live process must never be stolen: %v", err)
	}
}

func TestRebuildExclusivityWindow(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18811")
	tempStateDir(t)
	jsonPath, _ := leasePaths(cfg.localPort())

	const peer = 90211
	procAliveFunc = func(pid int) bool { return pid == peer || pid == os.Getpid() }
	s := newTestSupervisor(t, cfg, &tunnelHandle{port: cfg.localPort()})

	write := func(by int, at int64) {
		t.Helper()
		if err := writeTunnelLease(jsonPath, tunnelLease{
			Version:       leaseVersion,
			PID:           1,
			Port:          cfg.localPort(),
			Signature:     leaseSignature(cfg),
			LastRebuildBy: by,
			LastRebuildAt: at,
		}); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Now().Unix()
	write(peer, now-5)
	if s.mayRebuild() {
		t.Fatal("a live peer that rebuilt 5s ago must keep the exclusive window")
	}
	write(peer, now-31)
	if !s.mayRebuild() {
		t.Fatal("the exclusive window must expire after 30s")
	}
	write(peer, now+3600)
	if !s.mayRebuild() {
		t.Fatal("a timestamp in the future (clock skew) must never block recovery")
	}
	write(os.Getpid(), now)
	if !s.mayRebuild() {
		t.Fatal("our own rebuild must never block us")
	}
	write(peer, now)
	procAliveFunc = func(pid int) bool { return pid == os.Getpid() }
	if !s.mayRebuild() {
		t.Fatal("a dead peer must never block recovery")
	}
}

func TestPeerInsideTheExclusiveWindowPreventsADuplicateRebuild(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18816")
	f := newFakeTunnel(cfg, 90116)
	f.install(t)

	jsonPath, _ := leasePaths(cfg.localPort())
	f.setLive(90216, true)
	if err := writeTunnelLease(jsonPath, tunnelLease{
		Version:       leaseVersion,
		PID:           90116,
		Port:          cfg.localPort(),
		Signature:     leaseSignature(cfg),
		LastRebuildBy: 90216,
		LastRebuildAt: time.Now().Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	h := &tunnelHandle{owned: true, port: cfg.localPort(), sshPID: 90116}
	s := newTestSupervisor(t, cfg, h)
	close(s.stop) // do not linger in the backoff sleep
	s.handleUnhealthy("ssh process exited")

	if f.startCount() != 0 {
		t.Fatalf("a peer inside the exclusive window must prevent a duplicate rebuild, starts=%d", f.startCount())
	}
	if f.killCount() != 0 {
		t.Fatalf("nothing may be signalled while a peer owns the rebuild, killed=%v", f.killedPIDs())
	}
}

// ---------- 7: a waiting joiner must not have the tunnel torn down ----------

func TestPendingJoinerKeepsTheTunnelAlive(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18818")
	f := newFakeTunnel(cfg, 90118)
	f.install(t)

	st, h := ensureTunnelHandle(cfg)
	if st != tsHealthy || !h.owned {
		t.Fatalf("unexpected ensure result: st=%q h=%+v", st, h)
	}

	// another instance announced that it is about to take the lock
	const joiner = 90218
	f.setLive(joiner, true)
	_, lockPath := leasePaths(cfg.localPort())
	if err := os.WriteFile(lockPath+".joining."+strconv.Itoa(joiner), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}

	cleanupTunnel(cfg, h)
	if f.killCount() != 0 {
		t.Fatalf("the tunnel must survive while a session is joining, killed=%v", f.killedPIDs())
	}

	// a marker left behind by a crashed instance must not keep the tunnel alive
	f.setLive(joiner, false)
	st2, h2 := ensureTunnelHandle(cfg)
	if st2 != tsHealthy || !h2.owned {
		t.Fatalf("the surviving tunnel must still be adoptable: st=%q h=%+v", st2, h2)
	}
	cleanupTunnel(cfg, h2)
	if got := f.killedPIDs(); len(got) != 1 || got[0] != 90118 {
		t.Fatalf("once no session is joining, the last holder must close the tunnel, killed=%v", got)
	}
}

func TestStaleJoiningMarkerIsRemoved(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18819")
	tempStateDir(t)
	procAliveFunc = func(pid int) bool { return pid == os.Getpid() }

	_, lockPath := leasePaths(cfg.localPort())
	dead := lockPath + ".joining.424242"
	if err := os.WriteFile(dead, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := pendingJoiners(cfg.localPort()); len(got) != 0 {
		t.Fatalf("a marker for a dead process must not count as a joiner: %v", got)
	}
	if _, err := os.Stat(dead); !os.IsNotExist(err) {
		t.Fatal("a stale marker must be cleaned up")
	}
}

// ---------- 5 / 10: an external tunnel that drops must fail safe ----------

func TestSupervisorRefusesToRebuildOverAForeignListener(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18808")
	tempStateDir(t)

	killed := []int{}
	probeFunc = func(*Config) probeResult {
		return probeResult{
			State:     probeNotTLS,
			Detail:    "TLS handshake failed",
			Listeners: []listenerEntry{{Addr: "127.0.0.1", Port: 18808, PID: 777, Loopback: true}},
			LoopbackOnly: true,
			OwnerPID:     777,
		}
	}
	procAliveFunc = func(pid int) bool { return pid == 777 || pid == os.Getpid() }
	procIsSSHFunc = func(int) bool { return false }
	procCmdlineFunc = func(int) (string, bool) { return "", false }
	procKillFunc = func(pid int) { killed = append(killed, pid) }
	tunnelStartFunc = func(*Config) (*startedTunnel, error) {
		t.Fatal("must not rebuild while another program owns the port")
		return nil, nil
	}

	h := &tunnelHandle{owned: true, port: cfg.localPort(), sshPID: 90108}
	s := newTestSupervisor(t, cfg, h)
	close(s.stop)
	s.handleUnhealthy("ssh process exited")

	if !s.blocked {
		t.Fatal("an unprovable listener must be reported as blocked, not retried forever")
	}
	if len(killed) != 0 {
		t.Fatalf("a foreign process must never be killed, killed=%v", killed)
	}
	summary := strings.Join(s.summary(), "\n")
	if !strings.Contains(summary, "隧道无法自动重建") {
		t.Fatalf("the blocked reason must reach the user, got %q", summary)
	}
}

func TestSupervisorRefusesToRebuildOverADifferentCertificate(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18817")
	tempStateDir(t)

	probeFunc = func(*Config) probeResult {
		return probeResult{
			State:     probeMismatch,
			Detail:    "certificate fingerprint mismatch",
			Listeners: []listenerEntry{{Addr: "127.0.0.1", Port: 18817, PID: 778, Loopback: true}},
			OwnerPID:  778,
		}
	}
	procKillFunc = func(int) { t.Fatal("a certificate mismatch must never lead to a kill") }
	tunnelStartFunc = func(*Config) (*startedTunnel, error) {
		t.Fatal("must not rebuild behind a certificate mismatch")
		return nil, nil
	}

	h := &tunnelHandle{owned: true, port: cfg.localPort(), sshPID: 90117}
	s := newTestSupervisor(t, cfg, h)
	close(s.stop)
	s.handleUnhealthy("ssh process exited")

	if !s.blocked {
		t.Fatal("a certificate mismatch must block the rebuild")
	}
}
