package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------- shared test scaffolding ----------

// isolateHooks snapshots every launcher hook and restores it when the test ends,
// so a test can never leak a fake into another test.
func isolateHooks(t *testing.T) {
	t.Helper()
	oState, oProbe, oStart := stateDirFunc, probeFunc, tunnelStartFunc
	oAlive, oIsSSH, oProcStart := procAliveFunc, procIsSSHFunc, procStartFunc
	oCmd, oKill, oGrace, oWait := procCmdlineFunc, procKillFunc, gracePeriodFunc, rebuildWaitFunc
	oListen, oFind, oOut := listenEntriesFunc, findCcdtFunc, out
	oCleanup := cleanupWaitFunc
	t.Cleanup(func() {
		stateDirFunc, probeFunc, tunnelStartFunc = oState, oProbe, oStart
		procAliveFunc, procIsSSHFunc, procStartFunc = oAlive, oIsSSH, oProcStart
		procCmdlineFunc, procKillFunc, gracePeriodFunc, rebuildWaitFunc = oCmd, oKill, oGrace, oWait
		listenEntriesFunc, findCcdtFunc, out = oListen, oFind, oOut
		cleanupWaitFunc = oCleanup
	})
}

// tempStateDir points the launcher's state directory at ONE temporary
// directory for the whole test. It must not be written as
// `func() string { return t.TempDir() }`: t.TempDir() returns a new directory
// on every call, so the lease/lock paths the test writes and the paths the code
// under test reads would not be the same file.
func tempStateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	stateDirFunc = func() string { return dir }
	return dir
}

func testConfig(port string) *Config {
	return &Config{
		SSHMode:    "ssh",
		SSHHost:    "tunnel.invalid", // never the pre-seeded host: tests must not touch ~/.ssh/known_hosts
		SSHPort:    "22",
		SSHUser:    "ccd-tunnel",
		SSHKey:     "/keys/ccd_tunnel_ed25519",
		ServerPort: port,
		CertSHA256: strings.Repeat("a", 64),
	}
}

func fakeCmdline(cfg *Config) string {
	return "ssh -N -L " + strings.Join(expectedSSHSignature(cfg), " ")
}

// fakeTunnel models one ssh child: it is "up" only after the launcher starts it
// and goes down when the launcher kills it.
type fakeTunnel struct {
	mu     sync.Mutex
	cfg    *Config
	up     bool
	pid    int
	start  int64
	live   map[int]bool
	killed []int
	starts int
}

func newFakeTunnel(cfg *Config, pid int) *fakeTunnel {
	return &fakeTunnel{cfg: cfg, pid: pid, start: 4242, live: map[int]bool{os.Getpid(): true, pid: true}}
}

func (f *fakeTunnel) install(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	stateDirFunc = func() string { return dir }
	probeFunc = f.probe
	tunnelStartFunc = f.startTunnel
	procAliveFunc = f.alive
	procIsSSHFunc = func(pid int) bool { return pid == f.pid }
	procStartFunc = func(pid int) (int64, bool) {
		if pid == f.pid {
			return f.start, true
		}
		return 0, false
	}
	procCmdlineFunc = func(pid int) (string, bool) {
		if pid == f.pid {
			return fakeCmdline(f.cfg), true
		}
		return "", false
	}
	procKillFunc = f.kill
}

func (f *fakeTunnel) probe(cfg *Config) probeResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.up {
		return probeResult{State: probeDown}
	}
	port := 0
	fmt.Sscanf(cfg.localPort(), "%d", &port)
	return probeResult{
		State:        probeHealthy,
		Protocol:     30,
		Adapter:      "claude",
		Listeners:    []listenerEntry{{Addr: "127.0.0.1", Port: port, PID: f.pid, Loopback: true}},
		LoopbackOnly: true,
		OwnerPID:     f.pid,
	}
}

func (f *fakeTunnel) startTunnel(cfg *Config) (*startedTunnel, error) {
	f.mu.Lock()
	f.up = true
	f.starts++
	f.live[f.pid] = true
	f.mu.Unlock()
	return &startedTunnel{
		cmd:    &exec.Cmd{Process: &os.Process{Pid: f.pid}},
		pid:    f.pid,
		start:  f.start,
		wait:   make(chan error, 1),
		stderr: &cappedBuffer{max: 256},
	}, nil
}

func (f *fakeTunnel) alive(pid int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.live[pid]
}

func (f *fakeTunnel) kill(pid int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.killed = append(f.killed, pid)
	delete(f.live, pid)
	if pid == f.pid {
		f.up = false
	}
}

func (f *fakeTunnel) setLive(pid int, v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.live[pid] = v
}

func (f *fakeTunnel) killCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.killed)
}

func (f *fakeTunnel) startCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.starts
}

func (f *fakeTunnel) killedPIDs() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int(nil), f.killed...)
}

// ---------- lease / sharing ----------

func TestTunnelLeaseSharedLifecycle(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18787")
	f := newFakeTunnel(cfg, 90001)
	f.install(t)

	// First session starts the shared tunnel.
	st1, h1 := ensureTunnelHandle(cfg)
	if st1 != tsHealthy || !h1.owned || !h1.leased || h1.sshPID != 90001 {
		t.Fatalf("unexpected first ensure result: st=%q h=%+v", st1, h1)
	}
	if f.startCount() != 1 {
		t.Fatalf("expected exactly one ssh start, got %d", f.startCount())
	}

	// Simulate a second live holder joining the lease, plus a stale dead PID.
	jsonPath, _ := leasePaths(cfg.localPort())
	lease, ok := readTunnelLease(jsonPath)
	if !ok {
		t.Fatal("expected tunnel lease file to exist")
	}
	f.setLive(90002, true)
	lease.Holders = append(lease.Holders, 90002, 99999 /* dead */)
	if err := writeTunnelLease(jsonPath, lease); err != nil {
		t.Fatal(err)
	}

	// Re-ensure while the tunnel is up: dead holders are pruned, live ones kept.
	st2, h2 := ensureTunnelHandle(cfg)
	if st2 != tsHealthy || !h2.owned || !h2.leased {
		t.Fatalf("unexpected second ensure result: st=%q h=%+v", st2, h2)
	}
	lease, _ = readTunnelLease(jsonPath)
	for _, pid := range lease.Holders {
		if pid == 99999 {
			t.Fatalf("dead holder was not pruned: %+v", lease.Holders)
		}
	}

	// First session exits while the second holder is alive: the tunnel MUST stay.
	cleanupTunnel(cfg, h1)
	if f.killCount() != 0 {
		t.Fatalf("tunnel closed while another holder was live; killed=%v", f.killedPIDs())
	}

	// The other holder goes away, this instance re-acquires and becomes last.
	f.setLive(90002, false)
	st3, h3 := ensureTunnelHandle(cfg)
	if st3 != tsHealthy || !h3.owned {
		t.Fatalf("unexpected re-acquire: st=%q h=%+v", st3, h3)
	}
	cleanupTunnel(cfg, h3)
	if got := f.killedPIDs(); len(got) != 1 || got[0] != 90001 {
		t.Fatalf("expected the final holder to stop ssh pid 90001, killed=%v", got)
	}
	if _, err := os.Stat(jsonPath); !os.IsNotExist(err) {
		t.Fatalf("expected lease file removed after the last holder exited, stat err=%v", err)
	}
}

func TestUnmanagedTunnelIsReusedAndNeverKilled(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18788")
	f := newFakeTunnel(cfg, 90011)
	f.install(t)
	f.up = true // already running, started by something else; no lease file exists

	st, h := ensureTunnelHandle(cfg)
	if st != tsHealthy || h.owned || h.leased || !h.reused {
		t.Fatalf("expected a reused unmanaged tunnel, got st=%q h=%+v", st, h)
	}
	cleanupTunnel(cfg, h)
	if f.killCount() != 0 {
		t.Fatalf("an unmanaged tunnel must never be killed, killed=%v", f.killedPIDs())
	}
}

func TestForeignProcessOnPortIsNeverKilled(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18789")
	tempStateDir(t)

	killed := []int{}
	probeFunc = func(*Config) probeResult {
		return probeResult{
			State:        probeNotTLS,
			Detail:       "TLS handshake failed",
			Listeners:    []listenerEntry{{Addr: "0.0.0.0", Port: 18789, PID: 777, Loopback: false}},
			LoopbackOnly: false,
			OwnerPID:     777,
		}
	}
	procAliveFunc = func(pid int) bool { return pid == 777 || pid == os.Getpid() }
	procIsSSHFunc = func(int) bool { return false }
	procCmdlineFunc = func(int) (string, bool) { return "", false }
	procKillFunc = func(pid int) { killed = append(killed, pid) }
	tunnelStartFunc = func(*Config) (*startedTunnel, error) {
		t.Fatal("must not start a tunnel while another program owns the port")
		return nil, nil
	}

	st, h := ensureTunnelHandle(cfg)
	if st != tsPortConflict {
		t.Fatalf("expected port conflict, got %q (%s)", st, h.detail)
	}
	cleanupTunnel(cfg, h)
	if len(killed) != 0 {
		t.Fatalf("a foreign process must never be killed, killed=%v", killed)
	}
}

func TestHealthyTunnelWithForeignLeaseIsNotAdopted(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18790")
	f := newFakeTunnel(cfg, 90021)
	f.install(t)
	f.up = true

	jsonPath, _ := leasePaths(cfg.localPort())
	// A lease describing a different forward (another account/key) must not make
	// this launcher the owner of the running process.
	_ = writeTunnelLease(jsonPath, tunnelLease{
		Version:   leaseVersion,
		PID:       90021,
		Port:      cfg.localPort(),
		SSHStart:  f.start,
		Signature: "someone-elses-signature",
		Holders:   []int{90021},
	})

	st, h := ensureTunnelHandle(cfg)
	if st != tsHealthy || h.owned {
		t.Fatalf("expected a healthy but unowned tunnel, got st=%q owned=%v", st, h.owned)
	}
	if _, err := os.Stat(jsonPath); !os.IsNotExist(err) {
		t.Fatal("a lease that does not describe this launcher must be discarded")
	}
	cleanupTunnel(cfg, h)
	if f.killCount() != 0 {
		t.Fatalf("foreign tunnel must not be killed, killed=%v", f.killedPIDs())
	}
}

func TestPIDReuseIsDetected(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18791")
	f := newFakeTunnel(cfg, 90031)
	f.install(t)
	f.up = true

	jsonPath, _ := leasePaths(cfg.localPort())
	_ = writeTunnelLease(jsonPath, tunnelLease{
		Version:   leaseVersion,
		PID:       90031,
		Port:      cfg.localPort(),
		SSHStart:  f.start - 1, // the pid now belongs to a process started later
		Signature: leaseSignature(cfg),
		Holders:   []int{os.Getpid()},
	})

	pr := f.probe(cfg)
	own, why := verifyLeaseOwnership(tunnelLease{
		Version: leaseVersion, PID: 90031, Port: cfg.localPort(),
		SSHStart: f.start - 1, Signature: leaseSignature(cfg),
	}, cfg, pr)
	if own != ownForeign {
		t.Fatalf("expected pid reuse to be rejected, got %v (%s)", own, why)
	}

	st, h := ensureTunnelHandle(cfg)
	if st != tsHealthy || h.owned {
		t.Fatalf("a reused pid must not grant ownership: st=%q owned=%v", st, h.owned)
	}
	if f.killCount() != 0 {
		t.Fatalf("nothing may be killed on pid reuse, killed=%v", f.killedPIDs())
	}
}

func TestVerifyLeaseOwnershipNeedsEveryPieceOfEvidence(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18792")
	f := newFakeTunnel(cfg, 90041)
	f.install(t)
	f.up = true
	pr := f.probe(cfg)

	base := tunnelLease{
		Version:   leaseVersion,
		PID:       90041,
		Port:      cfg.localPort(),
		SSHStart:  f.start,
		Signature: leaseSignature(cfg),
	}
	if own, why := verifyLeaseOwnership(base, cfg, pr); own != ownOurs {
		t.Fatalf("baseline lease must be accepted, got %v (%s)", own, why)
	}

	cases := []struct {
		name  string
		mut   func(l *tunnelLease)
		probe probeResult
		want  ownership
	}{
		{"old lease version", func(l *tunnelLease) { l.Version = 1 }, pr, ownUnknown},
		{"other port", func(l *tunnelLease) { l.Port = "1" }, pr, ownForeign},
		{"other signature", func(l *tunnelLease) { l.Signature = "x" }, pr, ownForeign},
		{"dead pid", func(l *tunnelLease) { l.PID = 90042 }, pr, ownDead},
		{"start time mismatch", func(l *tunnelLease) { l.SSHStart = 7 }, pr, ownForeign},
		{"port held by another pid", func(l *tunnelLease) {}, probeResult{OwnerPID: 999}, ownForeign},
	}
	for _, c := range cases {
		l := base
		c.mut(&l)
		if own, _ := verifyLeaseOwnership(l, cfg, c.probe); own != c.want {
			t.Errorf("%s: expected %v, got %v", c.name, c.want, own)
		}
	}

	// A pid that is alive but not an ssh process is never ours.
	procIsSSHFunc = func(int) bool { return false }
	if own, _ := verifyLeaseOwnership(base, cfg, pr); own != ownForeign {
		t.Errorf("non-ssh image must be rejected, got %v", own)
	}
}

func TestOrphanListenerOwnership(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18793")
	f := newFakeTunnel(cfg, 90051)
	f.install(t)

	pr := probeResult{OwnerPID: 90051}
	if own, why := orphanOwnership(pr, cfg); own != ownOurs {
		t.Fatalf("our own orphan forward must be recognized, got %v (%s)", own, why)
	}

	procIsSSHFunc = func(int) bool { return false }
	if own, _ := orphanOwnership(pr, cfg); own != ownForeign {
		t.Fatalf("a non-ssh listener must be foreign, got %v", own)
	}

	procIsSSHFunc = func(pid int) bool { return pid == 90051 }
	procCmdlineFunc = func(int) (string, bool) { return "ssh -N -L 127.0.0.1:1:127.0.0.1:2 somebody@else", true }
	if own, _ := orphanOwnership(pr, cfg); own != ownForeign {
		t.Fatalf("a different forward must be foreign, got %v", own)
	}

	procCmdlineFunc = func(int) (string, bool) { return "", false }
	if own, _ := orphanOwnership(pr, cfg); own != ownUnknown {
		t.Fatalf("an unreadable command line must stay unverified, got %v", own)
	}
}

func TestWithTunnelLockRecoversStaleDeadLock(t *testing.T) {
	isolateHooks(t)
	tempStateDir(t)
	procAliveFunc = func(pid int) bool { return pid == os.Getpid() }

	_, lockPath := leasePaths("18794")
	if err := os.WriteFile(lockPath, []byte("777777"), 0o600); err != nil {
		t.Fatal(err)
	}

	called := false
	if err := withTunnelLock("18794", time.Second, func() error {
		called = true
		return nil
	}); err != nil {
		t.Fatalf("expected a stale dead-PID lock to clear cleanly, got %v", err)
	}
	if !called {
		t.Fatal("callback did not run")
	}
}

func TestLeaseHoldersAreDeduplicatedAndPruned(t *testing.T) {
	isolateHooks(t)
	procAliveFunc = func(pid int) bool { return pid == 10 || pid == os.Getpid() }

	got := pruneHolders([]int{10, 10, 11, 0, -3, os.Getpid()}, 0, nil)
	if len(got) != 2 || got[0] != 10 || got[1] != os.Getpid() {
		t.Fatalf("unexpected pruning result: %v", got)
	}
	if got := appendHolder([]int{10}, 10); len(got) != 1 {
		t.Fatalf("appendHolder must not duplicate: %v", got)
	}
	if got := appendHolder([]int{10}, 12); len(got) != 2 {
		t.Fatalf("appendHolder must append a new holder: %v", got)
	}
	if got := pruneHolders([]int{10, os.Getpid()}, os.Getpid(), nil); len(got) != 1 || got[0] != 10 {
		t.Fatalf("dropPID must be removed: %v", got)
	}
}

func TestRecycledHolderPIDIsNoLongerAHolder(t *testing.T) {
	isolateHooks(t)
	procAliveFunc = func(pid int) bool { return pid == 10 }
	procStartFunc = func(pid int) (int64, bool) { return 999, true }

	// pid 10 is alive, but its start time no longer matches what the lease
	// recorded: the pid was recycled by an unrelated process.
	got := pruneHolders([]int{10}, 0, map[int]int64{10: 12345})
	if len(got) != 0 {
		t.Fatalf("a recycled holder pid must not keep the tunnel alive: %v", got)
	}

	procStartFunc = func(pid int) (int64, bool) { return 12345, true }
	if got := pruneHolders([]int{10}, 0, map[int]int64{10: 12345}); len(got) != 1 {
		t.Fatalf("a matching start time must keep the holder: %v", got)
	}
}
