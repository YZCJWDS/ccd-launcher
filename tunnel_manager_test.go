package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestStartAndVerifyStopsTheChildWhenTheServerNeverAppears(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18801")
	f := newFakeTunnel(cfg, 90101)
	f.install(t)
	f.live[90101] = true
	tunnelStartFunc = func(*Config) (*startedTunnel, error) {
		// the forward binds, but the backend never becomes verifiable
		return &startedTunnel{
			cmd:    nil,
			pid:    90101,
			start:  4242,
			wait:   make(chan error, 1),
			stderr: &cappedBuffer{max: 256},
		}, nil
	}
	probeFunc = func(*Config) probeResult { return probeResult{State: probeDown} }
	rebuildWaitFunc = func() time.Duration { return 300 * time.Millisecond }
	gracePeriodFunc = func() time.Duration { return 100 * time.Millisecond }

	h := &tunnelHandle{port: cfg.localPort()}
	pr, err := startAndVerify(cfg, h, nil)
	if err == nil {
		t.Fatal("expected startAndVerify to fail when the server never becomes healthy")
	}
	if pr.State != probeDown {
		t.Fatalf("unexpected probe state %q", pr.State)
	}
	if h.owned || h.sshPID != 0 {
		t.Fatalf("a failed start must not leave an owned handle: %+v", h)
	}
	if got := f.killedPIDs(); len(got) != 1 || got[0] != 90101 {
		t.Fatalf("the failed child must be stopped, killed=%v", got)
	}
}

func TestStartAndVerifyReportsSSHSelfExit(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18802")
	tempStateDir(t)
	wait := make(chan error, 1)
	wait <- errors.New("exit status 255")
	tunnelStartFunc = func(*Config) (*startedTunnel, error) {
		return &startedTunnel{pid: 90102, start: 1, wait: wait, stderr: &cappedBuffer{max: 256}}, nil
	}
	probeFunc = func(*Config) probeResult { return probeResult{State: probeDown} }
	rebuildWaitFunc = func() time.Duration { return 5 * time.Second }
	procKillFunc = func(int) { t.Fatal("an already exited ssh must not be killed again") }

	h := &tunnelHandle{port: cfg.localPort()}
	if _, err := startAndVerify(cfg, h, nil); err == nil || !strings.Contains(err.Error(), "ssh exited") {
		t.Fatalf("expected an ssh-exit error, got %v", err)
	}
}

func TestSupervisorRebuildsTheTunnelAfterSSHExits(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18803")
	f := newFakeTunnel(cfg, 90103)
	f.install(t)

	started := make(chan int, 4)
	tunnelStartFunc = func(c *Config) (*startedTunnel, error) {
		st, err := f.startTunnel(c)
		started <- st.pid
		return st, err
	}

	// The tunnel is up, then ssh dies: the supervisor must rebuild it.
	f.up = true
	h := &tunnelHandle{owned: true, port: cfg.localPort(), sshPID: 90103, wait: make(chan error, 1)}
	sup := startSupervisor(cfg, h, newLogger(t.TempDir(), false))
	f.mu.Lock()
	f.up = false // ssh is gone, so the forward no longer answers
	f.live[90103] = false
	f.mu.Unlock()
	h.wait <- errors.New("exit status 1")

	select {
	case pid := <-started:
		if pid != 90103 {
			t.Fatalf("unexpected rebuild pid %d", pid)
		}
	case <-time.After(10 * time.Second):
		sup.Stop()
		t.Fatal("the supervisor did not rebuild the tunnel after ssh exited")
	}
	sup.Stop()

	if sup.rebuilds != 1 {
		t.Fatalf("expected exactly one rebuild, got %d", sup.rebuilds)
	}
	if _, err := os.Stat(mustLeasePath(t, cfg)); err != nil {
		t.Fatalf("a rebuilt tunnel must be recorded in the lease: %v", err)
	}
}

func TestSupervisorDoesNotRebuildWhenReconnectIsDisabled(t *testing.T) {
	isolateHooks(t)
	cfg := testConfig("18804")
	cfg.ReconnectDisabled = true
	f := newFakeTunnel(cfg, 90104)
	f.install(t)
	f.up = true

	h := &tunnelHandle{owned: true, port: cfg.localPort(), sshPID: 90104, wait: make(chan error, 1)}
	sup := startSupervisor(cfg, h, newLogger(t.TempDir(), false))
	h.wait <- errors.New("exit status 1")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if f.startCount() > 0 {
			sup.Stop()
			t.Fatal("reconnect_disabled must prevent any rebuild")
		}
		time.Sleep(50 * time.Millisecond)
	}
	sup.Stop()
	if f.startCount() != 0 {
		t.Fatalf("expected no rebuild, got %d", f.startCount())
	}
}

func TestStopOwnTunnelNeverSignalsAProcessThatIsNoLongerOurs(t *testing.T) {
	isolateHooks(t)
	gracePeriodFunc = func() time.Duration { return 50 * time.Millisecond }
	killed := 0
	procKillFunc = func(int) { killed++ }
	procAliveFunc = func(int) bool { return true }
	procIsSSHFunc = func(int) bool { return true }

	// The pid now belongs to a process that started later than our child.
	procStartFunc = func(int) (int64, bool) { return 999, true }
	stopOwnTunnel(&tunnelHandle{sshPID: 4242, sshStart: 111, wait: make(chan error, 1)})
	if killed != 0 {
		t.Fatal("a reused pid must never be signalled")
	}

	// The child already exited: nothing may be signalled.
	exited := make(chan error, 1)
	exited <- errors.New("exit status 0")
	procStartFunc = func(int) (int64, bool) { return 111, true }
	stopOwnTunnel(&tunnelHandle{sshPID: 4242, sshStart: 111, wait: exited})
	if killed != 0 {
		t.Fatal("an already exited child must never be signalled")
	}

	// The pid is no longer an ssh process.
	procIsSSHFunc = func(int) bool { return false }
	stopOwnTunnel(&tunnelHandle{sshPID: 4242, sshStart: 111, wait: make(chan error, 1)})
	if killed != 0 {
		t.Fatal("a non-ssh process must never be signalled")
	}

	// Genuinely ours: it must be stopped.
	procIsSSHFunc = func(int) bool { return true }
	stopOwnTunnel(&tunnelHandle{sshPID: 4242, sshStart: 111, wait: make(chan error, 1)})
	if killed != 1 {
		t.Fatalf("our own live child must be stopped exactly once, got %d", killed)
	}
}

func TestTerminateVerifiedRefusesNonSSHPIDs(t *testing.T) {
	isolateHooks(t)
	killed := 0
	procKillFunc = func(int) { killed++ }
	procAliveFunc = func(int) bool { return true }
	procIsSSHFunc = func(int) bool { return false }

	terminateVerified(4242, 0, nil)
	if killed != 0 {
		t.Fatal("terminateVerified must refuse a pid that is not an ssh process")
	}
	terminateVerified(0, 0, nil)
	if killed != 0 {
		t.Fatal("terminateVerified must ignore pid 0")
	}
}

func TestBackoffDelayIsCappedAndJittered(t *testing.T) {
	for attempt := 1; attempt <= 12; attempt++ {
		d := backoffDelay(attempt)
		if d <= 0 {
			t.Fatalf("attempt %d: delay must be positive, got %s", attempt, d)
		}
		if d > 75*time.Second {
			t.Fatalf("attempt %d: delay %s exceeds the jittered cap", attempt, d)
		}
	}
	if d := backoffDelay(1); d < 750*time.Millisecond || d > 1250*time.Millisecond {
		t.Fatalf("first attempt must be about one second, got %s", d)
	}
	// The cap must hold no matter how many attempts already failed.
	if d := backoffDelay(40); d > 75*time.Second {
		t.Fatalf("delay must stay capped, got %s", d)
	}
	if backoffDelay(0) <= 0 {
		t.Fatal("attempt 0 must be treated as the first attempt")
	}
}

func TestParseProcNetTCPSelectsListeningRowsOnly(t *testing.T) {
	fixture := []byte(`  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:2253 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 20 4 30 10 -1
   1: 0100007F:2253 0100007F:9999 01 00000000:00000000 00:00000000 00000000  1000        0 12346 1 0000000000000000 20 4 30 10 -1
   2: 00000000:2254 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12347 1 0000000000000000 20 4 30 10 -1
`)
	got := parseProcNetTCP(fixture, 8787, false)
	if len(got) != 1 {
		t.Fatalf("expected exactly one LISTEN row for 8787, got %+v", got)
	}
	if got[0].Addr != "127.0.0.1" || !got[0].Loopback || got[0].inode != "12345" {
		t.Fatalf("unexpected entry %+v", got[0])
	}
	if entriesLoopbackOnly(got) != true {
		t.Fatal("a single 127.0.0.1 listener must count as loopback-only")
	}
	if singleOwnerPID(got) != 0 {
		t.Fatal("an entry without a resolved pid must not report an owner")
	}

	// An IPv6 wildcard listener is not loopback and must be reported as such.
	v6 := parseProcNetTCP([]byte("  sl  local_address\n   0: 00000000000000000000000000000000:2253 00000000000000000000000000000000:0000 0A 0 0 0 0 0 0 0 999 1\n"), 8787, true)
	if len(v6) != 1 || v6[0].Loopback {
		t.Fatalf("expected one non-loopback v6 listener, got %+v", v6)
	}
}

func TestProtocolTableMatchesTheOfficialHistory(t *testing.T) {
	if p, ok := protocolIntroducedBy("0.3.22"); !ok || p != 30 {
		t.Fatalf("0.3.22 must map to protocol 30, got %d (known=%v)", p, ok)
	}
	if p, ok := protocolIntroducedBy("0.3.23"); !ok || p != 31 {
		t.Fatalf("0.3.23 must map to protocol 31, got %d (known=%v)", p, ok)
	}
	if p, ok := protocolIntroducedBy("0.3.25"); !ok || p != 32 {
		t.Fatalf("0.3.25 must map to protocol 32, got %d (known=%v)", p, ok)
	}
	if _, ok := protocolIntroducedBy("9.9.9"); ok {
		t.Fatal("an unknown release must not be guessed")
	}
	if highestKnownProtocol() != 38 {
		t.Fatalf("newest known protocol must be 38, got %d", highestKnownProtocol())
	}
	// A release that introduced no new protocol speaks the previous number.
	if p, ok := protocolSpokenBy("0.3.24"); !ok || p != 31 {
		t.Fatalf("0.3.24 must speak protocol 31, got %d (known=%v)", p, ok)
	}
	if p, ok := protocolSpokenBy("0.3.22"); !ok || p != 30 {
		t.Fatalf("0.3.22 must speak protocol 30, got %d (known=%v)", p, ok)
	}
	for _, item := range []struct {
		version  string
		protocol int
	}{{"0.3.31", 37}, {"0.3.32", 38}, {"0.3.33", 38}} {
		if p, ok := protocolSpokenBy(item.version); !ok || p != item.protocol {
			t.Fatalf("%s must speak protocol %d, got %d (known=%v)", item.version, item.protocol, p, ok)
		}
	}
	if _, ok := protocolSpokenBy("0.2.0"); ok {
		t.Fatal("a release older than the history must not be guessed")
	}
	if _, ok := protocolSpokenBy("not-a-version"); ok {
		t.Fatal("an unparseable version must not be guessed")
	}
	if cmp, ok := compareVersions("0.3.25", "0.3.22"); !ok || cmp <= 0 {
		t.Fatalf("0.3.25 must sort after 0.3.22, got cmp=%d ok=%v", cmp, ok)
	}
	if _, ok := compareVersions("0.3", "0.3.22"); ok {
		t.Fatal("a two-part version must not compare as x.y.z")
	}
}

func TestCcdtCommandUsesTheBundledRuntimeOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only layout")
	}
	dir := t.TempDir()
	ccdt := filepath.Join(dir, "ccdt.cmd")
	for _, name := range []string{"ccdt.cmd", "node.exe", "ccdt.mjs"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := ccdtCommand(ccdt, "sessions", "--json")
	if filepath.Base(c.Path) != "node.exe" {
		t.Fatalf("expected the bundled node.exe, got %q", c.Path)
	}
	want := []string{filepath.Join(dir, "ccdt.mjs"), "sessions", "--json"}
	if len(c.Args) != 1+len(want) {
		t.Fatalf("unexpected argv %q", c.Args)
	}
	for i, w := range want {
		if c.Args[i+1] != w {
			t.Fatalf("argv[%d] = %q, want %q", i+1, c.Args[i+1], w)
		}
	}
}

func TestCcdtCommandFallsBackWhenTheRuntimeIsMissing(t *testing.T) {
	dir := t.TempDir()
	ccdt := filepath.Join(dir, "ccdt.cmd")
	if err := os.WriteFile(ccdt, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := ccdtCommand(ccdt, "-r")
	if runtime.GOOS == "windows" {
		if filepath.Base(c.Path) != "cmd" && filepath.Base(c.Path) != "cmd.exe" {
			t.Fatalf("expected a cmd.exe fallback, got %q", c.Path)
		}
	} else if c.Path != ccdt {
		t.Fatalf("on unix the client is executed directly, got %q", c.Path)
	}
}

func TestLoggerScrubsCredentialsAndRotates(t *testing.T) {
	dir := t.TempDir()
	l := newLogger(dir, true)
	l.maxSize = 256
	l.logf("[!] connecting with token=super-secret-value")
	l.logf("plain line without secrets")

	data, err := os.ReadFile(filepath.Join(dir, "logs", "ccd.log"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "super-secret-value") {
		t.Fatalf("the log must never contain a token: %q", text)
	}
	if !strings.Contains(text, "redacted") {
		t.Fatalf("expected a redaction marker, got %q", text)
	}

	for i := 0; i < 40; i++ {
		l.logf("filler line %d", i)
	}
	if _, err := os.Stat(filepath.Join(dir, "logs", "ccd.log.1")); err != nil {
		t.Fatalf("expected the log to rotate: %v", err)
	}

	// A disabled logger must not create anything.
	off := newLogger(t.TempDir(), false)
	off.logf("nothing happens")
	if _, err := os.Stat(filepath.Join(off.path, "..", "logs", "ccd.log")); err == nil {
		t.Fatal("a disabled logger must not write a file")
	}
}

func TestScrubRemovesPrivateKeyMaterial(t *testing.T) {
	raw := "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\ndef\n-----END OPENSSH PRIVATE KEY-----\npassword: placeholder-not-a-credential"
	got := scrub(raw)
	if strings.Contains(got, "abc") || strings.Contains(got, "hunter2") {
		t.Fatalf("secrets survived scrubbing: %q", got)
	}
}

func TestRuntimeStateRoundTrip(t *testing.T) {
	isolateHooks(t)
	dir := t.TempDir()
	stateDirFunc = func() string { return dir }

	var st runtimeState
	st.noteDisconnect("ssh exited")
	st.noteRecovery()
	saveRuntimeState(st)

	back := loadRuntimeState()
	if back.Reconnects != 1 || back.LastError != "ssh exited" || back.LastRecovery == "" || back.LastDisconnect == "" {
		t.Fatalf("unexpected persisted state %+v", back)
	}
}

func TestPrintDiagnosticsReportsEveryLayer(t *testing.T) {
	isolateHooks(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	stateDirFunc = func() string { return home }
	findCcdtFunc = func() (string, string, bool) { return "/opt/ccdt", "0.3.22", true }

	cfg := testConfig("18805")
	cfg.ExpectedCcdtVer = "0.3.22"
	probeFunc = func(*Config) probeResult {
		return probeResult{
			State:        probeHealthy,
			Protocol:     30,
			Adapter:      "claude",
			Listeners:    []listenerEntry{{Addr: "127.0.0.1", Port: 18805, PID: 4242, Loopback: true}},
			LoopbackOnly: true,
			OwnerPID:     4242,
		}
	}

	var buf bytes.Buffer
	out = &buf
	printDiagnostics(cfg, newLogger(home, false))
	text := buf.String()

	for _, want := range []string{
		"launcher " + appVersion,
		"configuration",
		"official ccdt client",
		"local forward",
		"probe state",
		"TLS fingerprint : verified",
		"server protocol : 30",
		"lease",
		"tunnel history",
		"launcher log",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("diagnostics missing %q\n---\n%s", want, text)
		}
	}
	if strings.Contains(text, cfg.SSHKey+"\n") && strings.Contains(text, "PRIVATE KEY") {
		t.Error("diagnostics must never print key material")
	}
}

func mustLeasePath(t *testing.T, cfg *Config) string {
	t.Helper()
	p, _ := leasePaths(cfg.localPort())
	return p
}
