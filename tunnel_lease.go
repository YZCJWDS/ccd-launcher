package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// leaseVersion 2 records enough to prove that a running ssh process is the one
// this launcher started: the pid, the process start time (which defeats pid
// reuse), and the exact command signature. Leases written by older versions
// carry none of that and are treated as unverifiable.
const leaseVersion = 2

type tunnelLease struct {
	Version       int              `json:"version"`
	PID           int              `json:"pid"`      // ssh process
	Port          string           `json:"port"`     // local forward port
	OwnerPID      int              `json:"owner_pid"` // launcher instance that started ssh
	SSHStart      int64            `json:"ssh_start"`
	Signature     string           `json:"signature"`
	Holders       []int            `json:"holders"`
	HolderStarts  map[int]int64    `json:"holder_starts,omitempty"` // pid -> process start time, so a recycled pid stops counting as a holder
	Reconnects    int              `json:"reconnects"`
	LastRebuildBy int              `json:"last_rebuild_by"`
	LastRebuildAt int64            `json:"last_rebuild_at"`
}

// Test hooks default to real launcher behavior.
var (
	stateDirFunc     = func() string { return filepath.Dir(configPath()) }
	probeFunc        = probeTunnel
	tunnelStartFunc  = startTunnelProcess
	procAliveFunc    = processAlive
	procIsSSHFunc    = isSSHProcess
	procStartFunc    = processStartTime
	procCmdlineFunc  = processCommandLine
	procKillFunc     = defaultKillPID
	gracePeriodFunc  = func() time.Duration { return 5 * time.Second }
	rebuildWaitFunc  = func() time.Duration { return 20 * time.Second }
	rebuildSleepFunc = time.Sleep
	cleanupWaitFunc  = func() time.Duration { return 25 * time.Second }
)

func defaultKillPID(pid int) {
	if pid <= 0 || !procAliveFunc(pid) {
		return
	}
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

func sanitizePort(port string) string {
	var b strings.Builder
	for _, r := range port {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "default"
	}
	return b.String()
}

func leasePaths(port string) (jsonPath, lockPath string) {
	dir := stateDirFunc()
	tag := sanitizePort(port)
	return filepath.Join(dir, "tunnel-"+tag+".json"), filepath.Join(dir, "tunnel-"+tag+".lock")
}

// joiningMarker is created by an instance that is about to take the per-port
// lock in order to join the tunnel, and removed once it holds a lease or gave
// up. The exiting holder consults these markers before closing the tunnel: the
// per-port lock is not fair, so without them a holder that finishes first could
// take the lock again for its own cleanup, conclude that it is the last holder
// and tear the forward down under a session that is still waiting to join.
func joiningMarker(port string) string {
	_, lockPath := leasePaths(port)
	return lockPath + ".joining." + strconv.Itoa(os.Getpid())
}

func pendingJoiners(port string) []int {
	_, lockPath := leasePaths(port)
	prefix := filepath.Base(lockPath) + ".joining."
	matches, err := filepath.Glob(lockPath + ".joining.*")
	if err != nil {
		return nil
	}
	var pids []int
	for _, m := range matches {
		pid, perr := strconv.Atoi(strings.TrimPrefix(filepath.Base(m), prefix))
		if perr != nil || pid <= 0 || pid == os.Getpid() || !procAliveFunc(pid) {
			_ = os.Remove(m) // stale marker left behind by a crashed instance
			continue
		}
		pids = append(pids, pid)
	}
	return pids
}

func withTunnelLock(port string, wait time.Duration, fn func() error) error {
	return withTunnelLockStop(port, wait, nil, fn)
}

// withTunnelLockStop is withTunnelLock with a cancellation channel: a user who
// exits while another instance holds the lock must not be kept waiting.
func withTunnelLockStop(port string, wait time.Duration, stop <-chan struct{}, fn func() error) error {
	_, lockPath := leasePaths(port)
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return err
	}
	deadline := time.Now().Add(wait)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "%d", os.Getpid())
			_ = f.Close()
			defer os.Remove(lockPath)
			return fn()
		}
		if !os.IsExist(err) {
			return err
		}
		if data, rerr := os.ReadFile(lockPath); rerr == nil {
			var pid int
			if _, _ = fmt.Sscanf(strings.TrimSpace(string(data)), "%d", &pid); pid > 0 && !procAliveFunc(pid) {
				_ = os.Remove(lockPath)
				continue
			}
			if pid == 0 {
				if info, serr := os.Stat(lockPath); serr == nil && time.Since(info.ModTime()) > 3*time.Second {
					_ = os.Remove(lockPath)
					continue
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for tunnel lock (%s)", lockPath)
		}
		if stop != nil {
			select {
			case <-stop:
				return errors.New("cancelled while waiting for the tunnel lock")
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func readTunnelLease(path string) (tunnelLease, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return tunnelLease{}, false
	}
	var lease tunnelLease
	if err := json.Unmarshal(data, &lease); err != nil {
		return tunnelLease{}, false
	}
	return lease, true
}

func writeTunnelLease(path string, lease tunnelLease) error {
	data, err := json.MarshalIndent(lease, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// pruneHolders drops dead, duplicate and recycled holders. starts holds the
// recorded start time of each holder pid: a pid that is alive but whose start
// time changed belongs to a different process and no longer counts.
func pruneHolders(holders []int, dropPID int, starts map[int]int64) []int {
	seen := make(map[int]bool, len(holders))
	out := make([]int, 0, len(holders))
	for _, pid := range holders {
		if pid <= 0 || pid == dropPID || seen[pid] {
			continue
		}
		if !procAliveFunc(pid) {
			continue
		}
		if want, ok := starts[pid]; ok && want != 0 {
			if got, sok := procStartFunc(pid); sok && got != want {
				continue
			}
		}
		seen[pid] = true
		out = append(out, pid)
	}
	return out
}

// pruneHolderStarts keeps only the start times of the holders that survived.
func pruneHolderStarts(holders []int, starts map[int]int64) map[int]int64 {
	if len(starts) == 0 {
		return nil
	}
	keep := make(map[int]int64, len(holders))
	for _, pid := range holders {
		if v, ok := starts[pid]; ok {
			keep[pid] = v
		}
	}
	if len(keep) == 0 {
		return nil
	}
	return keep
}

// recordHolderStart remembers when a holder process started, so a later pid
// reuse cannot keep a dead session's claim on the tunnel alive.
func recordHolderStart(lease *tunnelLease, pid int) {
	if lease == nil || pid <= 0 {
		return
	}
	if s, ok := procStartFunc(pid); ok {
		if lease.HolderStarts == nil {
			lease.HolderStarts = map[int]int64{}
		}
		lease.HolderStarts[pid] = s
	}
}

func appendHolder(holders []int, pid int) []int {
	for _, h := range holders {
		if h == pid {
			return holders
		}
	}
	return append(holders, pid)
}

func leaseSignature(cfg *Config) string {
	return strings.Join(expectedSSHSignature(cfg), "\n")
}

// ownership is the result of trying to prove who owns a running ssh forward.
type ownership int

const (
	ownUnknown ownership = iota // cannot be proven either way
	ownOurs                     // proven: started by this launcher
	ownForeign                  // proven: not started by this launcher
	ownDead                     // the recorded process is gone
)

func (o ownership) String() string {
	switch o {
	case ownOurs:
		return "this launcher"
	case ownForeign:
		return "another process"
	case ownDead:
		return "recorded process is gone"
	default:
		return "unverified"
	}
}

// verifyLeaseOwnership decides whether the ssh process recorded in the lease
// may be managed (reused, rebuilt, terminated) by this launcher. It never
// trusts a port number or a pid alone.
func verifyLeaseOwnership(lease tunnelLease, cfg *Config, pr probeResult) (ownership, string) {
	if lease.Version < leaseVersion {
		return ownUnknown, "lease was written by an older launcher without ownership records"
	}
	if lease.Port != cfg.localPort() {
		return ownForeign, "lease belongs to another local port"
	}
	if lease.Signature != leaseSignature(cfg) {
		return ownForeign, "lease describes a different forward/account/key"
	}
	if lease.PID <= 0 || !procAliveFunc(lease.PID) {
		return ownDead, "recorded ssh process is no longer running"
	}
	start, ok := procStartFunc(lease.PID)
	if !ok {
		return ownUnknown, "process start time unavailable"
	}
	if start != lease.SSHStart {
		return ownForeign, "pid was reused by another process"
	}
	if !procIsSSHFunc(lease.PID) {
		return ownForeign, "recorded pid is not an ssh process"
	}
	if pr.OwnerPID != 0 && pr.OwnerPID != lease.PID {
		return ownForeign, "the local port is held by a different process"
	}
	cmdline, ok := procCmdlineFunc(lease.PID)
	if ok {
		if !commandLineMatches(cmdline, expectedSSHSignature(cfg)) {
			return ownForeign, "ssh command line does not match this launcher's forward"
		}
	} else if commandLineAuthoritative {
		return ownUnknown, "ssh command line unavailable"
	}
	return ownOurs, "pid, start time, command line and listener all match"
}

// orphanOwnership handles a listener that has no lease at all: it is only
// treated as ours when the process is provably one of our own forwards.
func orphanOwnership(pr probeResult, cfg *Config) (ownership, string) {
	if pr.OwnerPID <= 0 {
		return ownUnknown, "the process holding the port could not be identified"
	}
	if !procIsSSHFunc(pr.OwnerPID) {
		return ownForeign, "the port is held by a non-ssh process"
	}
	cmdline, ok := procCmdlineFunc(pr.OwnerPID)
	if !ok {
		return ownUnknown, "ssh command line unavailable"
	}
	if !commandLineMatches(cmdline, expectedSSHSignature(cfg)) {
		return ownForeign, "ssh command line does not match this launcher's forward"
	}
	return ownOurs, "ssh command line matches this launcher's forward"
}
