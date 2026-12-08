//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

// setTunnelProcAttr puts the SSH tunnel child in its own process group so Ctrl+C
// aimed at the foreground terminal group never reaches it. It intentionally
// omits PR_SET_PDEATHSIG because CLI and GUI sessions share one SSH tunnel via
// tunnel_lease.go; if the spawning session exits while another holder remains
// active, the tunnel must stay alive until cleanupTunnel closes it on final exit.
func setTunnelProcAttr(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

// afterTunnelStart: nothing extra on Linux — tunnel_lease.go tracks active
// session holders and stops ssh cleanly once the final holder exits.
func afterTunnelStart(c *exec.Cmd) {}

// launchInteractive runs the official ccdt as a direct child sharing this TTY:
// colors, resize, IME input and Ctrl+C behave natively (no exec(2) replacement
// — the launcher stays alive to run cleanup under every exit path).
//
// Signal matrix:
//   - child exits (normal, error, Ctrl+C handled by child)  → return to caller → tunnel cleanup
//   - SIGINT (Ctrl+C): the foreground group got it; the launcher keeps waiting
//     for the child to finish on its own
//   - SIGTERM/SIGHUP (kill, terminal close): forward SIGTERM to the child,
//     wait up to 3s, then SIGKILL — then return so the caller closes the tunnel
//   - launcher killed hard (-9): the ccdt child carries PDEATHSIG and dies with
//     the launcher; the ssh tunnel deliberately does not (see setTunnelProcAttr),
//     so a shared tunnel survives and the next run adopts it
func launchInteractive(ccdPath, dir string, args []string) int {
	child := ccdtCommand(ccdPath, args...)
	child.Dir = dir
	child.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := child.Start(); err != nil {
		return 1
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	sigCh := make(chan os.Signal, 8)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)
	for {
		select {
		case err := <-done:
			if ee, ok := err.(*exec.ExitError); ok {
				return ee.ExitCode()
			}
			if err != nil {
				return 1
			}
			return 0
		case s := <-sigCh:
			if s == syscall.SIGINT {
				continue // Ctrl+C belongs to ccdt; wait for it to exit on its own
			}
			// SIGTERM / SIGHUP: orderly shutdown
			_ = child.Process.Signal(syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				_ = child.Process.Kill()
				<-done
			}
			return 143
		}
	}
}

// processAlive: liveness of an arbitrary PID on Linux (single-instance lock).
// Signal(0) succeeds for a live process we may signal; EPERM also implies it
// exists, so only ESRCH counts as dead. A process that has exited but has not
// been reaped yet still answers signal 0, while the same process is already
// gone on Windows; a zombie holds no sockets and can be neither a tunnel nor a
// holder, so it is reported dead here too.
func processAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = p.Signal(syscall.Signal(0))
	if err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	return !processIsZombie(pid)
}

func processIsZombie(pid int) bool {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false // cannot tell: keep the signal(0) answer
	}
	// "pid (comm) state ..." — comm may itself contain spaces and parentheses.
	i := bytes.LastIndexByte(data, ')')
	if i < 0 || i+2 >= len(data) {
		return false
	}
	state := data[i+2]
	return state == 'Z' || state == 'X'
}
