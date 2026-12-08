//go:build linux

package main

import (
	"testing"
	"time"
)

// A killed child that has not been reaped yet still answers signal(0), while the
// same process is already gone on Windows. A zombie holds no sockets and can be
// neither a tunnel nor a holder, so it must be reported dead on Linux as well —
// otherwise a stale joining marker or holder left behind by a crashed launcher
// would keep the last holder from ever closing the tunnel.
func TestProcessAliveTreatsAZombieAsDead(t *testing.T) {
	c := startSleeper(t)
	pid := c.Process.Pid

	if !processAlive(pid) {
		t.Fatal("a running process must be reported alive")
	}

	if err := c.Process.Kill(); err != nil {
		t.Fatalf("kill: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for processAlive(pid) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if processAlive(pid) {
		t.Fatal("an exited but not yet reaped process must be reported dead")
	}

	if _, err := c.Process.Wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if processAlive(pid) {
		t.Fatal("a reaped process must be reported dead")
	}
}
