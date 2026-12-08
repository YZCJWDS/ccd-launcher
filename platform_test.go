package main

import (
	"net"
	"os"
	"testing"
)

// TestListenEntriesFindsThisProcessOnAnIsolatedPort binds an ephemeral loopback
// port and checks that the platform enumeration reports it with the owning pid.
// It never touches the production forward port.
func TestListenEntriesFindsThisProcessOnAnIsolatedPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	entries, err := listenEntries(port)
	if err != nil {
		t.Fatalf("listenEntries(%d): %v", port, err)
	}
	if len(entries) == 0 {
		t.Fatalf("no listener reported for port %d that this test just opened", port)
	}
	for _, e := range entries {
		if !e.Loopback {
			t.Errorf("expected a loopback listener, got %+v", e)
		}
		if e.PID != os.Getpid() {
			t.Errorf("expected owning pid %d, got %+v", os.Getpid(), e)
		}
	}
	if !entriesLoopbackOnly(entries) {
		t.Errorf("expected loopback-only entries, got %+v", entries)
	}
	if singleOwnerPID(entries) != os.Getpid() {
		t.Errorf("expected a single owning pid, got %+v", entries)
	}
}

func TestListenEntriesReportsNothingForAFreePort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	entries, err := listenEntries(port)
	if err != nil {
		t.Fatalf("listenEntries(%d): %v", port, err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no listener after close, got %+v", entries)
	}
}

func TestProcessStartTimeIsStableAndPIDSpecific(t *testing.T) {
	a, ok := processStartTime(os.Getpid())
	if !ok {
		t.Fatal("start time of this process must be readable")
	}
	b, _ := processStartTime(os.Getpid())
	if a != b {
		t.Fatalf("start time must be stable: %d != %d", a, b)
	}
	if _, ok := processStartTime(0); ok {
		t.Fatal("pid 0 must not report a start time")
	}
}

func TestProcessCommandLineOfThisProcess(t *testing.T) {
	line, ok := processCommandLine(os.Getpid())
	if !ok {
		t.Skip("command line of this process is not readable on this platform")
	}
	if line == "" {
		t.Fatal("command line must not be empty")
	}
	if !commandLineMatches(line, []string{".test"}) && !commandLineMatches(line, []string{"go"}) && !commandLineMatches(line, []string{"ccd"}) {
		t.Logf("command line: %q", line)
	}
}
