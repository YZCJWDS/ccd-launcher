//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// listenEntries enumerates the listening sockets on port. PID is resolved from
// the socket inode through /proc/<pid>/fd, which is the only reliable way to
// attribute a listener to a process without external tools.
func listenEntries(port int) ([]listenerEntry, error) {
	return listenEntriesInProc("/proc", port)
}

func listenEntriesInProc(procDir string, port int) ([]listenerEntry, error) {
	var out []listenerEntry
	for _, spec := range []struct {
		file string
		v6   bool
	}{{"net/tcp", false}, {"net/tcp6", true}} {
		data, err := os.ReadFile(filepath.Join(procDir, spec.file))
		if err != nil {
			continue
		}
		for _, e := range parseProcNetTCP(data, port, spec.v6) {
			e.PID = pidForSocketInodeInProc(procDir, e.inode)
			out = append(out, e)
		}
	}
	return out, nil
}

func pidForSocketInodeInProc(procDir, inode string) int {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return 0
	}
	want := "socket:[" + inode + "]"
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join(procDir, ent.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err == nil && link == want {
				return pid
			}
		}
	}
	return 0
}

// processStartTime returns a stable per-process identity value (field 22 of
// /proc/<pid>/stat, in clock ticks since boot). Together with the pid it
// detects pid reuse.
func processStartTime(pid int) (int64, bool) {
	return processStartTimeInProc("/proc", pid)
}

func processStartTimeInProc(procDir string, pid int) (int64, bool) {
	data, err := os.ReadFile(filepath.Join(procDir, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, false
	}
	idx := strings.LastIndex(string(data), ")")
	if idx < 0 || idx+2 >= len(data) {
		return 0, false
	}
	fields := strings.Fields(string(data)[idx+2:])
	// after the comm field, field 22 of the original line is index 19
	if len(fields) < 20 {
		return 0, false
	}
	v, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// processCommandLine returns the full command line of pid.
func processCommandLine(pid int) (string, bool) {
	return processCommandLineInProc("/proc", pid)
}

func processCommandLineInProc(procDir string, pid int) (string, bool) {
	data, err := os.ReadFile(filepath.Join(procDir, strconv.Itoa(pid), "cmdline"))
	if err != nil || len(data) == 0 {
		return "", false
	}
	return strings.Join(splitNullArgs(data), " "), true
}

// commandLineAuthoritative reports whether a missing process command line
// must be treated as "cannot verify" (unix reads /proc directly).
const commandLineAuthoritative = true
