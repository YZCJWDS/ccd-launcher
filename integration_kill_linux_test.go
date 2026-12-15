//go:build integration && linux

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Only called inside WithHandle: Signal therefore uses a pidfd. Check it AFTER
// the /proc reads so a recycled numeric PID cannot supply another task's data.
func harnessImage(p *os.Process, _ uintptr) (string, int64, error) {
	image, err := os.Readlink("/proc/" + strconv.Itoa(p.Pid) + "/exe")
	start, ok := processStartTime(p.Pid)
	if processIsZombie(p.Pid) {
		return "", 0, os.ErrProcessDone
	}
	if e := p.Signal(syscall.Signal(0)); e != nil {
		return "", 0, e
	}
	if err != nil || !ok {
		return "", 0, fmt.Errorf("cannot verify /proc identity for %d", p.Pid)
	}
	return image, start, nil
}

func harnessParent(pid int) (int, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "PPid:"); ok {
			return strconv.Atoi(strings.TrimSpace(value))
		}
	}
	return 0, fmt.Errorf("missing parent of %d", pid)
}
