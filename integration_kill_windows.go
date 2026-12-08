//go:build integration && windows

package main

import (
	"os/exec"
	"strconv"
)

// killHard terminates a process unconditionally, the way `taskkill /F` does.
// Fault injection must really stop the process on every platform: a no-op kill
// silently turns a scenario into a false PASS (or a timeout that looks like a
// launcher defect).
func killHard(pid int) {
	if pid <= 0 {
		return
	}
	_ = exec.Command("taskkill", "/F", "/PID", strconv.Itoa(pid)).Run()
}
