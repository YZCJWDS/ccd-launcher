//go:build integration && !windows

package main

import "syscall"

// killHard terminates a process unconditionally (SIGKILL), the equivalent of
// `taskkill /F` on Windows. Fault injection must really stop the process on
// every platform: a no-op kill silently turns a scenario into a false PASS.
func killHard(pid int) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
}
