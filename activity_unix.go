//go:build !windows

package main

import (
	"os"
	"syscall"
)

func lockActivity(f *os.File, exclusive bool) error {
	op := syscall.LOCK_SH
	if exclusive {
		op = syscall.LOCK_EX
	}
	return syscall.Flock(int(f.Fd()), op|syscall.LOCK_NB)
}
