package main

import (
	"os"
	"syscall"
	"unsafe"
)

func lockActivity(f *os.File, exclusive bool) error {
	var overlapped syscall.Overlapped
	flags := uintptr(1) // LOCKFILE_FAIL_IMMEDIATELY
	if exclusive {
		flags |= 2
	} // LOCKFILE_EXCLUSIVE_LOCK
	ok, _, err := kernel32.NewProc("LockFileEx").Call(f.Fd(), flags, 0, 1, 0, uintptr(unsafe.Pointer(&overlapped)))
	if ok == 0 {
		return err
	}
	return nil
}
