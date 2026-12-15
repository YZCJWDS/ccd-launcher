//go:build integration && windows

package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var queryHarnessImage = kernel32.NewProc("QueryFullProcessImageNameW")

// The handle, not a new OpenProcess(pid), identifies the image and creation time.
func harnessImage(p *os.Process, handle uintptr) (string, int64, error) {
	h := syscall.Handle(handle)
	state, err := syscall.WaitForSingleObject(h, 0)
	if err != nil {
		return "", 0, err
	}
	if state == syscall.WAIT_OBJECT_0 {
		return "", 0, os.ErrProcessDone
	}
	if state != syscall.WAIT_TIMEOUT {
		return "", 0, fmt.Errorf("unknown process state %d", state)
	}
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return "", 0, err
	}
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	ok, _, err := queryHarnessImage.Call(handle, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
	if ok == 0 {
		return "", 0, err
	}
	return syscall.UTF16ToString(buf[:n]), int64(creation.HighDateTime)<<32 | int64(creation.LowDateTime), nil
}

func harnessParent(pid int) (int, error) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(snap)
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(snap, &e); err == nil; err = syscall.Process32Next(snap, &e) {
		if int(e.ProcessID) == pid {
			return int(e.ParentProcessID), nil
		}
	}
	return 0, err
}
