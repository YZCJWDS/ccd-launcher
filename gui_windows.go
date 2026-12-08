//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	procCreateToolhelp32Snapshot = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = kernel32.NewProc("Process32FirstW")
	procProcess32NextW           = kernel32.NewProc("Process32NextW")
)

const th32csSnapProcess = 0x00000002

type processEntry32W struct {
	Size              uint32
	CntUsage          uint32
	ProcessID         uint32
	DefaultHeapID     uintptr
	ModuleID          uint32
	CntThreads        uint32
	ParentProcessID   uint32
	PriClassBase      int32
	Flags             uint32
	ExeFile           [260]uint16
}

func findDesktopGUI() (string, error) {
	var cands []string
	if custom := strings.TrimSpace(os.Getenv("CCD_GUI_PATH")); custom != "" {
		cands = append(cands, custom)
	}
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		cands = append(cands, filepath.Join(local, "Programs", "CC Desk Tunnel", "CC Desk Tunnel.exe"))
	}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		cands = append(cands, filepath.Join(pf, "CC Desk Tunnel", "CC Desk Tunnel.exe"))
	}
	if pf86 := os.Getenv("ProgramFiles(x86)"); pf86 != "" {
		cands = append(cands, filepath.Join(pf86, "CC Desk Tunnel", "CC Desk Tunnel.exe"))
	}
	for _, p := range cands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("CC Desk Tunnel.exe not found in LocalAppData or Program Files")
}

func processMatchesImage(pid int, wantName string) bool {
	h, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if syscall.Handle(h) == syscall.InvalidHandle || h == 0 {
		return false
	}
	defer syscall.CloseHandle(syscall.Handle(h))

	var entry processEntry32W
	entry.Size = uint32(unsafe.Sizeof(entry))
	r, _, _ := procProcess32FirstW.Call(h, uintptr(unsafe.Pointer(&entry)))
	for r != 0 {
		exe := syscall.UTF16ToString(entry.ExeFile[:])
		if strings.EqualFold(exe, wantName) && (pid <= 0 || int(entry.ProcessID) == pid) {
			return true
		}
		r, _, _ = procProcess32NextW.Call(h, uintptr(unsafe.Pointer(&entry)))
	}
	return false
}

func guiProcessRunning() bool {
	return processMatchesImage(0, "CC Desk Tunnel.exe")
}

func isSSHProcess(pid int) bool {
	return processMatchesImage(pid, "ssh.exe")
}

func guiSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}

func notifyGUIError(title, msg string) {}
