//go:build windows

package main

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"unsafe"
)

var kernel32 = syscall.NewLazyDLL("kernel32.dll")

var (
	procCreateJobObjectW         = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = kernel32.NewProc("AssignProcessToJobObject")
)

const (
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x00002000
	stillActive                       = 259
)

type ioCounters struct {
	ReadOperationCount  uint64
	ReadTransferCount   uint64
	WriteOperationCount uint64
	WriteTransferCount  uint64
	OtherOperationCount uint64
	OtherTransferCount  uint64
}

type basicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
}

type extendedLimitInformation struct {
	Basic                 basicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// jobHandle: every child this launcher starts (tunnel + ccdt) is assigned to a
// kill-on-close job owned by the launcher process. If the launcher dies for
// ANY reason (normal exit, Ctrl+C, taskkill /F, crash), the kernel closes the
// job handle and terminates every child — no orphaned tunnel, no orphaned ccdt.
var jobHandle syscall.Handle = 0

func ensureKillOnCloseJob() {
	if jobHandle != 0 {
		return
	}
	h, _, _ := procCreateJobObjectW.Call(0, 0)
	if h == 0 {
		return
	}
	info := extendedLimitInformation{}
	info.Basic.LimitFlags = jobObjectLimitKillOnJobClose
	r1, _, _ := procSetInformationJobObject.Call(h, jobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Sizeof(info)))
	if r1 == 0 {
		return
	}
	jobHandle = syscall.Handle(h)
}

func assignToJob(c *exec.Cmd) {
	ensureKillOnCloseJob()
	if jobHandle == 0 || c.Process == nil {
		return
	}
	// PROCESS_TERMINATE | PROCESS_SET_QUOTA is what job assignment requires.
	h, err := syscall.OpenProcess(0x0101, false, uint32(c.Process.Pid))
	if err != nil {
		return
	}
	defer syscall.CloseHandle(h)
	_, _, _ = procAssignProcessToJobObject.Call(uintptr(jobHandle), uintptr(h))
}

const createNoWindow = 0x08000000

// setTunnelProcAttr hides the tunnel process window and detaches it from the
// parent launcher's console so Ctrl+C or closing one CLI window never kills an
// active SSH tunnel still shared with another CCD or GUI session.
func setTunnelProcAttr(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | createNoWindow,
	}
}

// afterTunnelStart is a no-op under shared tunnel leasing: ssh.exe stays outside
// any single launcher's kill-on-close job so another active session (CLI or
// GUI) keeps using it if the spawning launcher exits first. cleanupTunnel stops
// ssh.exe once the final lease holder exits.
func afterTunnelStart(c *exec.Cmd) {}

// launchInteractive runs the official ccdt in the SAME console so native
// terminal behavior is preserved (colors, resize, Ctrl+C, IME input). The
// launcher consumes Ctrl+C itself (so it survives to run cleanup) while the
// child, attached to the same console, receives the event natively.
func launchInteractive(ccdPath, dir string, args []string) int {
	c := ccdtCommand(ccdPath, args...)
	c.Dir = dir
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := c.Start(); err != nil {
		return 1
	}
	assignToJob(c)
	intCh := make(chan os.Signal, 4)
	signal.Notify(intCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(intCh)
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	for {
		select {
		case err := <-done:
			if ee, ok := err.(*exec.ExitError); ok {
				return ee.ExitCode()
			}
			if err != nil {
				return 1
			}
			return 0
		case s := <-intCh:
			if s == os.Interrupt {
				continue // Ctrl+C was delivered to the child via the console; keep waiting
			}
			if c.Process != nil {
				_ = c.Process.Kill()
				<-done
			}
			return 143
		}
	}
}

// processAlive: liveness of an arbitrary PID on Windows (used by the
// single-instance lock). stdlib syscall suffices — no external dependency.
func processAlive(pid int) bool {
	h, err := syscall.OpenProcess(0x1000 /*PROCESS_QUERY_LIMITED_INFORMATION*/, false, uint32(pid))
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)
	var code uint32
	if err := syscall.GetExitCodeProcess(h, &code); err != nil {
		return true
	}
	return code == stillActive
}
