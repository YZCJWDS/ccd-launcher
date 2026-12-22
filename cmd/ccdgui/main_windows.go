//go:build windows

package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	createNoWindow        = 0x08000000
	mbOK                  = 0x00000000
	mbYesNo               = 0x00000004
	mbIconError           = 0x00000010
	mbIconQuestion        = 0x00000020
	idYes                 = 6
	maxCapturedDiagnostic = 4096
)

var (
	user32          = syscall.NewLazyDLL("user32.dll")
	procMessageBoxW = user32.NewProc("MessageBoxW")
)

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	rem := c.max - c.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			c.buf.Write(p)
		} else {
			c.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func showErrorBox(title, message string) {
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(message)
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), mbOK|mbIconError)
}

func askYesNoBox(title, message string) bool {
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(message)
	r, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), mbYesNo|mbIconQuestion)
	return r == idYes
}

func findCCDLauncher() (string, error) {
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), "CCD.exe")
		if st, serr := os.Stat(cand); serr == nil && !st.IsDir() {
			return cand, nil
		}
	}
	return exec.LookPath("CCD.exe")
}

func main() {
	ccdExe, err := findCCDLauncher()
	if err != nil {
		showErrorBox("CCD GUI 启动失败", fmt.Sprintf("未找到 CCD.exe：%v\n\n请确保 CCD-GUI.exe 与 CCD.exe 位于同一目录。（GUI 包装器 %s, commit=%s, mode=%s）", err, buildVersion, buildCommit, buildMode))
		os.Exit(1)
	}

	var diag cappedBuffer
	diag.max = maxCapturedDiagnostic

	cmd := exec.Command(ccdExe, "-gui")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | createNoWindow,
	}
	cmd.Stdout = &diag
	cmd.Stderr = &diag

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(diag.buf.String())
		if msg == "" {
			msg = err.Error()
		}
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 2 {
			if askYesNoBox("CCD 首次初始化引导", msg+"\n\n是否现在打开命令行向导（CCD.exe）进行初始化？") {
				_ = exec.Command(ccdExe).Start()
			}
			os.Exit(2)
		}
		showErrorBox("CCD GUI 启动失败", msg)
		os.Exit(1)
	}
}
