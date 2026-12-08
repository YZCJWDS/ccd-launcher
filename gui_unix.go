//go:build !windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

func findDesktopGUI() (string, error) {
	var cands []string
	if custom := strings.TrimSpace(os.Getenv("CCD_GUI_PATH")); custom != "" {
		cands = append(cands, custom)
	}
	cands = append(cands,
		"/opt/CC Desk Tunnel/cc-desk-tunnel",
		"/usr/bin/cc-desk-tunnel",
	)
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cands = append(cands,
			filepath.Join(home, ".local", "bin", "cc-desk-tunnel"),
			filepath.Join(home, ".local", "opt", "cc-desk-tunnel", "cc-desk-tunnel"),
		)
	}
	for _, p := range cands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	if p, err := exec.LookPath("cc-desk-tunnel"); err == nil {
		return p, nil
	}
	return "", errors.New("未找到 CC Desk Tunnel 官方 GUI（期望路径：/opt/CC Desk Tunnel/cc-desk-tunnel）")
}

func guiProcessRunning() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	return guiProcessesInProc("/proc")
}

func isSSHProcess(pid int) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	return isSSHProcessInProc("/proc", pid)
}

func guiSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}
}

func notifyGUIError(title, msg string) {
	if os.Getenv("CCD_NO_GUI_DIALOG") == "1" {
		return
	}
	// Only attempt desktop dialog when detached from an interactive terminal.
	if fi, err := os.Stdout.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
		return
	}
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if p, err := exec.LookPath("zenity"); err == nil {
		_ = exec.CommandContext(ctx, p, "--error", "--title="+title, "--text="+msg, "--no-markup").Run()
		return
	}
	if p, err := exec.LookPath("kdialog"); err == nil {
		_ = exec.CommandContext(ctx, p, "--title", title, "--error", msg).Run()
		return
	}
	if p, err := exec.LookPath("notify-send"); err == nil {
		_ = exec.CommandContext(ctx, p, "-u", "critical", title, msg).Run()
	}
}
