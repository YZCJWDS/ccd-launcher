package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"time"
)

// Check the client shipped with this desktop, not an unrelated CLI on PATH.
func desktopClientVersion(guiExe string) string {
	real, err := filepath.EvalSymlinks(guiExe)
	if err != nil {
		return ""
	}
	dir := filepath.Join(filepath.Dir(real), "resources", "ccdt")
	names := []string{filepath.Join("bin", "ccdt")}
	if runtime.GOOS == "windows" {
		names = []string{"ccdt.cmd", filepath.Join("bin", "ccdt.cmd"), "ccdt.exe"}
	}
	for _, name := range names {
		if path := filepath.Join(dir, name); isFile(path) {
			return ccdtVersion(path)
		}
	}
	return ""
}

func guiInstallHint() string {
	if runtime.GOOS == "windows" {
		return "    请先运行安装包自带的离线安装脚本或官方 CC-Desk-Tunnel-Setup 安装程序完成安装后再重试。"
	}
	return "    请先通过官方安装脚本或官方 deb 包安装桌面客户端后再重试。"
}

func needsGUIOnboarding(cfg *Config) (bool, string) {
	if cfg == nil {
		return true, "未检测到 ~/.ccd/config.json 配置（尚未完成首次设备初始化）。\n请先运行命令行启动器完成 SSH 密钥生成、CCD-Admin.exe 授权及服务凭据登录。"
	}
	if cfg.SetupState == "awaiting_auth" {
		return true, "本设备尚处于首次初始化阶段（等待 CCD-Admin.exe 设备授权或首次 ccdt login）。\n请先运行命令行启动器完成剩余向导步骤。"
	}
	if cfg.SSHMode == "ssh" && cfg.SSHKey != "" {
		if _, err := os.Stat(cfg.SSHKey); errors.Is(err, os.ErrNotExist) {
			return true, fmt.Sprintf("未找到本机隧道专用私钥：%s\n请先运行命令行启动器自动生成独立密钥并通过 CCD-Admin.exe 完成授权。", cfg.SSHKey)
		}
	}
	return false, ""
}

// runGUI ensures the shared tunnel, then starts the OFFICIAL desktop client and
// keeps the launcher alive (holding its tunnel lease and supervising the SSH
// layer) until the GUI is really gone. The GUI is detached from this process,
// so the tunnel must not be released when the first GUI process hands off.
func runGUI(cfg *Config, log *Logger, opts *options) int {
	if need, reason := needsGUIOnboarding(cfg); need {
		fmt.Println("[!] " + reason)
		notifyGUIError("CCD GUI 需要先完成设备初始化", reason)
		return 2
	}

	guiExe, err := findDesktopGUI()
	if err != nil {
		msg := fmt.Sprintf("未找到 CC Desk Tunnel 官方 GUI：%v\n%s", err, guiInstallHint())
		fmt.Println("[!] " + msg)
		notifyGUIError("未找到官方 GUI 客户端", msg)
		return 1
	}

	st, h := ensureTunnelHandle(cfg)
	if st != tsHealthy {
		cleanupTunnel(cfg, h)
		msg := "SSH 隧道未就绪或本地转发端口异常。\n请在终端运行命令行启动器（ccd -check / ccd -v）排查。"
		fmt.Println("[!] " + msg)
		notifyGUIError("CCD GUI 启动失败", msg)
		return 1
	}

	// The GUI keeps its own saved servers; the launcher can only verify that the
	// saved endpoint on this machine is the one it just verified.
	if verdict, why := verifyCcdtEndpoint(cfg); verdict == endpointRefused {
		cleanupTunnel(cfg, h)
		msg := "端点校验失败：" + why + "\n官方 GUI 未启动。"
		fmt.Println("[!] " + msg)
		notifyGUIError("CCD GUI 启动失败", msg)
		return 1
	}
	if checkProtocol(cfg, h, desktopClientVersion(guiExe), log) != protoEqual {
		cleanupTunnel(cfg, h)
		notifyGUIError("CCD GUI 启动失败", "无法确认桌面内置客户端与服务端协议一致。请检查版本与已签名兼容清单。")
		return 1
	}

	sup := startSupervisor(cfg, h, log)

	fmt.Printf("[*] launching official CC Desk Tunnel GUI: %s\n", guiExe)
	cmd := exec.Command(guiExe, opts.passthrough...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		msg := fmt.Sprintf("启动官方 GUI 失败: %v", err)
		fmt.Println("[!] " + msg)
		notifyGUIError("CCD GUI 启动失败", msg)
		sup.Stop()
		cleanupTunnel(cfg, h)
		return 1
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, guiSignals()...)
	defer signal.Stop(sigCh)

	exited := false
	for !exited {
		select {
		case <-done:
			exited = true
		case <-sigCh:
			exited = true
		}
	}

	// If Electron handed off to a spawned instance or the user still has a GUI
	// window open, keep holding the tunnel lease until the GUI fully closes.
	time.Sleep(800 * time.Millisecond)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
guiLoop:
	for guiProcessRunning() {
		select {
		case <-sigCh:
			break guiLoop
		case <-ticker.C:
		}
	}

	sup.Stop()
	for _, line := range sup.summary() {
		outln(line)
	}
	cleanupTunnel(cfg, h)
	return 0
}
