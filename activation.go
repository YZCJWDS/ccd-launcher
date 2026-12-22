package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"ccdlauncher/internal/activation"
)

// Activation-code self-enrollment for this device. The device key is generated
// on this machine and never leaves it; only its public half is registered on
// the server, through one SSH connection authenticated with a key derived
// from the activation code (see internal/activation). The administrator's
// computer does not need to be online while this happens.
//
// The manual path (print the public key, add it in CCD-Admin) stays exactly
// as it was; the wizard offers both.

// codeAttemptLimit is how many codes the user may try before the flow gives
// up and falls back to the manual path.
const codeAttemptLimit = 3

// enrollDeviceFunc is a test hook; production talks to the real server.
var enrollDeviceFunc = enrollDevice

var reDeviceName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@-]{0,63}$`)

// enrollUser is the dedicated account that accepts activation codes. It is
// an account name, not a secret; the default suits the standard deployment.
func (c *Config) enrollUser() string {
	if c.EnrollUser != "" {
		return c.EnrollUser
	}
	return activation.DefaultEnrollUser
}

// devicePublicKeyLine returns the public half of the device key.
func devicePublicKeyLine(keyPath string) (string, error) {
	data, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		return "", fmt.Errorf("cannot read %s.pub: %w", keyPath, err)
	}
	f := strings.Fields(strings.TrimSpace(string(data)))
	if len(f) < 2 {
		return "", errors.New("the device public key file has an unexpected format")
	}
	return f[0] + " " + f[1], nil
}

// enrollDevice registers this device's public key with one activation code.
// The code reaches ssh through a temporary key file; it never appears on a
// command line.
func enrollDevice(cfg *Config, deviceName, code string) (activation.Result, error) {
	if !reDeviceName.MatchString(deviceName) {
		return activation.Result{}, errors.New("设备名称只能包含字母、数字和 . _ @ -（1 到 64 个字符，且以字母、数字或下划线开头）")
	}
	sshExe, err := findSSH()
	if err != nil {
		return activation.Result{}, err
	}
	pubLine, err := devicePublicKeyLine(cfg.SSHKey)
	if err != nil {
		return activation.Result{}, err
	}
	return activation.Enroll(activation.Target{SSHBinary: sshExe, Host: cfg.SSHHost, Port: cfg.SSHPort, User: cfg.enrollUser()}, code, pubLine, deviceName)
}

// describeEnrollError turns a failure into something the user can act on.
func describeEnrollError(err error) string {
	var se *activation.ServerError
	switch {
	case errors.Is(err, activation.ErrCodeRejected):
		return "激活码无效、已被使用或已过期；或服务器尚未启用自助注册（管理端 CCD-Admin → 8)）"
	case errors.Is(err, activation.ErrHostKeyUnverified):
		return "本机尚未信任服务器的 SSH 主机密钥，启动器不会自动接受它。请使用预置了服务器主机公钥的安装包，或先按文档核对并把主机公钥加入 ~/.ssh/known_hosts；也可在向导中改用方式 2"
	case errors.As(err, &se):
		switch se.Reason {
		case "code-used":
			return "该激活码已被使用（每个激活码只能注册一台设备）"
		case "code-expired":
			return "该激活码已过期"
		case "not-initialized":
			return "服务器尚未完成自助注册组件的初始化（管理端 CCD-Admin → 8)）"
		case "busy", "lock":
			return "服务器正忙，请稍后重试（激活码未消耗）"
		case "write-failed":
			return "服务器写入失败，激活码已恢复，可直接重试"
		case "write-failed-norestore":
			return "服务器写入失败且该激活码已作废，请重新签发"
		case "not-root":
			return "服务器上的注册脚本配置不正确（管理端 CCD-Admin → 8) 修复）"
		default:
			return "服务器拒绝了注册（" + se.Reason + "）"
		}
	}
	return err.Error()
}

// generateDeviceKey creates a passphrase-less Ed25519 key without prompting.
// The tunnel is started with BatchMode=yes, so a passphrase would only hang it.
func generateDeviceKey(keyPath, deviceName string) error {
	keygen, err := findSSHKeygen()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return err
	}
	c := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-C", deviceName, "-f", keyPath)
	c.Stdin, c.Stdout, c.Stderr = nil, nil, os.Stderr
	return c.Run()
}

// askDeviceName asks for the name shown in CCD-Admin's device list; the
// hostname is the default, as in the manual path.
func askDeviceName() (string, error) {
	defName, _ := os.Hostname()
	if defName == "" {
		defName = "ccd-device"
	}
	fmt.Printf("[i] 设备名称 [%s]（写入授权备注，便于 CCD-Admin 识别）：", defName)
	line, _ := stdin.ReadString('\n')
	name := strings.TrimSpace(line)
	if name == "" {
		name = defName
	}
	if !reDeviceName.MatchString(name) {
		return "", errors.New("设备名称只能包含字母、数字和 . _ @ -（1 到 64 个字符，且以字母、数字或下划线开头）")
	}
	return name, nil
}

func shortFP(hex string) string {
	if len(hex) > 12 {
		return hex[:12]
	}
	return hex
}

// ensureDeviceKey creates the device key when it does not exist yet.
func ensureDeviceKey(keyPath, deviceName string) error {
	_, err := os.Stat(keyPath)
	switch {
	case err == nil:
		return nil
	case !errors.Is(err, os.ErrNotExist):
		return errors.New("无法访问本机密钥：" + err.Error())
	}
	if err := generateDeviceKey(keyPath, deviceName); err != nil {
		return errors.New("生成本机密钥失败：" + err.Error())
	}
	fmt.Printf("[+] 已在本机生成设备密钥 %s（无口令；私钥不离开本机）。\n", keyPath)
	return nil
}

// activationFlow guides the user through registering this device with an
// activation code. It creates the device key if there is none, and reports
// whether the device is now authorized on the server.
func activationFlow(cfg *Config) bool {
	fmt.Println("\n--- 激活码自助注册 ---")
	fmt.Println("    管理端 CCD-Admin → 5) 签发激活码；设备密钥在本机生成，私钥不离开本机。")
	if cfg.SSHHost == "" {
		fmt.Println("[!] 尚未配置服务器地址：先运行 ccd 完成向导，或运行 ccd -setup。")
		return false
	}
	// The enrollment connection verifies the server's host key exactly like
	// the tunnel does, and this may be the first connection a new device ever
	// makes: pin the operator's key before anything is sent.
	ensureKnownHosts(cfg)
	deviceName, err := askDeviceName()
	if err != nil {
		fmt.Println("[!] " + err.Error())
		return false
	}
	if err := ensureDeviceKey(cfg.SSHKey, deviceName); err != nil {
		fmt.Println("[!] " + err.Error())
		return false
	}
	for attempt := 1; attempt <= codeAttemptLimit; attempt++ {
		fmt.Print("输入激活码（格式 xxxx-xxxx-xxxx-xxxx，空行取消）：")
		line, _ := stdin.ReadString('\n')
		code := strings.TrimSpace(line)
		if code == "" {
			fmt.Println("[i] 已取消激活码注册。")
			return false
		}
		fmt.Println("[*] 正在向服务器注册本设备…")
		res, err := enrollDeviceFunc(cfg, deviceName, code)
		if err == nil {
			if res.AlreadyAuthorized {
				fmt.Println("[+] 本机密钥此前已在服务器上获得授权，无需再次注册。")
			} else {
				fmt.Printf("[+] 设备已激活：%s（密钥指纹 %s…）。管理端可在 CCD-Admin → 1) 中看到它。\n", deviceName, shortFP(res.Fingerprint))
			}
			return true
		}
		fmt.Println("[!] " + describeEnrollError(err))
		if attempt < codeAttemptLimit {
			fmt.Printf("[i] 还可以重试 %d 次。\n", codeAttemptLimit-attempt)
		}
	}
	fmt.Println("[!] 激活码注册未完成。可稍后用 ccd -activate 重试，或在向导中改用方式 2（手动公钥授权）。")
	return false
}

// runActivate is `ccd -activate`: register this device with a code without
// opening a tunnel. The configuration is saved only once it succeeded.
func runActivate(cfg *Config) int {
	if cfg.SSHMode != "ssh" {
		fmt.Println("[!] 本机配置为 direct 模式（在服务器本机运行），不需要设备激活。")
		return 1
	}
	if cfg.SSHHost == "" {
		fmt.Println("[!] 尚未配置服务器地址：先运行 ccd 完成向导，或运行 ccd -setup。")
		return 1
	}
	if cfg.SSHKey == "" {
		cfg.SSHKey = defaultSSHKeyPath()
	}
	fmt.Println("=== CCD 设备激活（激活码自助注册）===")
	if !activationFlow(cfg) {
		return 1
	}
	if err := saveConfig(cfg); err != nil {
		fmt.Printf("[!] 配置保存失败：%v\n", err)
		return 1
	}
	fmt.Println("[i] 现在运行 ccd 继续验证隧道并登录。")
	return 0
}
