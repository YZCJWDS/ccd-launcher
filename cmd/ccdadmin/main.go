// CCD-Admin — lightweight device-authorization manager for the CC Desk Tunnel
// restricted tunnel account (ccd-tunnel).
//
// Runs ONLY on the operator's admin computer. It talks to the VPS through the
// EXISTING management SSH identity (host/user/port + key PATH are stored in
// ~/.ccd/admin.json — the private key itself is never embedded, copied or
// read). It manages exactly one thing: the ccd-tunnel account's
// authorized_keys (add / list / revoke restricted public keys). No approval
// API, no database, no resident service, no extra open ports. Manual SSH
// stays available as the documented fallback — every operation prints its
// manual equivalent when it cannot be performed.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	sharedprotocol "ccdlauncher/internal/protocol"
)

const (
	appName    = "ccd-admin"
	appVersion = "1.2.0"
	// No deployment values are compiled in: the admin computer already stores
	// its management connection in ~/.ccd/admin.json, and a fresh install asks
	// for the host. Keeping the address out of the source means a published
	// build carries no deployment information.
	preHost       = ""
	preSSHPort    = "22"
	preSSHUser    = ""
	preTunnelUser = "ccd-tunnel"
	preTunnelPort = "8787"
	setupMarker   = "CCD tunnel-only account"
)

type adminConfig struct {
	SSHHost    string `json:"ssh_host"`
	SSHPort    string `json:"ssh_port"`
	SSHUser    string `json:"ssh_user"`
	SSHKey     string `json:"ssh_key"`
	TunnelUser string `json:"tunnel_user"`
	TunnelPort string `json:"tunnel_port"`
	// EnrollUser is the dedicated activation-code account (see activation.go).
	// Empty or missing means the default; older admin.json files lack it.
	EnrollUser string `json:"enroll_user,omitempty"`
}

type authKey struct {
	Raw        string // the full authorized_keys line as stored
	KeyType    string
	Blob       string
	Comment    string
	Restricted bool
	FP         string // SHA256:base64 (same form as `ssh-keygen -lf`)
}

// stdin is ONE shared buffered reader for the whole process: creating a fresh
// bufio.Reader per prompt silently swallows all buffered input (pasted answers,
// scripted runs) and breaks every subsequent read.
var stdin = bufio.NewReader(os.Stdin)

func main() {
	if len(os.Args) > 1 {
		if len(os.Args) != 2 || os.Args[1] != "--record-server-version" {
			fail("unknown administrator option")
		}
		if err := recordServerVersion(loadAdminConfig()); err != nil {
			fail("%v", err)
		}
		return
	}
	fmt.Printf("%s %s — 设备授权管理端（仅在管理电脑运行；不内置任何私钥）\n", appName, appVersion)
	if manifest, err := sharedprotocol.LoadEmbedded(); err == nil {
		fmt.Printf("内置可信协议记录：schema %d / sequence %d；协议识别不授予客户端安装批准。\n", manifest.SchemaVersion, manifest.Sequence)
	}
	cfg := loadAdminConfig()
	if cfg == nil {
		cfg = adminWizard()
		if err := saveAdminConfig(cfg); err != nil {
			fail("cannot write admin config: %v", err)
		}
		fmt.Printf("[+] 管理端配置已写入 %s（只含路径与公开地址，无任何私钥内容）\n", adminConfigPath())
	}
	menu(cfg)
}

func menu(cfg *adminConfig) {

	for {
		fmt.Println()
		fmt.Println("=== CCD-Admin 设备授权管理 ===")
		fmt.Printf("  管理连接: %s@%s:%s（密钥 %s）\n", cfg.SSHUser, cfg.SSHHost, cfg.SSHPort, cfg.SSHKey)
		fmt.Printf("  隧道账户: %s@%s（仅允许转发 127.0.0.1:%s）\n", cfg.TunnelUser, cfg.SSHHost, cfg.TunnelPort)
		fmt.Println("  1) 查看已授权设备")
		fmt.Println("  2) 添加设备授权（粘贴设备公钥）")
		fmt.Println("  3) 撤销指定设备授权")
		fmt.Println("  4) 初始化/修复服务器隧道账户（首次部署；含 sshd Match 块，执行前会展示完整方案并要求确认）")
		fmt.Println("  5) 签发激活码（新设备在向导中输入即自行注册；1 小时 / 24 小时 / 7 天 / 永久，每码一台设备）")
		fmt.Println("  6) 查看激活码与注册记录")
		fmt.Println("  7) 撤销激活码（不影响已用该码注册的设备）")
		fmt.Println("  8) 启用/修复激活码自助注册（服务端组件；执行前会展示完整方案并要求输入确认）")
		fmt.Println("  9) 回滚激活码自助注册（只移除 8) 新增的内容；已授权设备全部保留）")
		fmt.Println("  0) 退出")
		fmt.Print("选择: ")
		line, err := stdin.ReadString('\n')
		if err != nil {
			fmt.Println()
			return // stdin closed: exit the menu gracefully instead of looping on EOF
		}
		switch strings.TrimSpace(line) {
		case "1":
			listDevices(cfg)
		case "2":
			addDevice(cfg)
		case "3":
			revokeDevice(cfg)
		case "4":
			setupTunnelAccount(cfg)
		case "5":
			issueCode(cfg)
		case "6":
			listCodes(cfg)
		case "7":
			revokeCode(cfg)
		case "8":
			enableEnrollment(cfg)
		case "9":
			rollbackEnrollment(cfg)
		case "0", "q", "Q":
			return
		default:
			fmt.Println("[i] 无效选择。")
		}
	}
}

// ---------- remote helpers ----------

func sshArgs(cfg *adminConfig, remote string) []string {
	args := []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "ClearAllForwardings=yes"}
	if cfg.SSHPort != "" && cfg.SSHPort != "22" {
		args = append(args, "-p", cfg.SSHPort)
	}
	if cfg.SSHKey != "" {
		args = append(args, "-i", cfg.SSHKey)
	}
	args = append(args, fmt.Sprintf("%s@%s", cfg.SSHUser, cfg.SSHHost), remote)
	return args
}

// sshRun and sshScript are variables so tests can stand in for the server.
var sshRun = func(cfg *adminConfig, remote string) (string, error) {
	c := exec.Command(findSSH(), sshArgs(cfg, remote)...)
	c.Stdin = nil
	out, err := c.CombinedOutput()
	return string(out), err
}

// sshScript pipes a root script to the server: same pattern the deployment
// has used all along (`sudo bash -s` + stdin), so no shell-quoting pitfalls.
var sshScript = func(cfg *adminConfig, stdin string) (string, error) {
	c := exec.Command(findSSH(), sshArgs(cfg, "sudo -n bash -s")...)
	c.Stdin = strings.NewReader(stdin)
	out, err := c.CombinedOutput()
	return string(out), err
}

func findSSH() string {
	if runtime.GOOS == "windows" {
		cands := []string{
			`C:\Program Files\Git\usr\bin\ssh.exe`,
			filepath.Join(os.Getenv("WINDIR"), "System32", "OpenSSH", "ssh.exe"),
		}
		for _, c := range cands {
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				return c
			}
		}
		if p, err := exec.LookPath("ssh"); err == nil {
			return p
		}
		fail("no ssh.exe found (Git for Windows or Windows OpenSSH)")
	}
	p, err := exec.LookPath("ssh")
	if err != nil {
		fail("ssh not found: %v", err)
	}
	return p
}

func keysFile(cfg *adminConfig) string {
	return fmt.Sprintf("/home/%s/.ssh/authorized_keys", cfg.TunnelUser)
}

func fetchKeys(cfg *adminConfig) ([]*authKey, error) {
	out, err := sshRun(cfg, "sudo -n cat "+keysFile(cfg))
	if err != nil {
		return nil, errors.New(strings.TrimSpace(out) + " — 无法读取 authorized_keys（账户可能尚未初始化；选 4 初始化，或使用手动 SSH 方案）")
	}
	return parseAllKeys(out), nil
}

// ---------- key parsing / fingerprints ----------

var validTypes = map[string]bool{
	"ssh-ed25519": true, "ssh-rsa": true, "ssh-dss": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
}

func parseAllKeys(content string) []*authKey {
	var out []*authKey
	for _, line := range strings.Split(content, "\n") {
		if k, ok := parseAuthLine(line); ok {
			out = append(out, k)
		}
	}
	return out
}

func parseAuthLine(line string) (*authKey, bool) {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return nil, false
	}
	f := strings.Fields(t)
	idx := 0
	restricted := false
	if strings.Contains(f[0], ",") {
		idx = 1
		restricted = strings.Contains(f[0], "restrict")
	}
	if len(f) < idx+2 {
		return nil, false
	}
	ktype, blob := f[idx], f[idx+1]
	comment := strings.Join(f[idx+2:], " ")
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil || !validTypes[ktype] || !strings.Contains(string(raw), ktype) {
		return nil, false
	}
	sum := sha256.Sum256(raw)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	return &authKey{Raw: t, KeyType: ktype, Blob: blob, Comment: comment, Restricted: restricted, FP: fp}, true
}

func buildAuthLine(pubKey string, deviceName, tunnelPort string) (*authKey, error) {
	k, ok := parseAuthLine(pubKey)
	if !ok {
		return nil, errors.New("不是有效的 SSH 公钥（支持 ssh-ed25519 / ssh-rsa / ecdsa-*；可粘贴原始公钥或完整授权行）")
	}
	comment := sanitizeComment(deviceName)
	if comment == "" || comment == "device" {
		comment = sanitizeComment(k.Comment)
	}
	if comment == "" {
		comment = "device"
	}
	restricted := fmt.Sprintf("restrict,port-forwarding,permitopen=\"127.0.0.1:%s\",command=\"/bin/false\"", tunnelPort)
	return &authKey{
		Raw:        fmt.Sprintf("%s %s %s %s", restricted, k.KeyType, k.Blob, comment),
		KeyType:    k.KeyType,
		Blob:       k.Blob,
		Comment:    comment,
		Restricted: true,
		FP:         k.FP,
	}, nil
}

// sanitizeComment strips everything that could break the authorized_keys
// format or the write heredocs (command-injection surface). Device names may
// contain only letters, digits and . _ @ -.
func sanitizeComment(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '@', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if strings.EqualFold(out, "CCDKEYS") {
		out += "_"
	}
	return out
}

// ---------- operations ----------

func listDevices(cfg *adminConfig) {
	keys, err := fetchKeys(cfg)
	if err != nil {
		fmt.Println("[!] " + err.Error())
		fmt.Printf("    手动方案: 服务器上查看 %s\n", keysFile(cfg))
		return
	}
	if len(keys) == 0 {
		fmt.Println("[i] 当前没有任何已授权设备。")
		return
	}
	fmt.Printf("已授权设备 %d 台：\n", len(keys))
	for i, k := range keys {
		flag := ""
		if !k.Restricted {
			flag = "  [⚠ 未加 restrict 限制]"
		}
		fmt.Printf("  %d) %-22s %s  %s%s\n", i+1, k.Comment, k.FP, k.KeyType, flag)
	}
	fmt.Println("（指纹与 ssh-keygen -lf 一致；受限行含 restrict/port-forwarding/permitopen）")
}

func addDevice(cfg *adminConfig) {
	fmt.Println("粘贴设备公钥（原始公钥或完整授权行），以空行结束：")
	var lines []string
	for {
		line, err := stdin.ReadString('\n')
		if err != nil {
			break
		}
		if strings.TrimSpace(line) == "" {
			if len(lines) > 0 {
				break
			}
			continue
		}
		lines = append(lines, strings.TrimSpace(line))
	}
	if len(lines) == 0 {
		fmt.Println("[i] 未输入任何内容，取消。")
		return
	}
	var k *authKey
	var lastErr error
	for _, l := range lines {
		if kk, ok := parseAuthLine(l); ok {
			k = kk
			break
		}
		lastErr = errors.New("无法解析: " + l)
	}
	var auth *authKey
	if k != nil && strings.HasPrefix(strings.TrimSpace(k.Raw), "restrict,") {
		// 完整授权行：按当前端口规范化重建（防止端口被改错）
		auth, lastErr = buildAuthLine(strings.Join([]string{k.KeyType, k.Blob, k.Comment}, " "), k.Comment, cfg.TunnelPort)
	} else if k != nil {
		defName := "device"
		if h, err := os.Hostname(); err == nil {
			defName = h
		}
		fmt.Printf("设备名称/备注 [%s]: ", defName)
		name, _ := stdin.ReadString('\n')
		name = strings.TrimSpace(name)
		if name == "" {
			name = defName
		}
		auth, lastErr = buildAuthLine(k.KeyType+" "+k.Blob, name, cfg.TunnelPort)
	} else {
		fmt.Println("[!] " + lastErr.Error())
		return
	}
	if auth == nil {
		fmt.Println("[!] " + lastErr.Error())
		return
	}

	keys, err := fetchKeys(cfg)
	if err != nil {
		fmt.Println("[!] " + err.Error())
		fmt.Println("    请先执行 4) 初始化服务器隧道账户，或手动追加（见下）。")
	}
	for _, old := range keys {
		if old.Blob == auth.Blob {
			fmt.Printf("[!] 该公钥已授权（设备: %s, %s）。无需重复添加。\n", old.Comment, old.FP)
			return
		}
	}

	// server-side atomic add under flock: re-checks duplicate inside the lock
	// so two admin sessions can never interleave their writes.
	script := fmt.Sprintf(`
set -e
F=%s
exec 9>/run/ccd-ak.lock
flock 9
if grep -qF '%s' "$F" 2>/dev/null; then echo DUPLICATE; else
cat >> "$F" <<'CCDKEYS'
%s
CCDKEYS
echo ADDED
fi
chmod 600 "$F"
chown %s:%s "$F"
`, keysFile(cfg), auth.Blob, auth.Raw, cfg.TunnelUser, cfg.TunnelUser)
	out, err := sshScript(cfg, script)
	if err != nil {
		fmt.Println("[!] 远程追加失败：" + strings.TrimSpace(out))
		fmt.Println("    手动方案：在服务器上以 sudo 执行")
		fmt.Printf("      echo '%s' | sudo tee -a %s\n", auth.Raw, keysFile(cfg))
		fmt.Println("    （或把该行交给任何已有管理会话追加）")
		return
	}
	if strings.Contains(out, "DUPLICATE") {
		fmt.Println("[!] 该公钥已在服务器上（并发写入已被 flock 保护拦截）。")
		return
	}
	fmt.Printf("[+] 设备已授权: %s\n    %s\n", auth.Comment, auth.FP)
	fmt.Printf("    设备端完成授权后运行 ccd（或 CCD.exe）即可进入 [4/5] 连接验证与服务 Token 认证。\n")
}

func revokeDevice(cfg *adminConfig) {
	keys, err := fetchKeys(cfg)
	if err != nil {
		fmt.Println("[!] " + err.Error())
		return
	}
	if len(keys) == 0 {
		fmt.Println("[i] 没有可撤销的设备。")
		return
	}
	listDevices(cfg)
	fmt.Print("输入要撤销的设备序号 (回车取消): ")
	line, _ := stdin.ReadString('\n')
	var idx int
	if _, err := fmt.Sscanf(strings.TrimSpace(line), "%d", &idx); err != nil || idx < 1 || idx > len(keys) {
		fmt.Println("[i] 已取消。")
		return
	}
	victim := keys[idx-1]
	if !confirm(fmt.Sprintf("确认撤销设备 %s (%s)？该设备的隧道将立即失效", victim.Comment, victim.FP), false) {
		fmt.Println("[i] 已取消。")
		return
	}
	// server-side atomic revoke under flock; the file rewrite happens inside
	// the lock so a concurrent "add" cannot resurrect the revoked key.
	if err := removeAuthorizedKey(cfg, victim.Blob); err != nil {
		fmt.Println("[!] 远程撤销失败：" + err.Error())
		fmt.Println("    手动方案：在服务器上编辑 " + keysFile(cfg) + " 删除对应行（sudo nano/vim），")
		fmt.Println("    或按指纹删除: sudo sed -i.bak '/" + victim.Blob[:20] + "/d' " + keysFile(cfg))
		return
	}
	fmt.Printf("[+] 设备 %s (%s) 已撤销——其后续连接立即被拒绝。\n", victim.Comment, victim.FP)
	if confirm("同时断开该设备当前的活动连接？（撤销本身只禁止新连接；已有连接将持续到自然断开）", false) {
		out, err := sshRun(cfg, fmt.Sprintf("sudo -n pkill -f 'sshd.*: %s' ; sudo -n pkill -u %s ; true", cfg.TunnelUser, cfg.TunnelUser))
		fmt.Println("[i] " + strings.TrimSpace(out))
		_ = err
		fmt.Printf("[i] 已向 %s 的活动 sshd 会话发送终止信号。\n", cfg.TunnelUser)
	}
}

// removeAuthorizedKey deletes the tunnel account's line that carries blob. The
// rewrite happens under the lock shared with addDevice and the enrollment
// helper, so neither can resurrect or lose a line while it runs.
func removeAuthorizedKey(cfg *adminConfig, blob string) error {
	script := fmt.Sprintf(`
set -e
umask 077
F=%s
exec 9>/run/ccd-ak.lock
flock 9
grep -vF '%s' "$F" > "$F.tmp" 2>/dev/null || true
mv "$F.tmp" "$F"
chmod 600 "$F"
chown %s:%s "$F"
echo REVOKED
`, keysFile(cfg), blob, cfg.TunnelUser, cfg.TunnelUser)
	out, err := sshScript(cfg, script)
	if err != nil || !strings.Contains(out, "REVOKED") {
		return errors.New(strings.TrimSpace(out))
	}
	return nil
}

// restrictedPrefix is the option list every device line must carry: the key
// may only forward to the loopback control port and may run nothing.
func restrictedPrefix(port string) string {
	return fmt.Sprintf(`restrict,port-forwarding,permitopen="127.0.0.1:%s",command="/bin/false" `, port)
}

// ---------- server bootstrap (explicitly confirmed before running) ----------

func setupTunnelAccount(cfg *adminConfig) {
	fmt.Println("即将在服务器执行以下变更（Phase 8.1 已审阅方案）：")
	fmt.Println("  1. 备份 /etc/ssh/sshd_config")
	fmt.Printf("  2. 创建账户 %s（无密码、/usr/sbin/nologin shell、仅公钥）\n", cfg.TunnelUser)
	fmt.Printf("  3. 建立空 authorized_keys（%s，600，归属 %s）——设备由 2)/3) 添加\n", keysFile(cfg), cfg.TunnelUser)
	fmt.Println("  4. /etc/ssh/sshd_config 末尾追加 Match 块（幂等，带标记注释；Match 不能放入 sshd_config.d——Include 位于文件顶部）：")
	fmt.Println(strings.ReplaceAll(matchBlockText(cfg), "\n", "\n    "))
	fmt.Println("  5. sshd -t 语法验证 → systemctl reload ssh（既有会话不受影响）→ sshd -T -C 输出核对")
	if !confirm("确认执行？", false) {
		fmt.Println("[i] 已取消，未做任何变更。手动方案见 docs/首次配置说明.md。")
		return
	}
	script := fmt.Sprintf(`
set -e
cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.bak-ccd-$(date +%%Y%%%%m%%%%d%%%%H%%%%M)
id %s >/dev/null 2>&1 || useradd -m -d /home/%s -s /usr/sbin/nologin %s
install -d -m 700 -o %s -g %s /home/%s/.ssh
touch /home/%s/.ssh/authorized_keys
chmod 600 /home/%s/.ssh/authorized_keys
chown %s:%s /home/%s/.ssh/authorized_keys
if ! grep -q '%s' /etc/ssh/sshd_config; then
cat >> /etc/ssh/sshd_config <<'CCDBLOCK'

%s
CCDBLOCK
fi
sshd -t
echo MATCH_BLOCK_OK
`, cfg.TunnelUser, cfg.TunnelUser, cfg.TunnelUser,
		cfg.TunnelUser, cfg.TunnelUser, cfg.TunnelUser,
		cfg.TunnelUser, cfg.TunnelUser, cfg.TunnelUser, cfg.TunnelUser, cfg.TunnelUser,
		setupMarker, matchBlockText(cfg))
	out, err := sshScript(cfg, script)
	fmt.Println(strings.TrimSpace(out))
	if err != nil || !strings.Contains(out, "MATCH_BLOCK_OK") {
		fmt.Println("[!] 服务器初始化未完成——请检查上方输出；可重试或采用手动方案。")
		return
	}
	if out2, err := sshRun(cfg, "sudo -n systemctl reload ssh"); err != nil {
		fmt.Println("[!] reload ssh 失败：" + strings.TrimSpace(out2))
		return
	}
	fmt.Println("[+] reload 完成。核对 ccd-tunnel 连接的生效配置：")
	ver, err := sshRun(cfg, fmt.Sprintf("sudo -n sshd -T -C user=%s,host=localhost,addr=127.0.0.1 | grep -Ei 'allowtcpforwarding|permitopen|permitlisten|maxsessions|permittty|passwordauthentication|authenticationmethods|allowagentforwarding|x11forwarding|permittunnel|allowstreamlocal'", cfg.TunnelUser))
	fmt.Println(strings.TrimRight(ver, "\n"))
	if err != nil {
		fmt.Println("[i] sshd -T -C 核对失败（不阻断；可用手动命令复核）。")
	}
	fmt.Printf("[+] 隧道账户就绪。现在可以用 2) 添加设备授权。\n")
}

func matchBlockText(cfg *adminConfig) string {
	return fmt.Sprintf(`# %s
Match User %s
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:%s
    PermitListen none
    AllowStreamLocalForwarding no
    MaxSessions 0
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
    PermitTunnel no
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PubkeyAuthentication yes
    AuthenticationMethods publickey`, setupMarker, cfg.TunnelUser, cfg.TunnelPort)
}

// ---------- config / helpers ----------

func adminConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		fail("no home directory: %v", err)
	}
	return filepath.Join(home, ".ccd", "admin.json")
}

func loadAdminConfig() *adminConfig {
	data, err := os.ReadFile(adminConfigPath())
	if err != nil {
		return nil
	}
	var cfg adminConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		fail("admin config unreadable (%s): %v — fix or delete it", adminConfigPath(), err)
	}
	if cfg.EnrollUser == "" {
		cfg.EnrollUser = preEnrollUser
	}
	return &cfg
}

func saveAdminConfig(cfg *adminConfig) error {
	data, _ := json.MarshalIndent(cfg, "", "  ")
	p := adminConfigPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o600)
}

func adminWizard() *adminConfig {

	fmt.Println("=== CCD-Admin 首次配置（只记录路径与公开地址，不含任何私钥内容） ===")
	cfg := adminConfig{SSHHost: preHost, SSHPort: preSSHPort, SSHUser: preSSHUser, TunnelUser: preTunnelUser, TunnelPort: preTunnelPort}
	ask := func(prompt, def string) string {
		fmt.Printf("%s [%s]: ", prompt, def)
		line, _ := stdin.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}
	cfg.SSHHost = ask("管理 SSH 主机", cfg.SSHHost)
	cfg.SSHPort = ask("管理 SSH 端口", cfg.SSHPort)
	cfg.SSHUser = ask("管理 SSH 用户（sudo 可用）", cfg.SSHUser)
	defKey := filepath.Join(homeDir(), ".ssh", "id_ed25519")
	if runtime.GOOS == "windows" {
		defKey = filepath.Join(os.Getenv("USERPROFILE"), ".ssh", "id_ed25519")
	}
	fmt.Printf("管理私钥路径（仅存路径）[%s]: ", defKey)
	line, _ := stdin.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		line = defKey
	}
	cfg.SSHKey = line
	if _, err := os.Stat(cfg.SSHKey); errors.Is(err, os.ErrNotExist) {
		fail("管理私钥不存在: %s", cfg.SSHKey)
	}
	cfg.TunnelUser = ask("隧道账户", cfg.TunnelUser)
	cfg.TunnelPort = ask("隧道端口", cfg.TunnelPort)
	if strings.TrimSpace(cfg.SSHHost) == "" || strings.TrimSpace(cfg.SSHUser) == "" {
		fail("管理 SSH 主机与用户不能为空（本程序不再内置任何部署地址）")
	}
	return &cfg
}

func homeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		fail("no home directory: %v", err)
	}
	return h
}

func confirm(prompt string, def bool) bool {

	suffix := "[y/N]"
	if def {
		suffix = "[Y/n]"
	}
	fmt.Printf("%s %s: ", prompt, suffix)
	line, _ := stdin.ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	if line == "" {
		return def
	}
	return strings.HasPrefix(line, "y")
}

func fail(format string, a ...interface{}) {
	fmt.Printf("[!] "+format+"\n", a...)
	os.Exit(1)
}
