package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"ccdlauncher/internal/activation"
)

// Activation codes: the administrator issues a short, single-use, time-limited
// code here; a new device types it into its launcher and registers its own
// key on the server. Nothing in this file needs the administrator's computer
// to be online while a device registers: the server does that by itself.
//
// Server state lives in three places, all owned by root: the enrollment
// account's authorized_keys (one line per outstanding code), the enrollment
// helper, and a sudoers line that allows exactly that helper. The tunnel
// account and its authorized_keys are only ever read here; device lines are
// added by the helper under the lock addDevice and revokeDevice use.

const (
	enrollEnablePhrase   = "ENABLE"
	enrollRollbackPhrase = "ROLLBACK"
)

// enrollRequired lists the effective sshd settings the enrollment account must
// end up with; enableEnrollment refuses to report success without them.
var enrollRequired = map[string]string{
	"permittty":                    "no",
	"allowtcpforwarding":           "no",
	"disableforwarding":            "yes",
	"passwordauthentication":       "no",
	"kbdinteractiveauthentication": "no",
	"pubkeyauthentication":         "yes",
	"permittunnel":                 "no",
	"x11forwarding":                "no",
	"allowagentforwarding":         "no",
	"maxsessions":                  "1",
}

var enrollFunc = activation.Enroll

type enrollState struct {
	enabled bool
	detail  string
}

func enrollStatus(cfg *adminConfig) (enrollState, error) {
	p := defaultEnrollParams(cfg)
	script, err := p.statusScript()
	if err != nil {
		return enrollState{}, err
	}
	out, err := sshScript(cfg, script)
	out = strings.TrimSpace(out)
	if err != nil {
		return enrollState{}, fmt.Errorf("cannot read the enrollment state: %s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "CCD_ENROLL_ENABLED ") {
			return enrollState{enabled: true, detail: strings.TrimSpace(strings.TrimPrefix(line, "CCD_ENROLL_ENABLED"))}, nil
		}
		if strings.HasPrefix(line, "CCD_ENROLL_DISABLED ") {
			return enrollState{enabled: false, detail: strings.TrimSpace(strings.TrimPrefix(line, "CCD_ENROLL_DISABLED"))}, nil
		}
	}
	return enrollState{}, errors.New("the server did not report the enrollment state")
}

func requireEnrollment(cfg *adminConfig) (enrollParams, bool) {
	p := defaultEnrollParams(cfg)
	st, err := enrollStatus(cfg)
	if err != nil {
		fmt.Println("[!] " + err.Error())
		return p, false
	}
	if !st.enabled {
		fmt.Printf("[!] 服务器尚未启用激活码自助注册（%s）。先执行 8)，再签发。\n", st.detail)
		return p, false
	}
	return p, true
}

// ---------- 5) issue ----------

func askLine(prompt, def string) string {
	if def != "" {
		fmt.Printf("%s [%s]: ", prompt, def)
	} else {
		fmt.Printf("%s: ", prompt)
	}
	line, _ := stdin.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}

func issueCode(cfg *adminConfig) {
	p, ok := requireEnrollment(cfg)
	if !ok {
		return
	}
	fmt.Println("有效期（只限制新设备注册；设备激活后长期有效，直到在 3) 中撤销）：")
	fmt.Println("  1) 1 小时   2) 24 小时   3) 7 天   4) 永久")
	var ttl time.Duration
	switch strings.TrimSpace(askLine("选择", "2")) {
	case "1":
		ttl = time.Hour
	case "2":
		ttl = 24 * time.Hour
	case "3":
		ttl = 7 * 24 * time.Hour
	case "4":
		ttl = 0
	default:
		fmt.Println("[i] 无效选择，取消。")
		return
	}
	remark := sanitizeComment(askLine("备注（例如设备名，可留空）", ""))
	remark = strings.TrimLeft(remark, "-.")
	if !activation.ValidRemark(remark) {
		fmt.Println("[!] 备注只能包含字母、数字和 . _ @ -（最多 64 个字符）")
		return
	}
	code, err := activation.GenerateCode()
	if err != nil {
		fmt.Println("[!] " + err.Error())
		return
	}
	now := time.Now().UTC()
	spec := activation.CodeSpec{ID: activation.CodeID(code), Issued: now, Remark: remark}
	if ttl > 0 {
		spec.Expires = now.Add(ttl)
	}
	line, err := activation.CodeLine(activation.DeriveKey(code).Public().(ed25519.PublicKey), spec, p.Helper)
	if err != nil {
		fmt.Println("[!] " + err.Error())
		return
	}
	script, err := p.issueScript(line)
	if err != nil {
		fmt.Println("[!] " + err.Error())
		return
	}
	if !confirm(fmt.Sprintf("签发一个 %s 的激活码并写入服务器 %s？", ttlLabel(ttl, spec.Expires), cfg.SSHHost), true) {
		fmt.Println("[i] 已取消。")
		return
	}
	out, err := sshScript(cfg, script)
	switch {
	case err == nil && strings.Contains(out, "CCD_CODE_ISSUED"):
	case err == nil && strings.Contains(out, "CCD_CODE_EXISTS"):
		fmt.Println("[!] 同一激活码已存在于服务器（不应发生），未重复写入。")
		return
	case strings.Contains(out, "CCD_ENROLL_NOT_ENABLED"):
		fmt.Println("[!] 服务器尚未启用激活码自助注册：先执行 8)。")
		return
	default:
		fmt.Println("[!] 写入激活码失败：" + strings.TrimSpace(out))
		keys := p.EnrollHome + "/.ssh/authorized_keys"
		fmt.Println("    手动方案：在服务器上以 root 执行下面两行（前提是已启用自助注册）：")
		if spec.Expires.IsZero() {
			fmt.Printf("      echo '%s' >> %s\n", line, keys)
		} else {
			// The line is a template: the expiry time is rendered in the
			// server's time zone, exactly as the issue script does.
			fmt.Printf("      echo '%s' | sed \"s/@EXPIRY@/$(date -d @%d +%%Y%%m%%d%%H%%M%%S)/\" >> %s\n", line, spec.Expires.Unix(), keys)
		}
		fmt.Printf("      chown root:$(id -gn %s) %s && chmod 640 %s\n", p.EnrollUser, keys, keys)
		return
	}
	fmt.Println()
	fmt.Println("  ┌──────────────────────────────────────────┐")
	fmt.Printf("  │  激活码： %-29s │\n", activation.FormatCode(code))
	fmt.Printf("  │  有效期至： %-27s │\n", expiryLabel(spec.Expires))
	fmt.Printf("  │  编号： %-32s │\n", spec.ID)
	fmt.Println("  └──────────────────────────────────────────┘")
	fmt.Println("    每个激活码只能注册一台设备；新设备打开 CCD.exe，在向导中选择「激活码自助注册」并输入。")
	fmt.Println("    注册时本电脑无需在线。过期或不再需要的激活码可在 7) 中撤销；设备可在 3) 中撤销。")
}

func ttlLabel(ttl time.Duration, expires time.Time) string {
	if ttl == 0 {
		return "永久"
	}
	return fmt.Sprintf("%s，至 %s", ttl, expires.Local().Format("2006-01-02 15:04"))
}

func expiryLabel(expires time.Time) string {
	if expires.IsZero() {
		return "永久"
	}
	return expires.Local().Format("2006-01-02 15:04") + "（本地时间）"
}

// ---------- 6) list ----------

// fetchCodes reads the outstanding codes and the tail of the enrollment log
// in one round trip, so a list and the pick that follows cannot disagree.
func fetchCodes(cfg *adminConfig) ([]activation.CodeInfo, string, error) {
	script, err := defaultEnrollParams(cfg).listScript()
	if err != nil {
		return nil, "", err
	}
	out, err := sshScript(cfg, script)
	if err != nil {
		return nil, "", errors.New(strings.TrimSpace(out))
	}
	codesSection, logSection, _ := strings.Cut(out, "CCD_CODES_END")
	var codes []activation.CodeInfo
	for _, line := range strings.Split(codesSection, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if info, ok := activation.ParseCodeLine(line); ok {
			codes = append(codes, info)
		} else {
			fmt.Println("[!] 无法识别的激活码行：" + strings.TrimSpace(line))
		}
	}
	return codes, strings.TrimSpace(strings.ReplaceAll(logSection, "CCD_LOG_END", "")), nil
}

func listCodes(cfg *adminConfig) {
	codes, log, err := fetchCodes(cfg)
	if err != nil {
		fmt.Println("[!] " + err.Error())
		return
	}
	printCodes(codes, log)
}

func printCodes(codes []activation.CodeInfo, log string) {
	now := time.Now()
	if len(codes) == 0 {
		fmt.Println("[i] 当前没有未使用的激活码（已使用的码在注册时即被移除）。")
	} else {
		fmt.Printf("未使用的激活码 %d 个：\n", len(codes))
		for i, c := range codes {
			state := "有效"
			if c.Expired(now) {
				state = "已过期"
			}
			exp := "永久"
			if !c.Expires.IsZero() {
				exp = c.Expires.Local().Format("2006-01-02 15:04")
			}
			fmt.Printf("  %d) %s  备注 %-20s 签发 %s  过期 %s  [%s]\n", i+1, c.ID, orDash(c.Remark),
				c.Issued.Local().Format("2006-01-02 15:04"), exp, state)
		}
	}
	fmt.Println("最近注册记录（时间 事件 激活码编号 设备名 设备密钥指纹 附加信息）：")
	if log == "" {
		fmt.Println("  （无）")
	} else {
		for _, l := range strings.Split(log, "\n") {
			fmt.Println("  " + l)
		}
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ---------- 7) revoke ----------

func revokeCode(cfg *adminConfig) {
	codes, log, err := fetchCodes(cfg)
	if err != nil {
		fmt.Println("[!] " + err.Error())
		return
	}
	if len(codes) == 0 {
		fmt.Println("[i] 没有可撤销的激活码。")
		return
	}
	printCodes(codes, log)
	fmt.Print("输入要撤销的激活码序号 (回车取消): ")
	line, _ := stdin.ReadString('\n')
	var idx int
	if _, err := fmt.Sscanf(strings.TrimSpace(line), "%d", &idx); err != nil || idx < 1 || idx > len(codes) {
		fmt.Println("[i] 已取消。")
		return
	}
	victim := codes[idx-1]
	if !confirm(fmt.Sprintf("确认撤销激活码 %s（备注 %s）？已用它注册的设备不受影响", victim.ID, orDash(victim.Remark)), false) {
		fmt.Println("[i] 已取消。")
		return
	}
	script, err := defaultEnrollParams(cfg).revokeScript(victim.Raw)
	if err != nil {
		fmt.Println("[!] " + err.Error())
		return
	}
	out, err := sshScript(cfg, script)
	switch {
	case err == nil && strings.Contains(out, "CCD_CODE_REVOKED"):
		fmt.Printf("[+] 激活码 %s 已撤销，不能再用于注册新设备。\n", victim.ID)
	case err == nil && strings.Contains(out, "CCD_CODE_NOT_FOUND"):
		fmt.Println("[!] 该激活码已不在服务器上（可能刚被使用或撤销）。")
	default:
		fmt.Println("[!] 撤销失败：" + strings.TrimSpace(out))
	}
}

// ---------- 8) enable ----------

func enableEnrollment(cfg *adminConfig) {
	p := defaultEnrollParams(cfg)
	if err := validateEnrollParams(p); err != nil {
		fmt.Println("[!] " + err.Error())
		return
	}
	script, sha, err := p.enableScript()
	if err != nil {
		fmt.Println("[!] " + err.Error())
		return
	}
	fmt.Println("即将在服务器创建激活码自助注册组件（新设备凭激活码自行注册，管理电脑无需在线）：")
	fmt.Printf("  1. 新账户 %s（无口令、仅公钥、/bin/sh；只能执行下面的注册脚本）\n", p.EnrollUser)
	fmt.Printf("  2. %s 末尾追加一个 Match 块（仅作用于 %s：禁 TTY、禁全部转发、仅公钥认证、MaxSessions 1）\n", p.SSHDConfig, p.EnrollUser)
	fmt.Printf("  3. %s 写入一行：%s ALL=(root) NOPASSWD: %s *\n", p.SudoersFile, p.EnrollUser, p.Helper)
	fmt.Printf("  4. 安装注册脚本 %s（root:root 0755，SHA256 %s…）\n", p.Helper, sha[:12])
	fmt.Printf("  5. 激活码文件 %s/.ssh/authorized_keys（家目录与 .ssh 为 root 属主；文件 root 属主、仅 %s 的组可读 0640）与注册记录 %s\n", p.EnrollHome, p.EnrollUser, p.Log)
	fmt.Println("  执行前做前置检查并备份 sshd_config；之后 sshd -t → reload → 逐项核对：")
	fmt.Printf("  %s 与管理账户 %s 的 sshd 生效配置、%s 的授权文件必须与启用前逐字节一致，\n", p.TunnelUser, p.MgmtUser, p.TunnelUser)
	fmt.Println("  否则自动恢复备份。现有设备、隧道限制、8787 回环监听、防火墙均不改动。")
	if !confirmTyped("输入 "+enrollEnablePhrase+" 确认在服务器创建上述组件", enrollEnablePhrase) {
		fmt.Println("[i] 已取消，未做任何变更。")
		return
	}
	out, err := sshScript(cfg, script)
	reportEnable(cfg, p, out, err)
}

func reportEnable(cfg *adminConfig, p enrollParams, out string, err error) {
	switch {
	case strings.Contains(out, "CCD_ENROLL_OK") && err == nil:
		printNotes(out)
		bad := verifyEnrollEff(out)
		if len(bad) > 0 {
			fmt.Println("[!] 组件已安装，但注册账户的 sshd 生效配置与预期不符：")
			for _, b := range bad {
				fmt.Println("    " + b)
			}
			fmt.Println("    请执行 9) 回滚后把上述输出发给维护者排查。")
			return
		}
		fmt.Printf("[+] 激活码自助注册已启用：%s 只能经 sudo 运行 %s，无 Shell、无 SFTP/SCP、无任何端口转发。\n", p.EnrollUser, p.Helper)
		fmt.Println("[+] 已核对：现有设备的认证路径（账户、Match 块、授权文件）与启用前一致。")
		if confirm("立即自检？（签发测试码→注册一次性密钥→确认受限行→过期码被拒→清除测试行）", true) {
			selfTest(cfg, p)
		}
	case strings.Contains(out, "CCD_ENROLL_SSHD_RESTORED"):
		fmt.Println("[!] 启用未完成，sshd_config 已恢复为启用前的内容并已重新加载：" + failureReason(out))
	case strings.Contains(out, "CCD_ENROLL_FAILED"):
		fmt.Println("[!] 启用未完成（尚未改动 sshd_config）：" + failureReason(out))
		fmt.Println("    手动方案见 docs/激活码自助注册.md。")
	default:
		fmt.Println("[!] 启用结果未知：" + strings.TrimSpace(out))
		fmt.Println("    重新执行 8) 是幂等的；它会报告各组件的实际状态。")
	}
}

func failureReason(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "CCD_ENROLL_FAILED ") {
			return strings.TrimPrefix(line, "CCD_ENROLL_FAILED ")
		}
	}
	return "见上方输出"
}

func printNotes(out string) {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "CCD_ENROLL_NOTE ") {
			fmt.Println("[i] " + strings.TrimPrefix(line, "CCD_ENROLL_NOTE "))
		}
	}
}

// verifyEnrollEff reads the effective-configuration lines the enable script
// printed for the enrollment account and returns every mismatch.
func verifyEnrollEff(out string) []string {
	have := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 {
			have[f[0]] = f[1]
		}
	}
	var bad []string
	for k, want := range enrollRequired {
		if have[k] != want {
			bad = append(bad, fmt.Sprintf("%s = %q，应为 %q", k, have[k], want))
		}
	}
	if am, ok := have["authenticationmethods"]; !ok || am != "publickey" {
		bad = append(bad, fmt.Sprintf("authenticationmethods = %q，应为 \"publickey\"", am))
	}
	return bad
}

// ---------- 9) rollback ----------

func rollbackEnrollment(cfg *adminConfig) {
	p := defaultEnrollParams(cfg)
	script, err := p.rollbackScript()
	if err != nil {
		fmt.Println("[!] " + err.Error())
		return
	}
	fmt.Println("即将从服务器移除激活码自助注册组件（只删除 8) 新增的内容）：")
	fmt.Printf("  1. %s 末尾的 %s Match 块 → sshd -t → reload（失败则恢复）\n", p.SSHDConfig, p.EnrollUser)
	fmt.Printf("  2. %s、%s、注册记录\n", p.SudoersFile, p.Helper)
	fmt.Printf("  3. 账户 %s 及其家目录\n", p.EnrollUser)
	fmt.Printf("  不会触碰 %s 的 authorized_keys：所有已授权设备（包括启用后新注册的）全部保留。\n", p.TunnelUser)
	if !confirmTyped("输入 "+enrollRollbackPhrase+" 确认移除上述组件", enrollRollbackPhrase) {
		fmt.Println("[i] 已取消，未做任何变更。")
		return
	}
	out, err := sshScript(cfg, script)
	switch {
	case err == nil && strings.Contains(out, "CCD_ENROLL_ROLLBACK_OK"):
		fmt.Println("[+] 激活码自助注册组件已移除；已授权设备全部保留，认证路径与回滚前一致。")
	case strings.Contains(out, "CCD_ENROLL_ROLLBACK_FAILED"):
		fmt.Println("[!] 回滚未完成：" + strings.TrimPrefix(pick(out, "CCD_ENROLL_ROLLBACK_FAILED "), "CCD_ENROLL_ROLLBACK_FAILED "))
		fmt.Println("    重新执行 9) 是幂等的；已授权设备不受影响。")
	default:
		fmt.Println("[!] 回滚结果未知：" + strings.TrimSpace(out))
	}
}

func pick(out, prefix string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	return ""
}

func confirmTyped(prompt, phrase string) bool {
	fmt.Printf("%s [%s]: ", prompt, phrase)
	line, _ := stdin.ReadString('\n')
	return strings.TrimSpace(line) == phrase
}

// ---------- self-test ----------

type enrollTest struct {
	name   string
	ok     bool
	detail string
}

// selfTest proves the whole chain on the real server with throwaway material:
// a short-lived code enrolls a throwaway key, the same code is refused a
// second time, an expired code is refused, the enrolled line carries the
// tunnel restrictions, and the test lines are removed again.
func selfTest(cfg *adminConfig, p enrollParams) {
	var results []enrollTest
	pass := func(name string) { results = append(results, enrollTest{name: name, ok: true}) }
	fail := func(name, format string, a ...interface{}) {
		results = append(results, enrollTest{name: name, ok: false, detail: fmt.Sprintf(format, a...)})
	}
	defer func() {
		failed := 0
		fmt.Println()
		for _, r := range results {
			mark := "PASS"
			if !r.ok {
				mark = "FAIL"
				failed++
			}
			fmt.Printf("  %-4s %s", mark, r.name)
			if r.detail != "" {
				fmt.Printf("（%s）", r.detail)
			}
			fmt.Println()
		}
		if failed == 0 {
			fmt.Printf("[+] 自检 PASS（%d/%d）。\n", len(results), len(results))
		} else {
			fmt.Printf("[!] 自检 FAIL：%d 项未通过。请在修复前不要签发激活码；可执行 9) 回滚。\n", failed)
		}
	}()

	devPubKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fail("生成一次性测试密钥", "%v", err)
		return
	}
	devPub := activation.PublicKeyLine(devPubKey, "ccd-selftest")
	devBlob, _ := activation.DeviceKeyBlob(devPub)
	target := activation.Target{SSHBinary: findSSH(), Host: cfg.SSHHost, Port: cfg.SSHPort, User: p.EnrollUser}

	// issue writes one test code and returns it with its server line.
	issue := func(ttl time.Duration) (string, string, error) {
		code, err := activation.GenerateCode()
		if err != nil {
			return "", "", err
		}
		spec := activation.CodeSpec{ID: activation.CodeID(code), Issued: time.Now().UTC(), Expires: time.Now().UTC().Add(ttl), Remark: "selftest"}
		line, err := activation.CodeLine(activation.DeriveKey(code).Public().(ed25519.PublicKey), spec, p.Helper)
		if err != nil {
			return "", "", err
		}
		script, err := p.issueScript(line)
		if err != nil {
			return "", "", err
		}
		out, err := sshScript(cfg, script)
		if err != nil || !strings.Contains(out, "CCD_CODE_ISSUED") {
			return "", "", fmt.Errorf("cannot issue the test code: %s", strings.TrimSpace(out))
		}
		return code, line, nil
	}
	// remove drops a test code line; a consumed or missing line is fine.
	remove := func(line string) {
		script, err := p.revokeScript(line)
		if err != nil {
			return
		}
		_, _ = sshScript(cfg, script)
	}

	// 1. a valid code enrolls the throwaway key
	code, line, err := issue(10 * time.Minute)
	if err != nil {
		fail("签发测试码", "%v", err)
		return
	}
	defer remove(line)
	res, err := enrollFunc(target, code, devPub, "ccd-selftest")
	if err != nil || res.AlreadyAuthorized {
		fail("有效码注册一次性密钥", "%v", err)
	} else {
		pass("有效码注册一次性密钥")
	}

	// 2. the same code cannot register anything else
	_, err = enrollFunc(target, code, devPub, "ccd-selftest-b")
	if errors.Is(err, activation.ErrCodeRejected) {
		pass("同一码再次注册被拒")
	} else {
		fail("同一码再次注册被拒", "%v", err)
	}

	// 3. OpenSSH refuses an expired code before the helper runs
	expCode, expLine, err := issue(-time.Minute)
	if err != nil {
		fail("签发过期测试码", "%v", err)
		return
	}
	defer remove(expLine)
	_, err = enrollFunc(target, expCode, devPub, "ccd-selftest-c")
	if errors.Is(err, activation.ErrCodeRejected) {
		pass("过期码被拒")
	} else {
		fail("过期码被拒", "%v", err)
	}

	// 4. the enrolled line is restricted, and it is removed again
	keys, err := fetchKeys(cfg)
	found := false
	if err == nil {
		for _, k := range keys {
			if k.Blob == devBlob && strings.HasPrefix(k.Raw, restrictedPrefix(cfg.TunnelPort)) && k.Comment == "ccd-selftest" {
				found = true
			}
		}
	}
	if found {
		pass("注册行带隧道限制")
	} else if err != nil {
		fail("注册行带隧道限制", "无法读取隧道账户授权文件：%v", err)
	} else {
		fail("注册行带隧道限制", "注册行缺失或不带 restrict/permitopen 限制")
	}
	if found {
		if err := removeAuthorizedKey(cfg, devBlob); err != nil {
			fail("清除测试行", "%v", err)
			return
		}
		keys, err = fetchKeys(cfg)
		gone := err == nil
		for _, k := range keys {
			if k.Blob == devBlob {
				gone = false
			}
		}
		if gone {
			pass("清除测试行")
		} else {
			fail("清除测试行", "err=%v", err)
		}
	}
}
