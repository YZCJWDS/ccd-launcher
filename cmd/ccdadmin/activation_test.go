package main

import (
	"bufio"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"ccdlauncher/internal/activation"
)

// fakeServer stands in for the management SSH session: it records every
// script and answers by what the script asks for.
type fakeServer struct {
	scripts  []string
	codes    string // enrollment account's authorized_keys
	devices  string // tunnel account's authorized_keys
	reply    string // when set, returned for the enable/rollback script
	disabled bool   // when set, reports enrollment as not enabled
}

var reEmbeddedLine = regexp.MustCompile(`'(restrict,[^\n']+)'`)

func (f *fakeServer) script(_ *adminConfig, s string) (string, error) {
	f.scripts = append(f.scripts, s)
	switch {
	case f.reply != "" && (strings.Contains(s, "CCD_ENROLL_OK") || strings.Contains(s, "CCD_ENROLL_ROLLBACK_OK")):
		return f.reply, nil
	case strings.Contains(s, "CCD_ENROLL_ENABLED"):
		if f.disabled {
			return "CCD_ENROLL_DISABLED helper=no match=no keys=no sudo=no user=no\n", nil
		}
		return "CCD_ENROLL_ENABLED helper=yes match=yes keys=yes sudo=yes user=yes\n", nil
	case strings.Contains(s, "CCD_CODE_ISSUED"):
		if m := reEmbeddedLine.FindStringSubmatch(s); m != nil {
			// The real script renders the expiry in the server's time zone.
			f.codes += strings.ReplaceAll(m[1], activation.ExpiryPlaceholder, "20300101000000") + "\n"
		}
		return "CCD_CODE_ISSUED\n", nil
	case strings.Contains(s, "CCD_CODE_REVOKED"):
		if m := regexp.MustCompile(`ID='([0-9a-f]{16})'`).FindStringSubmatch(s); m != nil {
			f.codes = removeLineWith(f.codes, " ccd-code-"+m[1]+" ")
		}
		return "CCD_CODE_REVOKED\n", nil
	case strings.Contains(s, "CCD_CODES_END"):
		return f.codes + "CCD_CODES_END\n2026-12-20T09:00:00Z enrolled 0123456789abcdef lab-pc " + strings.Repeat("ab", 32) + " -\nCCD_LOG_END\n", nil
	case strings.Contains(s, "echo REVOKED"):
		if m := regexp.MustCompile(`grep -vF '([A-Za-z0-9+/]{68})'`).FindStringSubmatch(s); m != nil {
			f.devices = removeLineWith(f.devices, m[1])
		}
		return "REVOKED\n", nil
	}
	return "", errors.New("unexpected script:\n" + s)
}

func (f *fakeServer) run(_ *adminConfig, remote string) (string, error) {
	if strings.Contains(remote, "cat ") {
		return f.devices, nil
	}
	return "", errors.New("unexpected command")
}

func removeLineWith(text, needle string) string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if !strings.Contains(l, needle) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

func testAdminConfig() *adminConfig {
	return &adminConfig{SSHHost: "203.0.113.10", SSHPort: "22", SSHUser: "ubuntu", SSHKey: "k", TunnelUser: "ccd-tunnel", TunnelPort: "8787", EnrollUser: "ccd-enroll"}
}

func withStdin(t *testing.T, input string) {
	t.Helper()
	old := stdin
	stdin = bufio.NewReader(strings.NewReader(input))
	t.Cleanup(func() { stdin = old })
}

// stdoutTap redirects os.Stdout for the rest of the test and reads it back
// on demand: fmt.Println writes are unbuffered, so text() sees them at once.
type stdoutTap struct {
	old *os.File
	f   *os.File
}

func (s *stdoutTap) text() string {
	data, _ := os.ReadFile(s.f.Name())
	return string(data)
}

func captureStdout(t *testing.T) *stdoutTap {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	tap := &stdoutTap{old: os.Stdout, f: f}
	os.Stdout = f
	t.Cleanup(func() {
		os.Stdout = tap.old
		f.Close()
	})
	return tap
}

func withServer(t *testing.T, f *fakeServer) {
	t.Helper()
	oldScript, oldRun := sshScript, sshRun
	sshScript, sshRun = f.script, f.run
	t.Cleanup(func() { sshScript, sshRun = oldScript, oldRun })
}

// testCodeLine builds a code line the way the server stores it after issueCode
// ran; ttl 0 is permanent.
func testCodeLine(t *testing.T, helper string, ttl time.Duration) (string, string) {
	t.Helper()
	code, err := activation.GenerateCode()
	if err != nil {
		t.Fatal(err)
	}
	spec := activation.CodeSpec{ID: activation.CodeID(code), Issued: time.Now().UTC(), Remark: "lab"}
	if ttl != 0 {
		spec.Expires = time.Now().UTC().Add(ttl)
	}
	line, err := activation.CodeLine(activation.DeriveKey(code).Public().(ed25519.PublicKey), spec, helper)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Expires.IsZero() {
		return code, line
	}
	line, err = activation.FillExpiry(line, "20300101000000")
	if err != nil {
		t.Fatal(err)
	}
	return code, line
}

func lineID(line string) string {
	info, _ := activation.ParseCodeLine(line)
	return info.ID
}

func TestDefaultEnrollParamsAndValidation(t *testing.T) {
	p := defaultEnrollParams(testAdminConfig())
	if p.EnrollUser != "ccd-enroll" || p.EnrollHome != "/home/ccd-enroll" || p.Helper != preHelperPath ||
		p.SudoersFile != "/etc/sudoers.d/ccd-enroll" || p.MgmtUser != "ubuntu" || p.Lock != "/run/ccd-ak.lock" {
		t.Fatalf("unexpected defaults: %+v", p)
	}
	if err := validateEnrollParams(p); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
	// An older admin.json without enroll_user gets the default.
	cfg := testAdminConfig()
	cfg.EnrollUser = ""
	if p := defaultEnrollParams(cfg); p.EnrollUser != preEnrollUser || p.EnrollHome != "/home/"+preEnrollUser || p.SudoersFile != preSudoersDir+"/"+preEnrollUser {
		t.Fatalf("missing enroll_user must fall back to the default: %+v", p)
	}
	for name, mut := range map[string]func(*enrollParams){
		"enroll equals tunnel":       func(p *enrollParams) { p.EnrollUser = p.TunnelUser },
		"enroll equals management":   func(p *enrollParams) { p.EnrollUser = p.MgmtUser },
		"user with shell characters": func(p *enrollParams) { p.EnrollUser = "enroll';x" },
		"path with quote":            func(p *enrollParams) { p.TunnelHome = "/home/it's" },
		"path with space":            func(p *enrollParams) { p.Helper = "/usr/local/bin/ccd enroll" },
		"relative path":              func(p *enrollParams) { p.Lock = "run/lock" },
		"root as path":               func(p *enrollParams) { p.Log = "/" },
		"reload with substitution":   func(p *enrollParams) { p.SSHDReload = "kill -HUP $(cat x)" },
		"reload with semicolon":      func(p *enrollParams) { p.SSHDReload = "true; rm -rf /" },
		"bad port":                   func(p *enrollParams) { p.TunnelPort = "87a7" },
	} {
		p := defaultEnrollParams(testAdminConfig())
		mut(&p)
		if err := validateEnrollParams(p); err == nil {
			t.Fatalf("%s was accepted", name)
		}
		if _, _, err := p.enableScript(); err == nil {
			t.Fatalf("%s: enable script was rendered", name)
		}
		if _, err := p.rollbackScript(); err == nil {
			t.Fatalf("%s: rollback script was rendered", name)
		}
	}
}

func TestPrologueQuotesValuesOnce(t *testing.T) {
	pro := defaultEnrollParams(testAdminConfig()).prologue()
	for _, want := range []string{
		"TUNNEL_USER='ccd-tunnel'\n", "TUNNEL_HOME='/home/ccd-tunnel'\n", "TUNNEL_PORT='8787'\n",
		"ENROLL_USER='ccd-enroll'\n", "MGMT_USER='ubuntu'\n", "SSHD_RELOAD='systemctl reload ssh'\n",
		"HELPER='/usr/local/bin/ccd-enroll'\n", "LOCK='/run/ccd-ak.lock'\n", "LOG='/var/lib/ccd/enroll.log'\n",
	} {
		if !strings.Contains(pro, want) {
			t.Fatalf("prologue lacks %q:\n%s", want, pro)
		}
	}
}

func TestCheckCodeLine(t *testing.T) {
	p := defaultEnrollParams(testAdminConfig())
	_, good := testCodeLine(t, p.Helper, time.Hour)
	if err := p.checkCodeLine(good); err != nil {
		t.Fatalf("valid line refused: %v", err)
	}
	for name, bad := range map[string]string{
		"other helper":           strings.Replace(good, p.Helper, "/tmp/evil", 1),
		"with quote":             good + ` x'`,
		"with newline in remark": strings.Replace(good, " lab", " a\nb", 1),
		"with newline":           good + "\nrm -rf /",
		"unrestricted":           strings.Replace(good, "restrict,", "", 1),
		"not a line":             "ccd-enroll ALL=(ALL) NOPASSWD: ALL",
	} {
		if err := p.checkCodeLine(bad); err == nil {
			t.Fatalf("%s was accepted: %s", name, bad)
		}
		if _, err := p.issueScript(bad); err == nil {
			t.Fatalf("%s: issue script rendered", name)
		}
		if _, err := p.revokeScript(bad); err == nil {
			t.Fatalf("%s: revoke script rendered", name)
		}
	}
	issue, err := p.issueScript(good)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(issue, "line='"+good+"'") || !strings.Contains(issue, `grep -qxF -- "$line" "$C"`) || !strings.Contains(issue, "flock -w 30 9") {
		t.Fatalf("issue script does not carry the line verbatim and compare it under the lock:\n%s", issue)
	}
	if regexp.MustCompile(`[^>]> "\$C"`).MatchString(issue) || strings.Contains(issue, `> "$C.tmp"`) {
		t.Fatal("issue script must append, never rewrite the code file")
	}
	// A stored line is revoked by its id, never by a pattern of its own text.
	revoke, err := p.revokeScript(good)
	if err != nil {
		t.Fatal(err)
	}
	id := lineID(good)
	for _, want := range []string{"ID='" + id + "'", `grep -qF -- " ccd-code-$ID " "$C"`, `grep -vF -- " ccd-code-$ID " "$C" > "$tmp"`} {
		if !strings.Contains(revoke, want) {
			t.Fatalf("revoke script lacks %q:\n%s", want, revoke)
		}
	}
	// The issue script is handed the template; the server renders the expiry.
	tmpl, err := activation.CodeLine(activation.DeriveKey("7f3k9q2mx4wd8hcp").Public().(ed25519.PublicKey),
		activation.CodeSpec{ID: activation.CodeID("7f3k9q2mx4wd8hcp"), Issued: time.Unix(1795827600, 0).UTC(), Expires: time.Unix(1795831200, 0).UTC()},
		p.Helper)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.checkCodeLine(tmpl); err != nil {
		t.Fatalf("code line template refused: %v", err)
	}
	issue, _ = p.issueScript(tmpl)
	for _, want := range []string{`line='` + tmpl + `'`, `date -d "@${BASH_REMATCH[1]}" +%Y%m%d%H%M%S`, `line="${line//@EXPIRY@/$exp}"`} {
		if !strings.Contains(issue, want) {
			t.Fatalf("issue script does not render the expiry on the server, lacks %q:\n%s", want, issue)
		}
	}
	for name, bad := range map[string]string{
		"expiry but never": strings.Replace(good, " exp="+strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)+" ", " exp=never ", 1),
		"never but expiry": strings.Replace(good, `expiry-time="20300101000000",`, "", 1),
		"zulu marker":      strings.Replace(good, `expiry-time="20300101000000",`, `expiry-time="20300101000000Z",`, 1),
		"template differs": strings.Replace(tmpl, " ccd-code-"+activation.CodeID("7f3k9q2mx4wd8hcp")+" ", " ccd-code-0000000000000000 ", 1),
	} {
		if err := p.checkCodeLine(bad); err == nil {
			t.Fatalf("%s was accepted: %s", name, bad)
		}
	}
}

// The compatibility guarantee, checked on the text: nothing but the helper
// may write the tunnel account's authorized_keys, and the helper only appends
// restricted device lines.
func TestOnlyTheHelperWritesTunnelKeys(t *testing.T) {
	p := defaultEnrollParams(testAdminConfig())
	_, line := testCodeLine(t, p.Helper, time.Hour)
	enable, _, err := p.enableScript()
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := p.rollbackScript()
	if err != nil {
		t.Fatal(err)
	}
	status, _ := p.statusScript()
	issue, _ := p.issueScript(line)
	revoke, _ := p.revokeScript(line)
	list, _ := p.listScript()
	for name, s := range map[string]string{"enable": enable, "rollback": rollback, "status": status, "issue": issue, "revoke": revoke, "list": list} {
		for _, l := range strings.Split(s, "\n") {
			if !strings.Contains(l, `"$TUNNEL_KEYS"`) {
				continue
			}
			tr := strings.TrimSpace(l)
			// reading is the digest of the file or an existence test
			read := strings.Contains(tr, `sha256sum "$TUNNEL_KEYS"`) || strings.HasPrefix(tr, `[ -f "$TUNNEL_KEYS" ]`)
			if !read {
				t.Fatalf("%s script touches the tunnel account's authorized_keys beyond reading it: %s", name, l)
			}
		}
	}
	helper := p.helperScript()
	appends := 0
	for _, l := range strings.Split(helper, "\n") {
		if strings.Contains(l, `"$F"`) {
			tr := strings.TrimSpace(l)
			switch {
			case strings.HasPrefix(tr, `[ -f "$F" ]`), strings.HasPrefix(tr, `sum0="$(sha256sum "$F"`), strings.HasPrefix(tr, `size0="$(wc -c < "$F")"`),
				strings.HasPrefix(tr, `chown "$TUNNEL_USER:$TUNNEL_USER" "$F"`), strings.HasPrefix(tr, `chmod 600 "$F"`),
				strings.HasPrefix(tr, `if grep -qF -- "$blob" "$F"`), strings.HasPrefix(tr, `truncate -s "$size0" "$F"`),
				strings.HasPrefix(tr, `if [ "$(sha256sum "$F" | cut -d' ' -f1)" = "$sum0" ]`):
			case strings.Contains(tr, `>> "$F" && chown "$TUNNEL_USER:$TUNNEL_USER" "$F" && chmod 600 "$F" && grep -qxF -- "$devline" "$F"`):
				appends++
			default:
				t.Fatalf("the helper uses the tunnel keys in an unexpected way: %s", l)
			}
		}
	}
	if appends != 1 {
		t.Fatalf("the helper must append devline exactly once, found %d", appends)
	}
	if !strings.Contains(helper, `devline="restrict,port-forwarding,permitopen=\"127.0.0.1:$TUNNEL_PORT\",command=\"/bin/false\" ssh-ed25519 $blob $name"`) {
		t.Fatal("the device line must carry the tunnel restrictions")
	}
	// Consume first, grant second, restore on failure.
	lock := strings.Index(helper, "flock -w 30 9")
	reread := strings.Index(helper, "Re-read the code under the lock")
	consume := strings.Index(helper, `mv -f "$tmp" "$C"`)
	grant := strings.Index(helper, `printf '%s\n' "$devline" >> "$F"`)
	restore := strings.Index(helper, `printf '%s\n' "$code_line" >> "$C"`)
	if !(lock >= 0 && lock < reread && reread < consume && consume < grant && grant < restore) {
		t.Fatalf("helper order wrong: lock=%d reread=%d consume=%d grant=%d restore=%d", lock, reread, consume, grant, restore)
	}
	// Anything after the single request line is refused, including a fragment
	// that does not end with a newline (read stores it but returns 1).
	if !strings.Contains(helper, `[ -n "$extra" ] && fail extra-input`) || !strings.Contains(helper, "[ $? -eq 0 ] || fail no-input") {
		t.Fatal("the helper must refuse incomplete or surplus input")
	}
	for _, want := range []string{`[ -n "$code_line" ] || fail code-used`, `|| fail code-expired`, `grep -qxF -- "$code_line" "$C" && fail consume-failed`, `fail write-failed-norestore`,
		// sshd reads the code file as the enrollment account: root-owned,
		// readable by the account's group, writable by nobody else.
		`chown "root:$(id -gn "$ENROLL_USER")" "$tmp" && chmod 640 "$tmp"`} {
		if !strings.Contains(helper, want) {
			t.Fatalf("helper lacks %q", want)
		}
	}
}

func TestEnableScriptGuards(t *testing.T) {
	p := defaultEnrollParams(testAdminConfig())
	enable, sha, err := p.enableScript()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`cp -a "$SSHD_CONFIG" "$BACKUP" || die backup`,
		`"$SSHD_BIN" -t -f "$SSHD_CONFIG" || die sshd-syntax` + "\n" + `$SSHD_RELOAD || die sshd-reload`,
		`cat "$BACKUP" > "$SSHD_CONFIG"`,
		`cmp -s "$WORK/tunnel.before" "$WORK/tunnel.after" || die tunnel-sshd-changed`,
		`cmp -s "$WORK/mgmt.before" "$WORK/mgmt.after" || die mgmt-sshd-changed`,
		"Match User $ENROLL_USER\n    AllowTcpForwarding no\n    AllowStreamLocalForwarding no\n    PermitOpen none\n    PermitListen none\n    PermitTTY no\n    X11Forwarding no\n    AllowAgentForwarding no\n    PermitTunnel no\n    DisableForwarding yes\n    MaxSessions 1\n    PasswordAuthentication no\n    KbdInteractiveAuthentication no\n    PubkeyAuthentication yes\n    AuthenticationMethods publickey",
		`printf '%s ALL=(root) NOPASSWD: %s *\n' "$ENROLL_USER" "$HELPER"`,
		`visudo -cf "$WORK/sudoers"`,
		`sha256sum -c "$WORK/helper.sha"`,
		// sshd opens authorized_keys as the account itself: the code file must
		// be readable by the account and owned by root, in a root-owned home.
		`install -d -m 755 -o root -g root "$ENROLL_HOME" "$ENROLL_HOME/.ssh"`,
		`chown "root:$ENROLL_GROUP" "$ENROLL_KEYS"`,
		`chmod 640 "$ENROLL_KEYS"`,
		`useradd -d "$ENROLL_HOME" -s /bin/sh "$ENROLL_USER"`,
		// Key-only with or without PAM: an unmatched password, never a locked one.
		`usermod -p '*' "$ENROLL_USER" || die enroll-password`,
		`die enroll-home-mismatch`,
		`die openssh-too-old`,
		`die "allowusers-misses:$ENROLL_USER"`,
	} {
		if !strings.Contains(enable, want) {
			t.Fatalf("enable script lacks %q", want)
		}
	}
	if !strings.Contains(enable, sha+"  $HELPER") || len(sha) != 64 {
		t.Fatal("enable script must pin the helper digest")
	}
	if strings.Index(enable, "preflight") > strings.Index(enable, "useradd") {
		t.Fatal("preflight must come before any change")
	}
	if strings.Count(enable, "Match User") != 1 {
		t.Fatal("the enable script must append exactly one Match block")
	}
	// idempotent: a second run with the marker present leaves sshd alone
	if !strings.Contains(enable, `if ! grep -qxF "$MARKER" "$SSHD_CONFIG"; then`) {
		t.Fatal("enable must be idempotent for sshd_config")
	}
}

func TestRollbackScriptKeepsDevices(t *testing.T) {
	p := defaultEnrollParams(testAdminConfig())
	rollback, err := p.rollbackScript()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`$0 == m { skip = 1; next } skip && !seen && $0 ~ /^Match[ \t]/ { seen = 1; next } skip && seen && $0 ~ /^Match[ \t]/ { skip = 0 } !skip { print }`,
		`rm -f "$SUDOERS_FILE" "$HELPER" "$HELPER.bak-ccd-"* "$LOG"`,
		`rm -rf "$ENROLL_HOME/.ssh"`,
		`userdel "$ENROLL_USER" 2>/dev/null || true`,
		`rmdir "$ENROLL_HOME" 2>/dev/null || true`,
		`[ "$sha0" != "$(sha256sum "$TUNNEL_KEYS" | cut -d' ' -f1)" ]`,
	} {
		if !strings.Contains(rollback, want) {
			t.Fatalf("rollback script lacks %q", want)
		}
	}
}

// Every rendered script must parse; a typo in a template would otherwise only
// show up on the server.
func TestRenderedScriptsParseInBash(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}
	p := defaultEnrollParams(testAdminConfig())
	_, line := testCodeLine(t, p.Helper, time.Hour)
	enable, _, _ := p.enableScript()
	rollback, _ := p.rollbackScript()
	status, _ := p.statusScript()
	issue, _ := p.issueScript(line)
	revoke, _ := p.revokeScript(line)
	list, _ := p.listScript()
	for name, s := range map[string]string{"helper": p.helperScript(), "enable": enable, "rollback": rollback, "status": status, "issue": issue, "revoke": revoke, "list": list} {
		if strings.Contains(s, "\r") {
			t.Fatalf("%s script contains a carriage return", name)
		}
		path := filepath.Join(t.TempDir(), name+".sh")
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		var cmd *exec.Cmd
		if runtime.GOOS == "windows" && strings.Contains(strings.ToLower(bash), `\system32\bash.exe`) {
			converted, err := exec.Command("wsl.exe", "--exec", "wslpath", "-u", path).Output()
			if err != nil {
				t.Fatalf("cannot convert temporary test path for WSL bash: %v", err)
			}
			cmd = exec.Command("wsl.exe", "--exec", "bash", "-n", strings.TrimSpace(string(converted)))
		} else {
			cmd = exec.Command(bash, "-n", path)
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s script does not parse: %v\n%s", name, err, out)
		}
	}
}

func TestVerifyEnrollEff(t *testing.T) {
	good := "CCD_ENROLL_OK\npermittty no\nallowtcpforwarding no\ndisableforwarding yes\npasswordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\nauthenticationmethods publickey\npermittunnel no\nx11forwarding no\nallowagentforwarding no\nmaxsessions 1\n"
	if bad := verifyEnrollEff(good); len(bad) != 0 {
		t.Fatalf("unexpected mismatches: %v", bad)
	}
	for name, s := range map[string]string{
		"tty allowed":     strings.Replace(good, "permittty no", "permittty yes", 1),
		"forwarding":      strings.Replace(good, "allowtcpforwarding no", "allowtcpforwarding yes", 1),
		"no disable":      strings.Replace(good, "disableforwarding yes\n", "", 1),
		"password":        strings.Replace(good, "passwordauthentication no", "passwordauthentication yes", 1),
		"methods any":     strings.Replace(good, "authenticationmethods publickey", "authenticationmethods any", 1),
		"many sessions":   strings.Replace(good, "maxsessions 1", "maxsessions 10", 1),
		"nothing printed": "CCD_ENROLL_OK\n",
	} {
		if bad := verifyEnrollEff(s); len(bad) == 0 {
			t.Fatalf("%s was accepted", name)
		}
	}
	if failureReason("x\nCCD_ENROLL_FAILED sshd-syntax\n") != "sshd-syntax" {
		t.Fatal("failure reason not extracted")
	}
}

func TestIssueCodeWritesOneExpiringCode(t *testing.T) {
	srv := &fakeServer{}
	withServer(t, srv)
	withStdin(t, "1\nlab-pc\ny\n")
	out := captureStdout(t)
	issueCode(testAdminConfig())
	printed := out.text()
	m := regexp.MustCompile(`激活码： ([0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})`).FindStringSubmatch(printed)
	if m == nil {
		t.Fatalf("code not found in output:\n%s", printed)
	}
	code, err := activation.NormalizeCode(m[1])
	if err != nil {
		t.Fatal(err)
	}
	if len(srv.scripts) != 2 { // status, then issue
		t.Fatalf("expected two server scripts, got %d", len(srv.scripts))
	}
	line := reEmbeddedLine.FindStringSubmatch(srv.scripts[1])
	if line == nil {
		t.Fatalf("issue script carries no code line:\n%s", srv.scripts[1])
	}
	// The server renders the expiry time; CCD-Admin sends the template.
	if strings.Contains(line[1], activation.ExpiryPlaceholder) {
		if line[1], err = activation.FillExpiry(line[1], "20300101000000"); err != nil {
			t.Fatal(err)
		}
	}
	info, ok := activation.ParseCodeLine(line[1])
	if !ok || info.ID != activation.CodeID(code) || info.Remark != "lab-pc" || info.Helper != preHelperPath {
		t.Fatalf("issued line does not match the printed code: %+v ok=%v", info, ok)
	}
	if remaining := time.Until(info.Expires); remaining < 59*time.Minute || remaining > 61*time.Minute {
		t.Fatalf("code is not valid for one hour: %v", remaining)
	}
	if !strings.Contains(line[1], "ssh-ed25519 "+blobOf(code)+" ") {
		t.Fatal("the line must carry the public key derived from the printed code")
	}
	if srv.codes == "" || !strings.Contains(srv.codes, info.ID) {
		t.Fatal("code line was not recorded by the server stand-in")
	}
}

func blobOf(code string) string {
	line := activation.PublicKeyLine(activation.DeriveKey(code).Public().(ed25519.PublicKey), "")
	return strings.Fields(line)[1]
}

func TestIssueCodePermanentCancelledInvalidAndDisabled(t *testing.T) {
	// permanent code
	srv := &fakeServer{}
	withServer(t, srv)
	withStdin(t, "4\n\ny\n")
	out := captureStdout(t)
	issueCode(testAdminConfig())
	if line := reEmbeddedLine.FindStringSubmatch(srv.scripts[1]); line == nil || strings.Contains(line[1], "expiry-time") {
		t.Fatalf("permanent code must carry no expiry: %v", line)
	}
	if !strings.Contains(out.text(), "永久") {
		t.Fatalf("expiry not reported:\n%s", out.text())
	}
	// cancelled: nothing is written
	srv = &fakeServer{}
	withServer(t, srv)
	withStdin(t, "2\n\nn\n")
	captureStdout(t)
	issueCode(testAdminConfig())
	if len(srv.scripts) != 1 || strings.Contains(srv.scripts[0], "CCD_CODE_ISSUED") {
		t.Fatalf("a cancelled issue must not write anything, scripts=%d", len(srv.scripts))
	}
	// invalid choice stops after the status query
	withStdin(t, "9\n")
	captureStdout(t)
	issueCode(testAdminConfig())
	if len(srv.scripts) != 2 {
		t.Fatalf("an invalid choice must stop at the status query, scripts=%d", len(srv.scripts))
	}
	// server not enabled
	srv = &fakeServer{disabled: true}
	withServer(t, srv)
	withStdin(t, "1\n\ny\n")
	out = captureStdout(t)
	issueCode(testAdminConfig())
	if !strings.Contains(out.text(), "尚未启用") || len(srv.scripts) != 1 {
		t.Fatalf("issue must refuse on a server without enrollment:\n%s scripts=%d", out.text(), len(srv.scripts))
	}
}

func TestListAndRevokeCodes(t *testing.T) {
	p := defaultEnrollParams(testAdminConfig())
	_, live := testCodeLine(t, p.Helper, 24*time.Hour)
	_, old := testCodeLine(t, p.Helper, -time.Hour)
	_, perm := testCodeLine(t, p.Helper, 0)
	srv := &fakeServer{codes: live + "\n" + old + "\n" + perm + "\n"}
	withServer(t, srv)
	out := captureStdout(t)
	listCodes(testAdminConfig())
	printed := out.text()
	for _, want := range []string{"未使用的激活码 3 个", "已过期", "永久", "最近注册记录"} {
		if !strings.Contains(printed, want) {
			t.Fatalf("list lacks %q:\n%s", want, printed)
		}
	}
	// revoke the first one only
	withStdin(t, "1\ny\n")
	out = captureStdout(t)
	revokeCode(testAdminConfig())
	last := srv.scripts[len(srv.scripts)-1]
	if !strings.Contains(last, "ID='"+lineID(live)+"'") || !strings.Contains(last, `grep -vF -- " ccd-code-$ID " "$C" > "$tmp"`) || !strings.Contains(last, `mv -f "$tmp" "$C"`) {
		t.Fatalf("revoke must remove exactly the chosen code:\n%s", last)
	}
	if !strings.Contains(out.text(), "已撤销") || strings.Contains(srv.codes, "ccd-code-"+lineID(live)) || !strings.Contains(srv.codes, lineID(old)) {
		t.Fatalf("revoke not reported or not applied:\n%s\ncodes:\n%s", out.text(), srv.codes)
	}
	// cancelled pick only lists
	withStdin(t, "\n")
	captureStdout(t)
	before := len(srv.scripts)
	revokeCode(testAdminConfig())
	if len(srv.scripts) != before+1 {
		t.Fatalf("a cancelled revoke must only list, scripts went %d -> %d", before, len(srv.scripts))
	}
}

func TestEnableNeedsTypedConfirmationAndReports(t *testing.T) {
	srv := &fakeServer{}
	withServer(t, srv)
	withStdin(t, "yes\n")
	out := captureStdout(t)
	enableEnrollment(testAdminConfig())
	if len(srv.scripts) != 0 {
		t.Fatalf("a plain yes must not enable anything, scripts=%d", len(srv.scripts))
	}
	if !strings.Contains(out.text(), "已取消") || !strings.Contains(out.text(), enrollEnablePhrase) {
		t.Fatalf("the typed phrase must be requested:\n%s", out.text())
	}

	eff := "permittty no\nallowtcpforwarding no\ndisableforwarding yes\npasswordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\nauthenticationmethods publickey\npermittunnel no\nx11forwarding no\nallowagentforwarding no\nmaxsessions 1\n"
	for name, tc := range map[string]struct {
		reply string
		want  string
	}{
		"ok":            {"CCD_ENROLL_OK\n" + eff, "已启用"},
		"restored":      {"CCD_ENROLL_FAILED sshd-syntax\nCCD_ENROLL_SSHD_RESTORED\n", "已恢复为启用前的内容"},
		"early failure": {"CCD_ENROLL_FAILED openssh-too-old\n", "尚未改动 sshd_config"},
		"weak config":   {"CCD_ENROLL_OK\n" + strings.Replace(eff, "permittty no", "permittty yes", 1), "与预期不符"},
		"garbage":       {"something else", "结果未知"},
	} {
		srv := &fakeServer{reply: tc.reply}
		withServer(t, srv)
		withStdin(t, enrollEnablePhrase+"\nn\n")
		out := captureStdout(t)
		enableEnrollment(testAdminConfig())
		if len(srv.scripts) != 1 || !strings.Contains(srv.scripts[0], "CCD_ENROLL_OK") {
			t.Fatalf("%s: enable script was not sent", name)
		}
		if !strings.Contains(out.text(), tc.want) {
			t.Fatalf("%s: expected %q in:\n%s", name, tc.want, out.text())
		}
	}
}

func TestRollbackNeedsTypedConfirmation(t *testing.T) {
	srv := &fakeServer{reply: "CCD_ENROLL_ROLLBACK_OK\n"}
	withServer(t, srv)
	withStdin(t, enrollRollbackPhrase+"\n")
	out := captureStdout(t)
	rollbackEnrollment(testAdminConfig())
	if len(srv.scripts) != 1 {
		t.Fatalf("rollback script was not sent, scripts=%d", len(srv.scripts))
	}
	if !strings.Contains(out.text(), "已授权设备全部保留") || !strings.Contains(out.text(), enrollRollbackPhrase) {
		t.Fatalf("rollback must state that devices stay:\n%s", out.text())
	}
	srv = &fakeServer{reply: "CCD_ENROLL_ROLLBACK_FAILED verification\n"}
	withServer(t, srv)
	withStdin(t, enrollRollbackPhrase+"\n")
	out = captureStdout(t)
	rollbackEnrollment(testAdminConfig())
	if !strings.Contains(out.text(), "回滚未完成：verification") {
		t.Fatalf("failure not reported:\n%s", out.text())
	}
	srv = &fakeServer{reply: "CCD_ENROLL_ROLLBACK_OK\n"}
	withServer(t, srv)
	withStdin(t, "y\n")
	captureStdout(t)
	rollbackEnrollment(testAdminConfig())
	if len(srv.scripts) != 0 {
		t.Fatal("a plain yes must not roll anything back")
	}
}

func TestSelfTestRunsTheWholeChain(t *testing.T) {
	p := defaultEnrollParams(testAdminConfig())
	srv := &fakeServer{}
	withServer(t, srv)
	calls := 0
	var seen []string
	oldEnroll := enrollFunc
	enrollFunc = func(_ activation.Target, code, pub, name string) (activation.Result, error) {
		seen = append(seen, code)
		if calls == 0 {
			calls++
			blob, _ := activation.DeviceKeyBlob(pub)
			srv.devices += restrictedPrefix("8787") + "ssh-ed25519 " + blob + " " + name + "\n"
			return activation.Result{Fingerprint: strings.Repeat("ab", 32)}, nil
		}
		calls++
		return activation.Result{}, activation.ErrCodeRejected
	}
	t.Cleanup(func() { enrollFunc = oldEnroll })
	out := captureStdout(t)
	selfTest(testAdminConfig(), p)
	printed := out.text()
	for _, want := range []string{"PASS 有效码注册一次性密钥", "PASS 同一码再次注册被拒", "PASS 过期码被拒", "PASS 注册行带隧道限制", "PASS 清除测试行"} {
		if !strings.Contains(printed, want) {
			t.Fatalf("self-test lacks %q:\n%s", want, printed)
		}
	}
	if !strings.Contains(printed, "自检 PASS（5/5）") || strings.Contains(printed, "FAIL") || calls != 3 || len(seen) != 3 || seen[0] != seen[1] || seen[0] == seen[2] {
		t.Fatalf("unexpected enroll calls: %d %v\n%s", calls, seen, printed)
	}
	if strings.Contains(srv.devices, "ccd-selftest") || srv.codes != "" {
		t.Fatalf("test material left behind: devices=%q codes=%q", srv.devices, srv.codes)
	}
}

// TestSelfTestReportsFailures: a broken chain must print FAIL, never PASS.
func TestSelfTestReportsFailures(t *testing.T) {
	srv := &fakeServer{}
	withServer(t, srv)
	oldEnroll := enrollFunc
	enrollFunc = func(activation.Target, string, string, string) (activation.Result, error) {
		return activation.Result{}, activation.ErrCodeRejected
	}
	t.Cleanup(func() { enrollFunc = oldEnroll })
	out := captureStdout(t)
	selfTest(testAdminConfig(), defaultEnrollParams(testAdminConfig()))
	if !strings.Contains(out.text(), "FAIL 有效码注册一次性密钥") || !strings.Contains(out.text(), "FAIL 注册行带隧道限制") || !strings.Contains(out.text(), "自检 FAIL：2 项未通过") {
		t.Fatalf("a refusing server must yield an overall FAIL:\n%s", out.text())
	}
}

// TestRenderScriptsForHarness exports the very scripts production would send,
// rendered for the isolated paths of the real-sshd regression harness, plus a
// catalog of codes with their issue and revoke scripts.
//
//	CCD_ENROLL_HARNESS_DIR   output directory (required to run)
//	CCD_ENROLL_HARNESS_ROOT  root inside the Linux test machine
//	CCD_ENROLL_HARNESS_CODES comma list of Go durations; 0 = permanent, negative = already expired
func TestRenderScriptsForHarness(t *testing.T) {
	dir := os.Getenv("CCD_ENROLL_HARNESS_DIR")
	if dir == "" {
		t.Skip("CCD_ENROLL_HARNESS_DIR not set")
	}
	root := os.Getenv("CCD_ENROLL_HARNESS_ROOT")
	if root == "" {
		// /opt, not /tmp or /var/tmp: sshd's StrictModes refuses to read
		// authorized_keys below a directory others may write to.
		root = "/opt/ccd-harness"
	}
	spec := os.Getenv("CCD_ENROLL_HARNESS_CODES")
	if spec == "" {
		spec = "1h,1h,1h,1h,1h,1h,1h,1h,1h,1h,24h,24h,24h,24h,24h,24h,-1m,-1m,-1m,0,0,0,1s,1s,1s"
	}
	p := enrollParams{
		TunnelUser: "ccdhtunnel", TunnelHome: root + "/home/tunnel", TunnelPort: "8787",
		EnrollUser: "ccdhenroll", EnrollHome: root + "/home/enroll", MgmtUser: "ccdhmgmt",
		SSHDConfig: root + "/sshd_config", SSHDBin: "/usr/sbin/sshd", SSHDReload: root + "/bin/reload.sh",
		SudoersFile: "/etc/sudoers.d/ccd-harness-enroll", SudoersRoot: "/etc/sudoers",
		Helper: root + "/bin/ccd-enroll", Lock: root + "/run/ccd-ak.lock", Log: root + "/var/enroll.log",
	}
	if err := validateEnrollParams(p); err != nil {
		t.Fatal(err)
	}
	enable, _, err := p.enableScript()
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := p.rollbackScript()
	if err != nil {
		t.Fatal(err)
	}
	status, err := p.statusScript()
	if err != nil {
		t.Fatal(err)
	}
	list, err := p.listScript()
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("enable.sh", enable)
	write("rollback.sh", rollback)
	write("status.sh", status)
	write("list.sh", list)
	write("helper.sh", p.helperScript())

	var catalog strings.Builder
	for i, item := range strings.Split(spec, ",") {
		ttl, err := time.ParseDuration(item)
		if err != nil {
			t.Fatalf("bad duration %q: %v", item, err)
		}
		code, err := activation.GenerateCode()
		if err != nil {
			t.Fatal(err)
		}
		cs := activation.CodeSpec{ID: activation.CodeID(code), Issued: time.Now().UTC(), Remark: "harness-" + strconv.Itoa(i+1)}
		if ttl != 0 {
			cs.Expires = time.Now().UTC().Add(ttl)
		}
		line, err := activation.CodeLine(activation.DeriveKey(code).Public().(ed25519.PublicKey), cs, p.Helper)
		if err != nil {
			t.Fatal(err)
		}
		issue, err := p.issueScript(line)
		if err != nil {
			t.Fatal(err)
		}
		revoke, err := p.revokeScript(line)
		if err != nil {
			t.Fatal(err)
		}
		n := strconv.Itoa(i + 1)
		write("issue-"+n+".sh", issue)
		write("revoke-"+n+".sh", revoke)
		// The throwaway private key of the code, for tests that talk to the
		// enrollment account directly (shell, SFTP, SCP and forwarding must
		// all be impossible with it).
		codeKey, err := activation.OpenSSHPrivateKey(activation.DeriveKey(code), "harness")
		if err != nil {
			t.Fatal(err)
		}
		write("codekey-"+n, string(codeKey))
		fmt.Fprintf(&catalog, "%s\t%s\t%s\t%s\t%s\n", n, code, item, cs.ID, line)
	}
	write("codes.tsv", catalog.String())
}
