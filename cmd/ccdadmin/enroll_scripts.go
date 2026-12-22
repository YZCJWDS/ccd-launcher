package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

//go:embed ccd-enroll.sh
var enrollHelperBody string

// Server-side pieces of activation-code self-enrollment. Every script below is
// rendered from one parameter set: production uses the real system paths, the
// sshd regression harness renders the very same scripts with isolated paths.
//
// The enrollment account is never the tunnel account, and none of these scripts
// writes to the tunnel account's authorized_keys. Only the enrollment helper
// adds device lines, under the lock CCD-Admin's own writes use.
type enrollParams struct {
	TunnelUser  string
	TunnelHome  string
	TunnelPort  string
	EnrollUser  string
	EnrollHome  string
	MgmtUser    string // the account CCD-Admin itself connects with
	SSHDConfig  string
	SSHDBin     string
	SSHDReload  string // command that makes sshd re-read its configuration
	SudoersFile string // the one line that allows the helper
	SudoersRoot string // the main sudoers file, checked for the includedir
	Helper      string
	Lock        string
	Log         string
}

const (
	enrollMarker   = "# CCD activation-code enrollment account"
	preHelperPath  = "/usr/local/bin/ccd-enroll"
	preSudoersDir  = "/etc/sudoers.d"
	preSSHDConfig  = "/etc/ssh/sshd_config"
	preSSHDBin     = "/usr/sbin/sshd"
	preSSHDReload  = "systemctl reload ssh"
	preSudoersRoot = "/etc/sudoers"
	preEnrollLock  = "/run/ccd-ak.lock"
	preEnrollLog   = "/var/lib/ccd/enroll.log"
	preEnrollUser  = "ccd-enroll"
)

var (
	reUnixUser  = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	rePort      = regexp.MustCompile(`^[0-9]{1,5}$`)
	reAbsPath   = regexp.MustCompile(`^/[A-Za-z0-9._/+-]*$`)
	reReloadCmd = regexp.MustCompile(`^[A-Za-z0-9_./ -]{1,120}$`)
	// reCodeLineIn is what CCD-Admin embeds into its scripts: a code line with
	// the expiry time still to be rendered by the server (@EXPIRY@) or, once
	// listed, rendered.
	reCodeLineIn = regexp.MustCompile(`^restrict,(expiry-time="(@EXPIRY@|[0-9]{14})",)?command="sudo -n [A-Za-z0-9._/-]{1,128} ([0-9a-f]{16})" ssh-ed25519 [A-Za-z0-9+/]{68} ccd-code-([0-9a-f]{16}) [0-9]{10} exp=(never|[0-9]{10})( [A-Za-z0-9_][A-Za-z0-9._@-]{0,63})?$`)
)

func defaultEnrollParams(a *adminConfig) enrollParams {
	enrollUser := a.EnrollUser
	if enrollUser == "" {
		enrollUser = preEnrollUser
	}
	return enrollParams{
		TunnelUser:  a.TunnelUser,
		TunnelHome:  "/home/" + a.TunnelUser,
		TunnelPort:  a.TunnelPort,
		EnrollUser:  enrollUser,
		EnrollHome:  "/home/" + enrollUser,
		MgmtUser:    a.SSHUser,
		SSHDConfig:  preSSHDConfig,
		SSHDBin:     preSSHDBin,
		SSHDReload:  preSSHDReload,
		SudoersFile: preSudoersDir + "/" + enrollUser,
		SudoersRoot: preSudoersRoot,
		Helper:      preHelperPath,
		Lock:        preEnrollLock,
		Log:         preEnrollLog,
	}
}

func validateEnrollParams(p enrollParams) error {
	users := []struct{ name, v string }{{"tunnel user", p.TunnelUser}, {"enroll user", p.EnrollUser}, {"management user", p.MgmtUser}}
	for _, u := range users {
		if !reUnixUser.MatchString(u.v) {
			return fmt.Errorf("invalid %s %q", u.name, u.v)
		}
	}
	if p.EnrollUser == p.TunnelUser || p.EnrollUser == p.MgmtUser {
		return fmt.Errorf("the enrollment account must differ from the tunnel and management accounts")
	}
	if !rePort.MatchString(p.TunnelPort) {
		return fmt.Errorf("invalid tunnel port %q", p.TunnelPort)
	}
	paths := []struct{ name, v string }{
		{"tunnel home", p.TunnelHome}, {"enroll home", p.EnrollHome}, {"sshd config", p.SSHDConfig},
		{"sshd binary", p.SSHDBin}, {"sudoers file", p.SudoersFile}, {"sudoers root", p.SudoersRoot},
		{"helper", p.Helper}, {"lock", p.Lock}, {"log", p.Log},
	}
	for _, pa := range paths {
		if !reAbsPath.MatchString(pa.v) || pa.v == "/" {
			return fmt.Errorf("invalid %s path %q", pa.name, pa.v)
		}
	}
	if !reReloadCmd.MatchString(p.SSHDReload) {
		return fmt.Errorf("invalid sshd reload command %q", p.SSHDReload)
	}
	// Rollback removes the enrollment home; it has to be a directory of its
	// own, below a system directory, and not the tunnel account's.
	if strings.Count(strings.Trim(p.EnrollHome, "/"), "/") < 1 || p.EnrollHome == p.TunnelHome {
		return fmt.Errorf("invalid enroll home %q", p.EnrollHome)
	}
	return nil
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// prologue assigns the deployment values at the top of every server script.
// Values are validated above to contain nothing a single-quoted shell word
// cannot hold.
func (p enrollParams) prologue() string {
	var b strings.Builder
	for _, r := range [][2]string{
		{"TUNNEL_USER", p.TunnelUser}, {"TUNNEL_HOME", p.TunnelHome}, {"TUNNEL_PORT", p.TunnelPort},
		{"ENROLL_USER", p.EnrollUser}, {"ENROLL_HOME", p.EnrollHome}, {"MGMT_USER", p.MgmtUser},
		{"SSHD_CONFIG", p.SSHDConfig}, {"SSHD_BIN", p.SSHDBin}, {"SSHD_RELOAD", p.SSHDReload},
		{"SUDOERS_FILE", p.SudoersFile}, {"SUDOERS_ROOT", p.SudoersRoot},
		{"HELPER", p.Helper}, {"LOCK", p.Lock}, {"LOG", p.Log},
	} {
		fmt.Fprintf(&b, "%s=%s\n", r[0], shQuote(r[1]))
	}
	return b.String()
}

// helperScript is the complete enrollment helper as it is installed.
func (p enrollParams) helperScript() string {
	return "#!/bin/bash\n" + p.prologue() + strings.ReplaceAll(enrollHelperBody, "\r\n", "\n")
}

// enableScript returns the script that creates the enrollment component, and
// the SHA256 the installed helper must have.
func (p enrollParams) enableScript() (string, string, error) {
	if err := validateEnrollParams(p); err != nil {
		return "", "", err
	}
	helper := p.helperScript()
	sum := sha256.Sum256([]byte(helper))
	sha := hex.EncodeToString(sum[:])
	r := strings.NewReplacer("{{MARKER}}", enrollMarker, "{{HELPER_SHA}}", sha)
	script := p.prologue() +
		r.Replace(enableScriptHead) +
		"cat > \"$WORK/ccd-enroll\" <<'CCD_ENROLL_HELPER_EOF'\n" + helper + "CCD_ENROLL_HELPER_EOF\n" +
		r.Replace(enableScriptTail)
	return script, sha, nil
}

// enableScriptHead ends by writing the helper's expected digest into $WORK;
// the helper text follows as a quoted heredoc, then the tail.
const enableScriptHead = `set -eu
umask 022
MARKER='{{MARKER}}'
TUNNEL_KEYS="$TUNNEL_HOME/.ssh/authorized_keys"
ENROLL_KEYS="$ENROLL_HOME/.ssh/authorized_keys"
STAMP="$(date -u +%Y%m%d%H%M%S)"
BACKUP="$SSHD_CONFIG.bak-ccd-enroll-$STAMP"
WORK="$(mktemp -d /run/ccd-enroll.XXXXXX)"
SSHD_CHANGED=0
trap 'rm -rf "$WORK"' EXIT

eff() { "$SSHD_BIN" -T -f "$SSHD_CONFIG" -C "user=$1,host=localhost,addr=127.0.0.1"; }
# restore_sshd puts sshd back the way it was and makes it re-read that state.
restore_sshd() {
	[ "$SSHD_CHANGED" -eq 1 ] || return 0
	cat "$BACKUP" > "$SSHD_CONFIG"
	"$SSHD_BIN" -t -f "$SSHD_CONFIG" && $SSHD_RELOAD || true
	echo CCD_ENROLL_SSHD_RESTORED
}
die() { echo "CCD_ENROLL_FAILED $1"; restore_sshd; exit 1; }

# ---- preflight: nothing is changed until all of this passes ----
for b in flock sudo visudo useradd usermod getent install sha256sum awk ssh; do
	command -v "$b" >/dev/null 2>&1 || die "missing-tool:$b"
done
[ -x "$SSHD_BIN" ] || die missing-sshd
[ -f "$SSHD_CONFIG" ] || die missing-sshd-config
[ -f "$SUDOERS_ROOT" ] || die missing-sudoers
grep -Eq '^[[:space:]]*[@#]includedir[[:space:]]+[^[:space:]]*sudoers\.d' "$SUDOERS_ROOT" || die sudoers-includedir
ver="$(ssh -V 2>&1 | sed -nE 's/^OpenSSH_([0-9]+)\.([0-9]+).*/\1 \2/p')"
[ -n "$ver" ] || die ssh-version-unknown
read -r vmajor vminor <<<"$ver"
if [ "$vmajor" -lt 7 ] || { [ "$vmajor" -eq 7 ] && [ "$vminor" -lt 7 ]; }; then die openssh-too-old; fi
# Issuing a code renders its expiry on this machine; date must accept an epoch.
[[ "$(date -d @0 +%Y%m%d%H%M%S 2>/dev/null)" =~ ^[0-9]{14}$ ]] || die date-epoch-unsupported
id "$TUNNEL_USER" >/dev/null 2>&1 || die tunnel-user-missing
[ -f "$TUNNEL_KEYS" ] || die tunnel-keys-missing
id "$MGMT_USER" >/dev/null 2>&1 || die mgmt-user-missing
[ -d "$(dirname "$SUDOERS_FILE")" ] || die sudoers-dir-missing

# ---- the enrollment account: no password, keys only, nothing it can write ----
# sshd opens a user's authorized_keys as that user, so the account has to be
# able to read the code file; it must never be able to change it. Root owns
# the home, the .ssh directory and the file, and only the account's group may
# read the file.
if id "$ENROLL_USER" >/dev/null 2>&1; then
	[ "$(getent passwd "$ENROLL_USER" | cut -d: -f6)" = "$ENROLL_HOME" ] || die enroll-home-mismatch
else
	useradd -d "$ENROLL_HOME" -s /bin/sh "$ENROLL_USER" || die useradd
fi
# "*" is a password no input can ever match: the account is key-only whether
# the server uses PAM or not (a locked "!" password blocks it without PAM).
usermod -p '*' "$ENROLL_USER" || die enroll-password
install -d -m 755 -o root -g root "$ENROLL_HOME" "$ENROLL_HOME/.ssh" || die enroll-home-dir
ENROLL_GROUP="$(id -gn "$ENROLL_USER")" || die enroll-group
[ -n "$ENROLL_GROUP" ] || die enroll-group
[ -f "$ENROLL_KEYS" ] || : > "$ENROLL_KEYS"
chown "root:$ENROLL_GROUP" "$ENROLL_KEYS" || die enroll-keys-owner
chmod 640 "$ENROLL_KEYS"

# ---- record the state that must not change ----
eff "$TUNNEL_USER" > "$WORK/tunnel.before" || die sshd-t-tunnel
eff "$MGMT_USER" > "$WORK/mgmt.before" || die sshd-t-mgmt
sha256sum "$TUNNEL_KEYS" | cut -d' ' -f1 > "$WORK/tunnel-keys.before"
eff "$ENROLL_USER" > "$WORK/enroll.before" || die sshd-t-enroll
allow="$(sed -n 's/^allowusers //p' "$WORK/enroll.before" | tr '\n' ' ')"
if [ -n "$allow" ]; then
	case " $allow" in *" $ENROLL_USER "*) ;; *) die "allowusers-misses:$ENROLL_USER" ;; esac
fi
deny="$(sed -n 's/^denyusers //p' "$WORK/enroll.before" | tr '\n' ' ')"
case " $deny" in *" $ENROLL_USER "*) die "denyusers:$ENROLL_USER" ;; esac
grep -Eq '^(allowgroups|denygroups) ' "$WORK/enroll.before" && die group-restrictions-present

# ---- enrollment helper: exactly this text, verified by digest ----
echo "{{HELPER_SHA}}  $HELPER" > "$WORK/helper.sha"
`

const enableScriptTail = `if [ -f "$HELPER" ] && ! cmp -s "$WORK/ccd-enroll" "$HELPER"; then
	cp -a "$HELPER" "$HELPER.bak-ccd-$STAMP" || die helper-backup
fi
install -m 0755 -o root -g root "$WORK/ccd-enroll" "$HELPER" || die helper-install
sha256sum -c "$WORK/helper.sha" >/dev/null 2>&1 || die helper-hash

# ---- sudoers: the one script, nothing else ----
printf '%s ALL=(root) NOPASSWD: %s *\n' "$ENROLL_USER" "$HELPER" > "$WORK/sudoers"
visudo -cf "$WORK/sudoers" >/dev/null 2>&1 || die sudoers-syntax
if [ -f "$SUDOERS_FILE" ] && cmp -s "$WORK/sudoers" "$SUDOERS_FILE"; then
	:
else
	install -m 0440 -o root -g root "$WORK/sudoers" "$SUDOERS_FILE" || die sudoers-install
fi
install -d -m 755 "$(dirname "$LOG")"
[ -f "$LOG" ] || : > "$LOG"
chown root:root "$LOG"
chmod 600 "$LOG"

# ---- sshd: one Match block for the new account, nothing else ----
if ! grep -qxF "$MARKER" "$SSHD_CONFIG"; then
	cp -a "$SSHD_CONFIG" "$BACKUP" || die backup
	# Only the block itself is appended, so that rollback can restore the
	# file byte for byte (a missing final newline is the one exception).
	[ -z "$(tail -c1 "$SSHD_CONFIG")" ] || echo >> "$SSHD_CONFIG"
	cat >> "$SSHD_CONFIG" <<EOF
$MARKER
Match User $ENROLL_USER
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    PermitOpen none
    PermitListen none
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
    PermitTunnel no
    DisableForwarding yes
    MaxSessions 1
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PubkeyAuthentication yes
    AuthenticationMethods publickey
EOF
	SSHD_CHANGED=1
fi
"$SSHD_BIN" -t -f "$SSHD_CONFIG" || die sshd-syntax
$SSHD_RELOAD || die sshd-reload

# ---- prove that nothing else changed ----
eff "$TUNNEL_USER" > "$WORK/tunnel.after" || die sshd-t-tunnel
eff "$MGMT_USER" > "$WORK/mgmt.after" || die sshd-t-mgmt
cmp -s "$WORK/tunnel.before" "$WORK/tunnel.after" || die tunnel-sshd-changed
cmp -s "$WORK/mgmt.before" "$WORK/mgmt.after" || die mgmt-sshd-changed
if [ "$(sha256sum "$TUNNEL_KEYS" | cut -d' ' -f1)" != "$(cat "$WORK/tunnel-keys.before")" ]; then
	echo "CCD_ENROLL_NOTE tunnel-keys-changed-by-someone-else"
fi
eff "$ENROLL_USER" | grep -E '^(permittty|allowtcpforwarding|disableforwarding|passwordauthentication|kbdinteractiveauthentication|authenticationmethods|pubkeyauthentication|maxsessions|permittunnel|x11forwarding|allowagentforwarding|permitopen|permitlisten|allowstreamlocalforwarding) '
echo "CCD_ENROLL_HELPER_SHA256 {{HELPER_SHA}}"
echo CCD_ENROLL_OK
`

// rollbackScript removes exactly what enableScript created. The tunnel
// account's authorized_keys is read to prove it is unchanged, never written:
// devices enrolled while the feature was on stay authorized.
func (p enrollParams) rollbackScript() (string, error) {
	if err := validateEnrollParams(p); err != nil {
		return "", err
	}
	return p.prologue() + strings.NewReplacer("{{MARKER}}", enrollMarker).Replace(rollbackScriptBody), nil
}

const rollbackScriptBody = `set -eu
umask 022
MARKER='{{MARKER}}'
TUNNEL_KEYS="$TUNNEL_HOME/.ssh/authorized_keys"
STAMP="$(date -u +%Y%m%d%H%M%S)"
BACKUP="$SSHD_CONFIG.bak-ccd-enroll-rollback-$STAMP"
WORK="$(mktemp -d /run/ccd-enroll.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

eff() { "$SSHD_BIN" -T -f "$SSHD_CONFIG" -C "user=$1,host=localhost,addr=127.0.0.1"; }
die() { echo "CCD_ENROLL_ROLLBACK_FAILED $1"; exit 1; }

[ -f "$SSHD_CONFIG" ] || die missing-sshd-config
[ -f "$TUNNEL_KEYS" ] || die missing-tunnel-keys
sha0="$(sha256sum "$TUNNEL_KEYS" | cut -d' ' -f1)"
eff "$TUNNEL_USER" > "$WORK/tunnel.before" || die sshd-t-tunnel
eff "$MGMT_USER" > "$WORK/mgmt.before" || die sshd-t-mgmt

if grep -qxF "$MARKER" "$SSHD_CONFIG"; then
	cp -a "$SSHD_CONFIG" "$BACKUP"
	# Drop the marker, its own Match line, the rest of that block, and stop
	# at the next Match block (which may not exist).
	awk -v m="$MARKER" '$0 == m { skip = 1; next } skip && !seen && $0 ~ /^Match[ \t]/ { seen = 1; next } skip && seen && $0 ~ /^Match[ \t]/ { skip = 0 } !skip { print }' "$SSHD_CONFIG" > "$WORK/sshd_config.new"
	cat "$WORK/sshd_config.new" > "$SSHD_CONFIG"
	if ! "$SSHD_BIN" -t -f "$SSHD_CONFIG"; then
		cat "$BACKUP" > "$SSHD_CONFIG"
		die sshd-syntax
	fi
	if ! $SSHD_RELOAD; then
		cat "$BACKUP" > "$SSHD_CONFIG"
		"$SSHD_BIN" -t -f "$SSHD_CONFIG"
		$SSHD_RELOAD || true
		die sshd-reload
	fi
fi
rm -f "$SUDOERS_FILE" "$HELPER" "$HELPER.bak-ccd-"* "$LOG"
# Only this component's own directory is removed, never anything recursive
# beyond its .ssh directory: the home is root-owned, so userdel -r would not
# remove it.
rm -rf "$ENROLL_HOME/.ssh"
if id "$ENROLL_USER" >/dev/null 2>&1; then
	userdel "$ENROLL_USER" 2>/dev/null || true
fi
rmdir "$ENROLL_HOME" 2>/dev/null || true

eff "$TUNNEL_USER" > "$WORK/tunnel.after" || die sshd-t-tunnel
eff "$MGMT_USER" > "$WORK/mgmt.after" || die sshd-t-mgmt
if ! cmp -s "$WORK/tunnel.before" "$WORK/tunnel.after" || ! cmp -s "$WORK/mgmt.before" "$WORK/mgmt.after" || [ "$sha0" != "$(sha256sum "$TUNNEL_KEYS" | cut -d' ' -f1)" ]; then
	die verification
fi
echo CCD_ENROLL_ROLLBACK_OK
`

// statusScript reports whether the enrollment component is installed.
func (p enrollParams) statusScript() (string, error) {
	if err := validateEnrollParams(p); err != nil {
		return "", err
	}
	return p.prologue() + strings.NewReplacer("{{MARKER}}", enrollMarker).Replace(statusScriptBody), nil
}

const statusScriptBody = `set -u
MARKER='{{MARKER}}'
helper=no; match=no; keys=no; sudo=no; user=no
[ -x "$HELPER" ] && helper=yes
grep -qxF "$MARKER" "$SSHD_CONFIG" 2>/dev/null && match=yes
[ -f "$ENROLL_HOME/.ssh/authorized_keys" ] && keys=yes
[ -f "$SUDOERS_FILE" ] && sudo=yes
id "$ENROLL_USER" >/dev/null 2>&1 && user=yes
if [ "$helper$match$keys$sudo$user" = yesyesyesyesyes ]; then state=CCD_ENROLL_ENABLED; else state=CCD_ENROLL_DISABLED; fi
echo "$state helper=$helper match=$match keys=$keys sudo=$sudo user=$user"
`

// issueScript appends one code line under the shared lock.
func (p enrollParams) issueScript(codeLine string) (string, error) {
	if err := validateEnrollParams(p); err != nil {
		return "", err
	}
	if err := p.checkCodeLine(codeLine); err != nil {
		return "", err
	}
	return p.prologue() + codeLineReplacer(p, codeLine).Replace(issueScriptBody), nil
}

const issueScriptBody = `set -eu
MARKER='{{MARKER}}'
C="$ENROLL_HOME/.ssh/authorized_keys"
if [ ! -x "$HELPER" ] || [ ! -f "$C" ] || ! grep -qxF "$MARKER" "$SSHD_CONFIG" || ! id "$ENROLL_USER" >/dev/null 2>&1; then
	echo CCD_ENROLL_NOT_ENABLED
	exit 3
fi
exec 9>>"$LOCK"
flock -w 30 9
line='{{CODE_LINE}}'
if [[ "$line" == *@EXPIRY@* ]]; then
	# sshd reads expiry-time in the server's own time zone and, on OpenSSH 8.9,
	# accepts no UTC marker: the server renders the instant kept in the comment.
	[[ "$line" =~ \ exp=([0-9]{10})(\ |$) ]] || { echo CCD_CODE_FAILED expiry-time; exit 1; }
	exp="$(date -d "@${BASH_REMATCH[1]}" +%Y%m%d%H%M%S)" || { echo CCD_CODE_FAILED expiry-time; exit 1; }
	[[ "$exp" =~ ^[0-9]{14}$ ]] || { echo CCD_CODE_FAILED expiry-time; exit 1; }
	line="${line//@EXPIRY@/$exp}"
fi
grep -qxF -- "$line" "$C" && { echo CCD_CODE_EXISTS; exit 0; }
printf '%s\n' "$line" >> "$C"
chown "root:$(id -gn "$ENROLL_USER")" "$C"
chmod 640 "$C"
echo CCD_CODE_ISSUED
`

// revokeScript removes one code line, identified by its id, under the shared
// lock. The id is the code's own 16-hex handle and appears once per line, so
// this works whether or not the server renders the expiry time as before.
func (p enrollParams) revokeScript(codeLine string) (string, error) {
	if err := validateEnrollParams(p); err != nil {
		return "", err
	}
	m := reCodeLineIn.FindStringSubmatch(codeLine)
	if m == nil || p.checkCodeLine(codeLine) != nil {
		return "", fmt.Errorf("refusing to revoke a line that is not a code line")
	}
	return p.prologue() + strings.NewReplacer("{{MARKER}}", enrollMarker, "{{CODE_ID}}", m[3]).Replace(revokeScriptBody), nil
}

const revokeScriptBody = `set -eu
C="$ENROLL_HOME/.ssh/authorized_keys"
ID='{{CODE_ID}}'
if [ ! -f "$C" ]; then echo CCD_CODE_NOT_FOUND; exit 0; fi
exec 9>>"$LOCK"
flock -w 30 9
if ! grep -qF -- " ccd-code-$ID " "$C"; then echo CCD_CODE_NOT_FOUND; exit 0; fi
tmp="$(mktemp "$ENROLL_HOME/.ssh/.authorized_keys.XXXXXX")"
grep -vF -- " ccd-code-$ID " "$C" > "$tmp" || :
chown "root:$(id -gn "$ENROLL_USER")" "$tmp"
chmod 640 "$tmp"
mv -f "$tmp" "$C"
echo CCD_CODE_REVOKED
`

// listScript prints the code lines, then the tail of the enrollment log.
func (p enrollParams) listScript() (string, error) {
	if err := validateEnrollParams(p); err != nil {
		return "", err
	}
	return p.prologue() + strings.NewReplacer("{{MARKER}}", enrollMarker).Replace(listScriptBody), nil
}

const listScriptBody = `set -u
C="$ENROLL_HOME/.ssh/authorized_keys"
if [ -f "$C" ]; then cat "$C"; fi
echo CCD_CODES_END
[ -f "$LOG" ] && tail -n 50 "$LOG"
echo CCD_LOG_END
`

func codeLineReplacer(p enrollParams, codeLine string) *strings.Replacer {
	return strings.NewReplacer("{{MARKER}}", enrollMarker, "{{CODE_LINE}}", codeLine)
}

// checkCodeLine makes sure a line can neither break out of the single quotes
// the scripts wrap it in nor differ from what the enrollment script accepts.
// The helper named in the line must be this deployment's.
func (p enrollParams) checkCodeLine(line string) error {
	// The line is embedded in single quotes. Its own double quotes are part
	// of the authorized_keys syntax and are harmless there; a single quote, a
	// newline or a backslash could end the quoted word.
	if strings.ContainsAny(line, "'\n\r\\") {
		return fmt.Errorf("refusing to render a code line containing a single quote, a newline or a backslash")
	}
	// The two ids must agree, and a key expires exactly when its comment says so.
	m := reCodeLineIn.FindStringSubmatch(line)
	if m == nil || m[3] != m[4] || (m[2] == "") != (m[5] == "never") || !strings.Contains(line, `command="sudo -n `+p.Helper+` `) {
		return fmt.Errorf("code line is not in the format the enrollment script accepts")
	}
	return nil
}
