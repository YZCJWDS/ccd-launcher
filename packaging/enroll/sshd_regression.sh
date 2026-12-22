#!/bin/bash
# Real-sshd regression for activation-code self-enrollment.
#
# Runs as root inside an isolated Linux machine (a WSL distribution on the
# development box) and uses loopback only. It builds a miniature copy of the
# production shape — a tunnel account with existing device keys and the
# production Match block, a management account — starts a private sshd on a
# high loopback port and a mock CCDT TLS service on 127.0.0.1:8787, and then
# proves, with the very server scripts CCD-Admin sends and the released
# launcher binaries, that:
#
#   R1  enabling leaves the existing device entries byte for byte identical
#   R2  enabling leaves the effective sshd configuration of the tunnel and the
#       management account identical
#   R3  the released v1.6.5 launcher still builds its tunnel before and after
#       enabling, and a connection open across the reload keeps working
#   R4  an expired, revoked or used code does not affect activated devices
#   R5  rollback keeps every device, including those enrolled afterwards
#   R6  a failed or concurrent registration never damages the existing file
#   R7  the enrollment account grants no shell, SFTP, SCP or forwarding
#   R8  the code file is root-owned, readable by the account but not
#       writable, and the account's Match block is effective
#   -   a brand-new device that trusts no host key and holds no key: a plain
#       build refuses to connect and says why, a private-style build pins the
#       operator's host key, registers, and connects (NOT_RUN without the
#       private-style launcher and its keys)
#
# usage: sshd_regression.sh <scripts-dir> <new-launcher> <released-launcher>
#                             [results-dir] [sshd-loglevel] [private-style-launcher] [its-keys-dir]
#
# <scripts-dir> holds what `go test -run TestRenderScriptsForHarness` wrote:
# enable.sh rollback.sh status.sh list.sh helper.sh codes.tsv issue-N.sh
# revoke-N.sh codekey-N. The arguments may live on /mnt/<drive>. When a check
# fails, the sshd log and the enrollment log are copied to <results-dir>
# before the environment is removed.
#
# The script refuses to run if its test users or its root directory already
# exist, and it removes everything it created when it exits.

set -u

SCRIPTS=$(cd "${1:?scripts directory}" && pwd)
NEW_SRC=$(cd "$(dirname "${2:?new launcher}")" && pwd)/$(basename "$2")
OLD_SRC=$(cd "$(dirname "${3:?released launcher}")" && pwd)/$(basename "$3")
RESULTS=${4:-}
# Optional sshd log level (DEBUG1, DEBUG3) for the log copied on failure.
LOGLEVEL=${5:-}
# A private-style build of the new launcher (the harness server's address, host
# key and certificate fingerprint injected at link time, as devices receive
# their launcher) and the directory holding those two keys. With both, a
# brand-new device that trusts nothing yet is tested.
PRIV_SRC=${6:-}
PKI_SRC=${7:-}
UPDATE_SRC=${8:-}

# /opt, not /tmp or /var/tmp: sshd's StrictModes refuses to read authorized_keys
# below a directory other users may write to.
ROOT=/opt/ccd-harness
PORT=22222
TLS=8787
TUNNEL_USER=ccdhtunnel
ENROLL_USER=ccdhenroll
MGMT_USER=ccdhmgmt
# The launchers run unprivileged, as they do on a real device. OpenSSH reads
# ~/.ssh/known_hosts from the passwd home directory, not from $HOME, so this
# user's home carries the pinned host key.
DEV_USER=ccdhdev
DEV_HOME="$ROOT/devhome"
# Brand-new devices: their passwd home is their HOME, they own it, and they
# trust no host key and hold no device key to begin with.
PUBLIC_USER=ccdhpub
PUBLIC_HOME="$ROOT/public"
FRESH_USER=ccdhfresh
FRESH_HOME="$ROOT/fresh"
SUDOERS=/etc/sudoers.d/ccd-harness-enroll
TUNNEL_KEYS="$ROOT/home/tunnel/.ssh/authorized_keys"
ENROLL_KEYS="$ROOT/home/enroll/.ssh/authorized_keys"
KH="$ROOT/known_hosts"
HELP="$ROOT/bin/ccd-enroll"
NEW_CCD="$ROOT/bin/ccd-new"
PRIV_CCD="$ROOT/bin/ccd-priv"
OLD_CCD="$ROOT/bin/ccd-old"
RESTRICT='restrict,port-forwarding,permitopen="127.0.0.1:'"$TLS"'",command="/bin/false" '
PASS=0
FAIL=0
NR=0

ok() { PASS=$((PASS + 1)); echo "PASS  $*"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL  $*"; }
notrun() { NR=$((NR + 1)); echo "NOT_RUN  $*"; }
# expect_ok NAME CMD... : the command must succeed
expect_ok() { local n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
# expect_fail NAME CMD... : the command must fail
expect_fail() { local n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$n"; else ok "$n"; fi; }

[ "$(id -u)" -eq 0 ] || { echo "must run as root"; exit 2; }
for b in sshd ssh ssh-keygen scp sftp flock python3 openssl useradd userdel sudo visudo curl ss chattr timeout runuser; do
	p=$(command -v "$b" 2>/dev/null)
	[ -n "$p" ] || [ -x "/usr/sbin/$b" ] || { echo "missing tool: $b"; exit 2; }
done
for u in "$TUNNEL_USER" "$ENROLL_USER" "$MGMT_USER" "$DEV_USER" "$PUBLIC_USER" "$FRESH_USER"; do
	if id "$u" >/dev/null 2>&1; then echo "refusing to run: user $u already exists"; exit 2; fi
done
[ ! -e "$ROOT" ] || { echo "refusing to run: $ROOT already exists (stale run?)"; exit 2; }
[ ! -e "$SUDOERS" ] || { echo "refusing to run: $SUDOERS already exists"; exit 2; }
if ss -ltn 2>/dev/null | grep -qE "127\.0\.0\.1:($PORT|$TLS) "; then echo "port $PORT or $TLS is in use"; exit 2; fi
for f in enable.sh rollback.sh status.sh list.sh helper.sh codes.tsv; do
	[ -s "$SCRIPTS/$f" ] || { echo "missing $SCRIPTS/$f (run the Go renderer first)"; exit 2; }
done

cleanup() {
	local rc=$? pid
	for f in "$ROOT"/pids/*; do
		[ -f "$f" ] || continue
		pid=$(cat "$f" 2>/dev/null) || continue
		case "$pid" in ''|*[!0-9]*) continue ;; esac
		# Only processes this harness started: their command line names ROOT.
		if [ -r "/proc/$pid/cmdline" ] && tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | grep -qF "$ROOT"; then
			kill "$pid" 2>/dev/null
		fi
	done
	sleep 0.5
	# Tunnels the launchers opened name the harness directory on their command
	# line; stop only those.
	for d in /proc/[0-9]*; do
		[ -r "$d/cmdline" ] || continue
		if tr '\0' ' ' <"$d/cmdline" 2>/dev/null | grep -qF "$ROOT" && tr '\0' ' ' <"$d/cmdline" | grep -q '^ssh '; then
			kill "${d#/proc/}" 2>/dev/null
		fi
	done
	chattr -i "$TUNNEL_KEYS" 2>/dev/null
	for u in "$ENROLL_USER" "$TUNNEL_USER" "$MGMT_USER" "$DEV_USER" "$PUBLIC_USER" "$FRESH_USER"; do userdel -r "$u" 2>/dev/null; done
	rm -f "$SUDOERS"
	rm -rf "$ROOT"
	exit $rc
}
trap cleanup EXIT

mkdir -p "$ROOT"/{bin,home,run,var,pids,scripts,baseline,tmp}
chmod 755 "$ROOT" "$ROOT/home" "$ROOT/tmp"
cp "$SCRIPTS"/* "$ROOT/scripts/"
cp "$NEW_SRC" "$NEW_CCD" && cp "$OLD_SRC" "$OLD_CCD" && chmod 755 "$NEW_CCD" "$OLD_CCD" || { echo "cannot stage the launchers"; exit 2; }
if [ -n "$UPDATE_SRC" ]; then
 for f in update-old update-new ccd-next-linux-amd64; do
  cp "$UPDATE_SRC/$f" "$ROOT/bin/$f" && chmod 755 "$ROOT/bin/$f" || exit 2
 done
fi
# The fresh-device checks need the private-style launcher and exactly the keys
# it was built with; anything less and they are reported NOT_RUN.
FRESH_READY=0
if [ -n "$PRIV_SRC" ] && [ -x "$PRIV_SRC" ] && [ -s "${PKI_SRC:-/}/ssh_host_ed25519_key" ] && [ -s "${PKI_SRC:-/}/ssh_host_ed25519_key.pub" ] &&
	[ -s "${PKI_SRC:-/}/tls.key" ] && [ -s "${PKI_SRC:-/}/tls.crt" ]; then
	cp "$PRIV_SRC" "$PRIV_CCD" && chmod 755 "$PRIV_CCD" || { echo "cannot stage the private-style launcher"; exit 2; }
	FRESH_READY=1
fi
SCRIPTS="$ROOT/scripts"
mkdir -p /run/sshd && chmod 755 /run/sshd

echo "== environment =="
. /etc/os-release
echo "os=$PRETTY_NAME kernel=$(uname -r)"
ssh -V 2>&1
echo "new launcher: $("$NEW_CCD" -version)"
echo "released launcher: $("$OLD_CCD" -version)"
[ "$FRESH_READY" -eq 1 ] && echo "private-style launcher: $("$PRIV_CCD" -version) (harness server profile injected)"

# ---------------------------------------------------------------- setup ----
echo "== setup =="
useradd -m -d "$ROOT/home/tunnel" -s /usr/sbin/nologin "$TUNNEL_USER"
useradd -m -d "$ROOT/home/mgmt" -s /bin/bash "$MGMT_USER"
install -d -m 700 -o "$TUNNEL_USER" -g "$TUNNEL_USER" "$ROOT/home/tunnel/.ssh"
: >"$TUNNEL_KEYS"
chown "$TUNNEL_USER:$TUNNEL_USER" "$TUNNEL_KEYS"
chmod 600 "$TUNNEL_KEYS"
# Existing devices, exactly as CCD-Admin 2) writes them.
for d in old1 old2; do
	ssh-keygen -q -t ed25519 -N '' -C "dev-$d" -f "$ROOT/dev-$d"
	printf '%s%s\n' "$RESTRICT" "$(cat "$ROOT/dev-$d.pub")" >>"$TUNNEL_KEYS"
done
cp -p "$TUNNEL_KEYS" "$ROOT/baseline/tunnel_keys"
BASE_SIZE=$(stat -c %s "$ROOT/baseline/tunnel_keys")

# The server's host key and certificate: the ones the private-style launcher
# was built with when they were supplied, fresh throwaway ones otherwise.
if [ "$FRESH_READY" -eq 1 ]; then
	install -m 600 "$PKI_SRC/ssh_host_ed25519_key" "$ROOT/ssh_host_ed25519_key"
	install -m 644 "$PKI_SRC/ssh_host_ed25519_key.pub" "$ROOT/ssh_host_ed25519_key.pub"
	install -m 600 "$PKI_SRC/tls.key" "$ROOT/tls.key"
	install -m 644 "$PKI_SRC/tls.crt" "$ROOT/tls.crt"
else
	ssh-keygen -q -t ed25519 -N '' -C harness-host -f "$ROOT/ssh_host_ed25519_key"
fi
KHLINE="[127.0.0.1]:$PORT $(cat "$ROOT/ssh_host_ed25519_key.pub")"
printf '%s\n' "$KHLINE" >"$KH"
useradd -m -d "$DEV_HOME" -s /bin/bash "$DEV_USER"
install -d -m 700 -o "$DEV_USER" -g "$DEV_USER" "$DEV_HOME/.ssh"
install -m 644 -o "$DEV_USER" -g "$DEV_USER" "$KH" "$DEV_HOME/.ssh/known_hosts"
useradd -m -d "$PUBLIC_HOME" -s /bin/bash "$PUBLIC_USER"
useradd -m -d "$FRESH_HOME" -s /bin/bash "$FRESH_USER"

cat >"$ROOT/sshd_config" <<EOF
# harness baseline: the shape of the production sshd configuration
Port $PORT
ListenAddress 127.0.0.1
HostKey $ROOT/ssh_host_ed25519_key
PidFile $ROOT/sshd.pid
AuthorizedKeysFile .ssh/authorized_keys
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
UsePAM yes
Subsystem sftp /usr/lib/openssh/sftp-server
X11Forwarding no
PrintMotd no

# CCD tunnel-only account
Match User $TUNNEL_USER
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:$TLS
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
    AuthenticationMethods publickey
EOF
cp -p "$ROOT/sshd_config" "$ROOT/baseline/sshd_config"
eff() { /usr/sbin/sshd -T -f "$ROOT/sshd_config" -C "user=$1,host=localhost,addr=127.0.0.1"; }
eff "$TUNNEL_USER" >"$ROOT/baseline/eff_tunnel"
eff "$MGMT_USER" >"$ROOT/baseline/eff_mgmt"

# reload.sh stands in for "systemctl reload ssh" in the rendered scripts.
printf '#!/bin/bash\nkill -HUP "$(cat %s/sshd.pid)"\n' "$ROOT" >"$ROOT/bin/reload.sh"
chmod 755 "$ROOT/bin/reload.sh"
cp -p "$ROOT/bin/reload.sh" "$ROOT/reload.sh.good"

/usr/sbin/sshd -D -f "$ROOT/sshd_config" -E "$ROOT/sshd.log" ${LOGLEVEL:+-o "LogLevel=$LOGLEVEL"} &
echo $! >"$ROOT/pids/sshd.launcher"
for _ in $(seq 50); do ss -ltn | grep -qE "127\.0\.0\.1:$PORT " && break; sleep 0.1; done
ss -ltn | grep -qE "127\.0\.0\.1:$PORT " || { echo "sshd did not start"; cat "$ROOT/sshd.log"; exit 2; }
echo "sshd listening on 127.0.0.1:$PORT"

# mock CCDT control service: TLS on the loopback port the tunnel forwards to
[ -f "$ROOT/tls.crt" ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout "$ROOT/tls.key" -out "$ROOT/tls.crt" -days 2 \
	-subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
CERT_FP=$(openssl x509 -in "$ROOT/tls.crt" -outform DER | sha256sum | cut -d' ' -f1)
cat >"$ROOT/tls_server.py" <<'PY'
import http.server, json, ssl, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/health":
            self.send_response(404); self.end_headers(); return
        body = json.dumps({"status": "ok", "protocolVersion": 32, "adapter": "claude"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
srv = http.server.HTTPServer(("127.0.0.1", 8787), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
python3 "$ROOT/tls_server.py" "$ROOT/tls.crt" "$ROOT/tls.key" &
echo $! >"$ROOT/pids/tls"
for _ in $(seq 50); do curl -sk --max-time 1 https://127.0.0.1:$TLS/health >/dev/null 2>&1 && break; sleep 0.1; done
curl -sk --max-time 2 https://127.0.0.1:$TLS/health | grep -q '"protocolVersion": *32' || { echo "mock TLS service did not start"; exit 2; }

cat >"$ROOT/mock-ccdt" <<'SH'
#!/bin/sh
case "${1:-}" in --version) echo "ccdt v0.3.25" ;; esac
SH
chmod 755 "$ROOT/mock-ccdt"

SSHOPTS=(-o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$KH" -o BatchMode=yes -o UpdateHostKeys=no -o ConnectTimeout=10)
E="$ENROLL_USER@127.0.0.1"

# --------------------------------------------------------------- helpers ----
# prefix_intact: the bytes that existed at the start are still there,
# unchanged, at the start of the file (devices can only have been appended).
prefix_intact() { head -c "$BASE_SIZE" "$TUNNEL_KEYS" | cmp -s - "$ROOT/baseline/tunnel_keys"; }
same_as() { cmp -s "$1" "$2"; }
lines() { wc -l <"$TUNNEL_KEYS"; }
code_field() { awk -F'\t' -v n="$1" -v f="$2" '$1 == n { print $f }' "$SCRIPTS/codes.tsv"; }
write_config() {
	cat >"$1/.ccd/config.json" <<EOF
{
  "ssh_mode": "ssh",
  "ssh_host": "127.0.0.1",
  "ssh_port": "$PORT",
  "ssh_user": "$TUNNEL_USER",
  "ssh_key": "$1/.ssh/k",
  "server_port": "$TLS",
  "local_bind_port": "18787",
  "server_url": "wss://127.0.0.1:18787/ws",
  "cert_sha256": "$CERT_FP",
  "expected_ccdt_version": "0.3.25",
  "release_repo": "sun168567/cc-desk-tunnel",
  "release_version": "0.3.25",
  "setup_state": "ready",
  "update_check": false
}
EOF
}

# conn_home KEY : an isolated HOME for a released-launcher tunnel run
conn_home() {
	local h="$ROOT/conn-$1"
	mkdir -p "$h/.ssh" "$h/.ccd" "$h/.local/bin"
	cp "$ROOT/mock-ccdt" "$h/.local/bin/ccdt"
	cp "$2" "$h/.ssh/k"
	cp "$2.pub" "$h/.ssh/k.pub"
	chmod 600 "$h/.ssh/k"
	write_config "$h"
	chown -R "$DEV_USER:$DEV_USER" "$h"
	echo "$h"
}

# tunnel_ok KEY : the RELEASED launcher builds a tunnel with KEY and verifies
# the TLS fingerprint and protocol through it. This is how a device that was
# set up before this feature connects.
tunnel_ok() {
	local h out rc
	h=$(conn_home "c$RANDOM" "$1")
	out=$(runuser -u "$DEV_USER" -- env HOME="$h" "$OLD_CCD" -v 2>&1)
	rc=$?
	if [ $rc -eq 0 ] && echo "$out" | grep -q "verify-only"; then
		return 0
	fi
	echo "    released launcher -v rc=$rc: $(echo "$out" | grep -v '^\s*$' | tail -4 | tr '\n' '|')"
	return 1
}

# act_home NAME : an isolated HOME for a new-launcher activation
act_home() {
	local h="$ROOT/act-$1"
	mkdir -p "$h/.ssh" "$h/.ccd"
	cat >"$h/.ccd/config.json" <<EOF
{"ssh_mode":"ssh","ssh_host":"127.0.0.1","ssh_port":"$PORT","ssh_user":"$TUNNEL_USER","enroll_user":"$ENROLL_USER","server_port":"$TLS","cert_sha256":"$CERT_FP","expected_ccdt_version":"0.3.25"}
EOF
	chown -R "$DEV_USER:$DEV_USER" "$h"
	echo "$h"
}
# activate HOME NAME CODE : the NEW launcher generates its own key and
# registers it, exactly as a new device does.
activate() { runuser -u "$DEV_USER" -- env HOME="$1" "$NEW_CCD" -activate <<<"$2"$'\n'"$3"; }
devkey() { echo "$1/.ssh/ccd_tunnel_ed25519"; }
# fresh_config HOME USER : all a new device has after confirming the pre-set
# connection parameters: no host key, no device key.
fresh_config() {
	mkdir -p "$1/.ccd"
	cat >"$1/.ccd/config.json" <<EOF
{"ssh_mode":"ssh","ssh_host":"127.0.0.1","ssh_port":"$PORT","ssh_user":"$TUNNEL_USER","enroll_user":"$ENROLL_USER","server_port":"$TLS","cert_sha256":"$CERT_FP","expected_ccdt_version":"0.3.25"}
EOF
	chown -R "$2:$2" "$1/.ccd"
}


# Preserve the same device home across binary replacement; never reactivate.
profile_snapshot() {
 python3 - "$1" "$2" "$3" <<'PY'
import hashlib,json,os,sys
home,key,baseline=sys.argv[1:]
config=home+"/.ccd/config.json"
original=json.load(open(baseline))
current=json.load(open(config))
projected={k:current[k] for k in original}
print("config original values",hashlib.sha256(json.dumps(projected,sort_keys=True).encode()).hexdigest())
print("config permissions",oct(os.stat(config).st_mode&0o777))
for p in [key,key+".pub",home+"/.ssh/known_hosts",home+"/.config/ccdt/config.json"]:
 print(os.path.relpath(p,home),oct(os.stat(p).st_mode&0o777),hashlib.sha256(open(p,"rb").read()).hexdigest())
PY
}
same_home_verify() {
 local out rc
 out=$(runuser -u "$1" -- env HOME="$2" "$3" -v 2>&1); rc=$?
 [ "$rc" -eq 0 ] && echo "$out" | grep -q 'verify-only'
}
switch_public() {
 local user=$1 h=$2 key=$3 label=$4
 mkdir -p "$h/.config/ccdt"
 printf '%s\n' '{"test_only_session":"unchanged","device_id":"loopback-regression"}' >"$h/.config/ccdt/config.json"
 chmod 600 "$h/.config/ccdt/config.json"
 chown -R "$user:$user" "$h/.config"
 cp "$h/.ccd/config.json" "$ROOT/baseline/$label.config"
 profile_snapshot "$h" "$key" "$ROOT/baseline/$label.config" >"$ROOT/baseline/$label.profile"
 if [ "$label" = old-private ]; then cp "$OLD_CCD" "$h/ccd"; else cp "$PRIV_CCD" "$h/ccd"; fi
 chmod 755 "$h/ccd"
 chown "$user:$user" "$h/ccd"
 if [ "$label" = new-private ]; then
  # Equal versions intentionally do not self-update; switch the offline build,
  # then exercise the public updater with a strictly newer signed version.
  cp "$NEW_CCD" "$h/ccd"
  ok "R9 $label same-version offline switch to public"
 elif [ -n "$UPDATE_SRC" ]; then
  local driver=update-new
  [ "$label" = old-private ] && driver=update-old
  if runuser -u "$user" -- env HOME="$h" CCD_TEST_UPDATE_TARGET="$h/ccd" CCD_TEST_UPDATE_SOURCE="$NEW_CCD" "$ROOT/bin/$driver" -test.run '^TestHarnessPublicUpdate$' -test.v >"$ROOT/$label.update.log" 2>&1; then ok "R9 $label signed HTTPS self-update to public"; else bad "R9 $label self-update"; cat "$ROOT/$label.update.log"; fi
 else
  notrun "R9 $label actual self-update driver missing"
  cp "$NEW_CCD" "$h/ccd"
 fi
 if same_home_verify "$user" "$h" "$h/ccd"; then ok "R9 $label connects with public binary in same HOME"; else bad "R9 $label public connection"; fi
 if [ -n "$UPDATE_SRC" ]; then
  if runuser -u "$user" -- env HOME="$h" CCD_TEST_UPDATE_TARGET="$h/ccd" CCD_TEST_UPDATE_SOURCE="$ROOT/bin/ccd-next-linux-amd64" "$ROOT/bin/update-new" -test.run '^TestHarnessPublicUpdate$' -test.v >"$ROOT/$label.next-update.log" 2>&1; then ok "R9 $label public build accepts subsequent signed update"; else bad "R9 $label subsequent update"; cat "$ROOT/$label.next-update.log"; fi
  if same_home_verify "$user" "$h" "$h/ccd"; then ok "R9 $label connects after subsequent update"; else bad "R9 $label subsequent connection"; fi
 fi
 profile_snapshot "$h" "$key" "$ROOT/baseline/$label.config" >"$ROOT/$label.profile"
 if cmp -s "$ROOT/baseline/$label.profile" "$ROOT/$label.profile"; then ok "R9 $label config, keys, SSH trust, TLS pin and permissions unchanged"; else bad "R9 $label profile changed"; fi
}

# ---------------------------------------------------- before enabling ----
echo "== before enabling =="

# Released binary -setup writes config without connecting; every connection
# field is explicitly replaced with the isolated loopback fixture.
H_MIG=$(conn_home migration "$ROOT/dev-old1")
rm "$H_MIG/.ccd/config.json"
if printf '%s\n' ssh 127.0.0.1 "$PORT" "$TUNNEL_USER" "$H_MIG/.ssh/k" "$TLS" "wss://127.0.0.1:18787/ws" "$CERT_FP" 0.3.25 0.3.25 | runuser -u "$DEV_USER" -- env HOME="$H_MIG" "$OLD_CCD" -setup >"$ROOT/old-setup.log" 2>&1; then
 ok "R9 released private v1.6.5 initializes configuration"
else bad "R9 released private v1.6.5 initializes configuration"; fi
python3 - "$H_MIG" <<'PY'
import json,sys
p=sys.argv[1]+"/.ccd/config.json"
v=json.load(open(p)); v.update(local_bind_port="18787",update_check=False)
with open(p,"w") as f: json.dump(v,f)
PY
install -m 644 -o "$DEV_USER" -g "$DEV_USER" "$KH" "$H_MIG/.ssh/known_hosts"
if same_home_verify "$DEV_USER" "$H_MIG" "$OLD_CCD"; then ok "R9 initialized v1.6.5 connects"; else bad "R9 initialized v1.6.5 connects"; fi
switch_public "$DEV_USER" "$H_MIG" "$H_MIG/.ssh/k" old-private

if tunnel_ok "$ROOT/dev-old1"; then ok "R3 released v1.6.5 launcher builds its tunnel (before)"; else bad "R3 released v1.6.5 launcher builds its tunnel (before)"; fi
expect_fail "R7 tunnel account cannot run a session (before)" timeout 20 ssh "${SSHOPTS[@]}" -i "$ROOT/dev-old1" -p "$PORT" "$TUNNEL_USER@127.0.0.1" true

# A connection that stays open across the reload, like a device mid-session.
ssh "${SSHOPTS[@]}" -i "$ROOT/dev-old2" -p "$PORT" -N -L 127.0.0.1:18788:127.0.0.1:$TLS -o ExitOnForwardFailure=yes "$TUNNEL_USER@127.0.0.1" &
echo $! >"$ROOT/pids/longlived"
for _ in $(seq 50); do curl -sk --max-time 1 https://127.0.0.1:18788/health >/dev/null 2>&1 && break; sleep 0.1; done
expect_ok "R3 long-lived tunnel works before enabling" curl -sk --max-time 3 https://127.0.0.1:18788/health

# -------------------------------------------------------------- enabling ----
echo "== enabling =="
OUT=$(bash "$SCRIPTS/enable.sh" 2>&1); RC=$?
echo "$OUT" | sed 's/^/    /'
if [ $RC -eq 0 ] && echo "$OUT" | grep -qx 'CCD_ENROLL_OK'; then ok "enable script reports CCD_ENROLL_OK"; else bad "enable script reports CCD_ENROLL_OK (rc=$RC)"; fi

# R1: existing device entries are byte for byte identical
if same_as "$TUNNEL_KEYS" "$ROOT/baseline/tunnel_keys"; then ok "R1 device entries byte for byte identical after enabling"; else bad "R1 device entries byte for byte identical after enabling"; fi
# R2: effective sshd configuration of the tunnel and the management account
eff "$TUNNEL_USER" >"$ROOT/eff_tunnel.after"
eff "$MGMT_USER" >"$ROOT/eff_mgmt.after"
if same_as "$ROOT/baseline/eff_tunnel" "$ROOT/eff_tunnel.after"; then ok "R2 tunnel account sshd effective configuration identical"; else bad "R2 tunnel account sshd effective configuration identical"; diff "$ROOT/baseline/eff_tunnel" "$ROOT/eff_tunnel.after" | head; fi
if same_as "$ROOT/baseline/eff_mgmt" "$ROOT/eff_mgmt.after"; then ok "R2 management account sshd effective configuration identical"; else bad "R2 management account sshd effective configuration identical"; diff "$ROOT/baseline/eff_mgmt" "$ROOT/eff_mgmt.after" | head; fi
if diff "$ROOT/baseline/sshd_config" "$ROOT/sshd_config" | grep -q '^> Match User '"$ENROLL_USER"'$' && [ "$(diff "$ROOT/baseline/sshd_config" "$ROOT/sshd_config" | grep -c '^<')" -eq 0 ]; then
	ok "R2 sshd_config gained one block and lost nothing"
else
	bad "R2 sshd_config gained one block and lost nothing"
fi
# R3: existing devices and the open connection are unaffected
if tunnel_ok "$ROOT/dev-old1"; then ok "R3 released v1.6.5 launcher builds its tunnel (after)"; else bad "R3 released v1.6.5 launcher builds its tunnel (after)"; fi
if tunnel_ok "$ROOT/dev-old2"; then ok "R3 second existing device builds its tunnel (after)"; else bad "R3 second existing device builds its tunnel (after)"; fi
expect_ok "R3 long-lived tunnel still works after reload" curl -sk --max-time 3 https://127.0.0.1:18788/health
expect_fail "R7 tunnel account cannot run a session (after)" timeout 20 ssh "${SSHOPTS[@]}" -i "$ROOT/dev-old1" -p "$PORT" "$TUNNEL_USER@127.0.0.1" true

# R8: the enrollment account's effective configuration and file ownership
EFF_ENROLL=$(eff "$ENROLL_USER")
for kv in "permittty no" "allowtcpforwarding no" "disableforwarding yes" "passwordauthentication no" "kbdinteractiveauthentication no" "authenticationmethods publickey" "maxsessions 1" "permittunnel no" "x11forwarding no" "allowagentforwarding no" "pubkeyauthentication yes"; do
	if echo "$EFF_ENROLL" | grep -qx "$kv"; then ok "R8 sshd: $kv"; else bad "R8 sshd: $kv (got: $(echo "$EFF_ENROLL" | grep "^${kv%% *}")"; fi
done
ENROLL_HOME="$ROOT/home/enroll"
GRP="$(id -gn "$ENROLL_USER")"
[ "$(stat -c '%U:%G %a' "$ENROLL_KEYS")" = "root:$GRP 640" ] && ok "R8 code file is root-owned and readable by the account's group only (0640)" || bad "R8 code file is root-owned and readable by the account's group only (0640) (got $(stat -c '%U:%G %a' "$ENROLL_KEYS"), group $GRP)"
# sshd opens a user's authorized_keys as that user: without read access for
# the account every code would be refused.
expect_ok "R8 the enrollment account can read the code file" su -s /bin/sh "$ENROLL_USER" -c "cat '$ENROLL_KEYS'"
[ "$(stat -c '%U:%G %a' "$ENROLL_HOME/.ssh")" = "root:root 755" ] && ok "R8 code directory is root-owned" || bad "R8 code directory is root-owned (got $(stat -c '%U:%G %a' "$ENROLL_HOME/.ssh"))"
[ "$(stat -c '%U:%G %a' "$ENROLL_HOME")" = "root:root 755" ] && ok "R8 enrollment home is root-owned" || bad "R8 enrollment home is root-owned (got $(stat -c '%U:%G %a' "$ENROLL_HOME"))"
# "*" matches no password, and unlike a locked "!" it is not refused by an sshd
# that runs without PAM.
[ "$(getent shadow "$ENROLL_USER" | cut -d: -f2)" = '*' ] && ok "R8 enrollment account has an unmatched password, not a locked one" || bad "R8 enrollment account has an unmatched password, not a locked one (got $(getent shadow "$ENROLL_USER" | cut -d: -f2 | cut -c1-2))"
[ "$(stat -c '%U:%G %a' "$HELP")" = "root:root 755" ] && ok "R8 helper is root:root 755" || bad "R8 helper is root:root 755 (got $(stat -c '%U:%G %a' "$HELP"))"
[ "$(stat -c '%U:%G %a' "$SUDOERS")" = "root:root 440" ] && ok "R8 sudoers file is root:root 440" || bad "R8 sudoers file is root:root 440 (got $(stat -c '%U:%G %a' "$SUDOERS"))"
[ "$(cat "$SUDOERS")" = "$ENROLL_USER ALL=(root) NOPASSWD: $HELP *" ] && ok "R8 sudoers allows exactly the helper" || bad "R8 sudoers allows exactly the helper (got: $(cat "$SUDOERS"))"
if sudo -l -U "$ENROLL_USER" 2>/dev/null | grep -Fq "$HELP" && ! sudo -l -U "$ENROLL_USER" 2>/dev/null | grep -qE '\(ALL\)|\(ALL, |NOPASSWD: /usr/bin|NOPASSWD: /bin'; then ok "R8 sudo -l lists only the helper"; else bad "R8 sudo -l lists only the helper"; sudo -l -U "$ENROLL_USER"; fi
expect_fail "R8 enrollment account cannot write the code file" su -s /bin/sh "$ENROLL_USER" -c "echo x >>'$ENROLL_KEYS'"
expect_fail "R8 enrollment account cannot truncate the code file" su -s /bin/sh "$ENROLL_USER" -c ": >'$ENROLL_KEYS'"
expect_fail "R8 enrollment account cannot replace the code file" su -s /bin/sh "$ENROLL_USER" -c "mv '$ENROLL_KEYS' '$ENROLL_KEYS.x'"
expect_fail "R8 enrollment account cannot delete the code file" su -s /bin/sh "$ENROLL_USER" -c "rm -f '$ENROLL_KEYS'"
expect_fail "R8 enrollment account cannot add a file next to the code file" su -s /bin/sh "$ENROLL_USER" -c "touch '$ENROLL_HOME/.ssh/own'"
expect_fail "R8 enrollment account cannot move the code directory" su -s /bin/sh "$ENROLL_USER" -c "mv '$ENROLL_HOME/.ssh' '$ENROLL_HOME/.ssh.moved'"
expect_fail "R8 enrollment account cannot write its home directory" su -s /bin/sh "$ENROLL_USER" -c "touch '$ENROLL_HOME/own'"
expect_fail "R8 enrollment account cannot run arbitrary commands with sudo" su -s /bin/sh "$ENROLL_USER" -c "sudo -n id"
O=$(su -s /bin/sh "$ENROLL_USER" -c "sudo -n $HELP x y" </dev/null 2>&1)
if echo "$O" | grep -qx 'ERR bad-args'; then ok "R8 extra sudo arguments are refused by the helper"; else bad "R8 extra sudo arguments are refused by the helper -> $O"; fi
expect_ok "R8 enrollment account may run exactly the helper" su -s /bin/sh "$ENROLL_USER" -c "sudo -n -l $HELP"

# idempotent: a second run changes nothing
cp -p "$ROOT/sshd_config" "$ROOT/sshd_config.once"
OUT2=$(bash "$SCRIPTS/enable.sh" 2>&1); RC2=$?
if [ $RC2 -eq 0 ] && echo "$OUT2" | grep -qx 'CCD_ENROLL_OK' && same_as "$ROOT/sshd_config" "$ROOT/sshd_config.once"; then ok "R6 enabling twice is idempotent"; else bad "R6 enabling twice is idempotent (rc=$RC2)"; fi
[ "$(grep -c "^Match User $ENROLL_USER\$" "$ROOT/sshd_config")" -eq 1 ] && ok "R6 exactly one Match block for the enrollment account" || bad "R6 exactly one Match block for the enrollment account"
if tunnel_ok "$ROOT/dev-old1"; then ok "R3 devices connect after the repeated enable"; else bad "R3 devices connect after the repeated enable"; fi

# ------------------------------------------------------ new device joins ----
# ------------------------------------- a device that trusts nothing yet ----
echo "== a brand-new device: no host key, no device key =="
# EXTRA counts the device the fresh-device checks add, so that the line counts
# below hold whether or not those checks ran.
EXTRA=0
if [ "$FRESH_READY" -eq 1 ]; then
	# A plain build carries no pinned host key. It must refuse to connect, say
	# why, add nothing, and leave the code unused: a host key is never accepted
	# on the user's behalf.
	fresh_config "$PUBLIC_HOME" "$PUBLIC_USER"
	expect_ok "issue code 9 for a device without a pinned host key" bash "$SCRIPTS/issue-9.sh"
	OUTN=$(runuser -u "$PUBLIC_USER" -- env HOME="$PUBLIC_HOME" "$NEW_CCD" -activate <<<"public-pc"$'\n'"$(code_field 9 2)" 2>&1); RCN=$?
	if [ $RCN -ne 0 ] && echo "$OUTN" | grep -q '主机密钥' && [ ! -e "$PUBLIC_HOME/.ssh/known_hosts" ]; then ok "a build without a pinned host key refuses to connect, says why and accepts nothing"; else bad "a build without a pinned host key refuses to connect, says why and accepts nothing (rc=$RCN): $(echo "$OUTN" | grep '^\[' | tail -2 | tr '\n' '|')"; fi
	[ "$(lines)" -eq 2 ] && ok "R6 the refused attempt added no device" || bad "R6 the refused attempt added no device ($(lines) lines)"
	grep -qF " ccd-code-$(code_field 9 4) " "$ENROLL_KEYS" && ok "the refused attempt did not consume the code" || bad "the refused attempt did not consume the code"

	# The build devices receive carries the operator's pinned host key: this is
	# the first connection the device ever makes.
	fresh_config "$FRESH_HOME" "$FRESH_USER"
	[ ! -e "$FRESH_HOME/.ssh/known_hosts" ] && [ ! -e "$(devkey "$FRESH_HOME")" ] && ok "fresh device trusts no host key and has no device key" || bad "fresh device trusts no host key and has no device key"
	expect_ok "issue code 10 for the fresh device" bash "$SCRIPTS/issue-10.sh"
	OUTN=$(runuser -u "$FRESH_USER" -- env HOME="$FRESH_HOME" "$PRIV_CCD" -activate <<<"fresh-pc"$'\n'"$(code_field 10 2)" 2>&1); RCN=$?
	if [ $RCN -eq 0 ] && echo "$OUTN" | grep -q '设备已激活：fresh-pc' && echo "$OUTN" | grep -q 'host key pinned'; then ok "a new device pins the server host key and registers with nothing set up beforehand"; else bad "a new device pins the server host key and registers with nothing set up beforehand (rc=$RCN): $(echo "$OUTN" | grep '^\[' | tail -3 | tr '\n' '|')"; fi
	[ "$(cat "$FRESH_HOME/.ssh/known_hosts" 2>/dev/null)" = "$KHLINE" ] && ok "exactly the operator's host key line was pinned" || bad "exactly the operator's host key line was pinned (got: $(cat "$FRESH_HOME/.ssh/known_hosts" 2>/dev/null | cut -c1-60))"
	grep -q "ccd_tunnel_ed25519" "$FRESH_HOME/.ccd/config.json" && ok "the device key path was saved in the configuration" || bad "the device key path was saved in the configuration"
	grep -qxF -- "${RESTRICT}ssh-ed25519 $(awk '{print $2}' "$(devkey "$FRESH_HOME").pub" 2>/dev/null) fresh-pc" "$TUNNEL_KEYS" && ok "the fresh device's line carries the tunnel restrictions" || bad "the fresh device's line carries the tunnel restrictions"
	if tunnel_ok "$(devkey "$FRESH_HOME")"; then ok "R3 the fresh device connects with the released launcher"; else bad "R3 the fresh device connects with the released launcher"; fi

 mkdir -p "$FRESH_HOME/.local/bin"
 cp "$ROOT/mock-ccdt" "$FRESH_HOME/.local/bin/ccdt"
 python3 - "$FRESH_HOME" <<'PY'
import json,sys
p=sys.argv[1]+"/.ccd/config.json"
v=json.load(open(p)); v.update(local_bind_port="18787",server_url="wss://127.0.0.1:18787/ws",update_check=False)
with open(p,"w") as f: json.dump(v,f)
PY
 chown -R "$FRESH_USER:$FRESH_USER" "$FRESH_HOME/.local" "$FRESH_HOME/.ccd"
 if same_home_verify "$FRESH_USER" "$FRESH_HOME" "$PRIV_CCD"; then ok "R9 activated private device connects"; else bad "R9 activated private device connects"; fi
 switch_public "$FRESH_USER" "$FRESH_HOME" "$(devkey "$FRESH_HOME")" new-private

	[ "$(lines)" -eq 3 ] && ok "exactly one line was added for the fresh device" && EXTRA=1 || bad "exactly one line was added for the fresh device ($(lines) lines)"
else
	notrun "fresh-device checks: the private-style launcher and its keys were not supplied"
fi

echo "== a new device registers with a code =="
H_A=$(act_home A)
expect_ok "issue code 1" bash "$SCRIPTS/issue-1.sh"
CODE1=$(code_field 1 2)
ID1=$(code_field 1 4)
OUTA=$(activate "$H_A" lab-pc "$CODE1" 2>&1); RCA=$?
if [ $RCA -eq 0 ] && echo "$OUTA" | grep -q '设备已激活：lab-pc'; then ok "new launcher registers a new device"; else bad "new launcher registers a new device (rc=$RCA): $(echo "$OUTA" | grep '^\[' | tail -2)"; fi
KEY_A=$(devkey "$H_A")
BLOB_A=$(awk '{print $2}' "$KEY_A.pub" 2>/dev/null)
grep -qxF -- "${RESTRICT}ssh-ed25519 $BLOB_A lab-pc" "$TUNNEL_KEYS" && ok "device line carries the tunnel restrictions and the device name" || bad "device line carries the tunnel restrictions and the device name"
prefix_intact && ok "R6 existing entries unchanged after a successful registration" || bad "R6 existing entries unchanged after a successful registration"
[ "$(lines)" -eq $((3+EXTRA)) ] && ok "exactly one line was added" || bad "exactly one line was added ($(lines) lines)"
grep -qF " enrolled $ID1 lab-pc " "$ROOT/var/enroll.log" && ok "enrollment recorded" || bad "enrollment recorded"
grep -qF "ccd-code-$ID1" "$ENROLL_KEYS" && bad "used code removed from the code file" || ok "used code removed from the code file"
if tunnel_ok "$KEY_A"; then ok "R3/R4 the newly registered device connects with the released launcher"; else bad "R3/R4 the newly registered device connects with the released launcher"; fi

# the same code cannot register anything else
H_B=$(act_home B)
OUTB=$(activate "$H_B" other-pc "$CODE1" 2>&1); RCB=$?
if [ $RCB -ne 0 ] && echo "$OUTB" | grep -q '无效、已被使用或已过期'; then ok "R4 a used code is refused"; else bad "R4 a used code is refused (rc=$RCB)"; fi
[ "$(lines)" -eq $((3+EXTRA)) ] && ok "R6 a refused registration adds nothing" || bad "R6 a refused registration adds nothing"
cp -p "$TUNNEL_KEYS" "$ROOT/tunnel_keys.three"

# ------------------------------------------- R7 permission isolation ----
echo "== what a valid code can and cannot do =="
expect_ok "issue code 2 for the isolation tests" bash "$SCRIPTS/issue-2.sh"
KEY2="$ROOT/codekey-2"
cp "$SCRIPTS/codekey-2" "$KEY2" && chmod 600 "$KEY2"
O=$(ssh "${SSHOPTS[@]}" -i "$KEY2" -p "$PORT" "$E" 'id; echo SHELL-RAN' </dev/null 2>&1); RC=$?
if [ $RC -ne 0 ] && ! echo "$O" | grep -q 'uid=' && ! echo "$O" | grep -q 'SHELL-RAN' && echo "$O" | grep -qx 'ERR no-input'; then ok "R7 a client-chosen command is never executed"; else bad "R7 a client-chosen command is never executed (rc=$RC): $(echo "$O" | head -3)"; fi
O=$(ssh "${SSHOPTS[@]}" -i "$KEY2" -p "$PORT" "$E" </dev/null 2>&1); RC=$?
if [ $RC -ne 0 ] && ! echo "$O" | grep -q 'uid=' && echo "$O" | grep -qx 'ERR no-input'; then ok "R7 no shell: an empty session only reaches the enrollment script"; else bad "R7 no shell: an empty session only reaches the enrollment script (rc=$RC): $(echo "$O" | head -3)"; fi
O=$(ssh -tt "${SSHOPTS[@]}" -i "$KEY2" -p "$PORT" "$E" </dev/null 2>&1); RC=$?
if [ $RC -ne 0 ] && echo "$O" | grep -qi 'PTY allocation request failed'; then ok "R7 no PTY is granted"; else bad "R7 no PTY is granted (rc=$RC): $(echo "$O" | head -2)"; fi
O=$(echo ls | timeout 25 sftp -i "$KEY2" -P "$PORT" "${SSHOPTS[@]}" "$E" 2>&1); RC=$?
if [ $RC -ne 0 ] && ! echo "$O" | grep -q 'Remote working directory'; then ok "R7 SFTP is not available"; else bad "R7 SFTP is not available (rc=$RC): $(echo "$O" | head -2)"; fi
echo payload >"$ROOT/tmp/payload"
O=$(timeout 25 scp -i "$KEY2" -P "$PORT" "${SSHOPTS[@]}" "$ROOT/tmp/payload" "$E:$ROOT/tmp/received" 2>&1); RC=$?
if [ $RC -ne 0 ] && [ ! -e "$ROOT/tmp/received" ]; then ok "R7 SCP cannot upload"; else bad "R7 SCP cannot upload (rc=$RC): $(echo "$O" | head -2)"; fi
O=$(timeout 25 scp -i "$KEY2" -P "$PORT" "${SSHOPTS[@]}" "$E:$ROOT/scripts/helper.sh" "$ROOT/tmp/stolen" 2>&1); RC=$?
if [ $RC -ne 0 ] && [ ! -e "$ROOT/tmp/stolen" ]; then ok "R7 SCP cannot download"; else bad "R7 SCP cannot download (rc=$RC): $(echo "$O" | head -2)"; fi
timeout 15 ssh "${SSHOPTS[@]}" -i "$KEY2" -p "$PORT" -N -L 127.0.0.1:18799:127.0.0.1:$TLS "$E" 2>"$ROOT/fwd.err" &
echo $! >"$ROOT/pids/fwd"
sleep 1.5
expect_fail "R7 local port forwarding does not reach the service" curl -sk --max-time 4 https://127.0.0.1:18799/health
kill "$(cat "$ROOT/pids/fwd")" 2>/dev/null
expect_fail "R7 remote port forwarding is refused" timeout 20 ssh "${SSHOPTS[@]}" -i "$KEY2" -p "$PORT" -N -R 127.0.0.1:18798:127.0.0.1:$TLS -o ExitOnForwardFailure=yes "$E"
O=$(ssh "${SSHOPTS[@]}" -i "$KEY2" -p "$PORT" "$E" 'sudo -n id' </dev/null 2>&1)
if ! echo "$O" | grep -q 'uid='; then ok "R7 sudo is not reachable through the session"; else bad "R7 sudo is not reachable through the session"; fi
grep -qF " ccd-code-$(code_field 2 4) " "$ENROLL_KEYS" && ok "R7 none of the attempts consumed the code" || bad "R7 none of the attempts consumed the code"
same_as "$TUNNEL_KEYS" "$ROOT/tunnel_keys.three" && ok "R6 none of the attempts touched the device file" || bad "R6 none of the attempts touched the device file"

# ------------------------------------------- R6 malformed and failed input ----
echo "== malformed input and failed writes =="
ID2=$(code_field 2 4)
ssh-keygen -q -t ed25519 -N '' -C dev-x -f "$ROOT/dev-x"
GOOD="ssh-ed25519 $(awk '{print $2}' "$ROOT/dev-x.pub") dev-x"
# helper INPUT [ID] : one newline-terminated request, as the launcher sends it
helper() { printf '%s\n' "$1" | bash "$HELP" ${2:-"$ID2"} 2>&1; }
OTHER="ssh-ed25519 $(awk '{print $2}' "$ROOT/dev-x.pub" | tr 'A-Za-z' 'B-ZA-Y')"
for case in "garbage|bad-request" "ssh-rsa AAAA x|bad-request" "ssh-ed25519 AAAA dev-x|bad-request" "${GOOD%dev-x}-lead|bad-request" "${GOOD%dev-x}with space|bad-request" "${GOOD};id|bad-request" "$OTHER|bad-request" "$(printf '%s\n%s\n' "$GOOD" "$GOOD")|extra-input"; do
	IN=${case%%|*}; WANT=${case##*|}
	O=$(helper "$IN")
	if echo "$O" | grep -qx "ERR $WANT"; then ok "helper refuses ($WANT): ${IN:0:44}"; else bad "helper refuses ($WANT): ${IN:0:44} -> $O"; fi
done
O=$(printf '%s\n%s' "$GOOD" "$GOOD" | bash "$HELP" "$ID2" 2>&1)
echo "$O" | grep -qx 'ERR extra-input' && ok "helper refuses a trailing fragment without newline" || bad "helper refuses a trailing fragment without newline -> $O"
O=$(printf '%s' "$GOOD" | bash "$HELP" "$ID2" 2>&1)
echo "$O" | grep -qx 'ERR no-input' && ok "helper refuses a request without its newline" || bad "helper refuses a request without its newline -> $O"
O=$( (printf '%s\n' "$GOOD"; sleep 4) | bash "$HELP" "$ID2" 2>&1)
echo "$O" | grep -qx 'ERR extra-input' && ok "helper refuses when stdin is left open" || bad "helper refuses when stdin is left open -> $O"
O=$(printf '%s' "$(head -c 20000 /dev/zero | tr '\0' 'a')" | bash "$HELP" "$ID2" 2>&1)
echo "$O" | grep -qx 'ERR bad-request' && ok "helper refuses an oversized request" || bad "helper refuses an oversized request -> $O"
O=$(bash "$HELP" "$ID2" </dev/null 2>&1); echo "$O" | grep -qx 'ERR no-input' && ok "helper refuses empty input" || bad "helper refuses empty input -> $O"
O=$(bash "$HELP" </dev/null 2>&1); echo "$O" | grep -qx 'ERR bad-args' && ok "helper refuses a missing id" || bad "helper refuses a missing id -> $O"
O=$(bash "$HELP" "$ID2" extra </dev/null 2>&1); echo "$O" | grep -qx 'ERR bad-args' && ok "helper refuses extra arguments" || bad "helper refuses extra arguments -> $O"
O=$(bash "$HELP" "$(echo "$ID2" | tr 'a-f' 'A-F')" </dev/null 2>&1); echo "$O" | grep -qx 'ERR bad-id' && ok "helper refuses a malformed id" || bad "helper refuses a malformed id -> $O"
O=$(echo "$GOOD" | bash "$HELP" 0000000000000000 2>&1); echo "$O" | grep -qx 'ERR code-used' && ok "helper refuses an unknown id" || bad "helper refuses an unknown id -> $O"
O=$(echo "$GOOD" | su -s /bin/sh "$ENROLL_USER" -c "bash $HELP $ID2" 2>&1); echo "$O" | grep -qx 'ERR not-root' && ok "helper refuses to run unprivileged" || bad "helper refuses to run unprivileged -> $O"
O=$(echo "$GOOD" | bash "$HELP" "$ID1" 2>&1); echo "$O" | grep -qx 'ERR code-used' && ok "helper re-checks under the lock: a consumed id is refused" || bad "helper re-checks under the lock: a consumed id is refused -> $O"
same_as "$TUNNEL_KEYS" "$ROOT/tunnel_keys.three" && prefix_intact && ok "R6 malformed input changed nothing in the device file" || bad "R6 malformed input changed nothing in the device file"
grep -qF " ccd-code-$(code_field 2 4) " "$ENROLL_KEYS" && ok "R6 malformed input did not consume the code" || bad "R6 malformed input did not consume the code"

# a write that fails after the code was consumed: the code comes back
expect_ok "issue code 3" bash "$SCRIPTS/issue-3.sh"
CODE3=$(code_field 3 2)
cp -p "$ENROLL_KEYS" "$ROOT/codes.before-write-fail"
chattr +i "$TUNNEL_KEYS"
H_C=$(act_home C)
OUTC=$(activate "$H_C" dev-c "$CODE3" 2>&1); RCC=$?
chattr -i "$TUNNEL_KEYS"
if [ $RCC -ne 0 ] && echo "$OUTC" | grep -q '激活码已恢复'; then ok "R6 a failed write is reported as restorable"; else bad "R6 a failed write is reported as restorable (rc=$RCC): $(echo "$OUTC" | grep '^\[' | tail -2)"; fi
same_as "$TUNNEL_KEYS" "$ROOT/tunnel_keys.three" && ok "R6 the device file is unchanged after a failed write" || bad "R6 the device file is unchanged after a failed write"
same_as "$ENROLL_KEYS" "$ROOT/codes.before-write-fail" && ok "R6 the code is back, byte for byte" || bad "R6 the code is back, byte for byte"
grep -q ' write-failed [0-9a-f]* [^ ]* [^ ]* restored$' "$ROOT/var/enroll.log" && ok "R6 the failed write is recorded" || bad "R6 the failed write is recorded"
OUTC=$(activate "$H_C" dev-c "$CODE3" 2>&1); RCC=$?
if [ $RCC -eq 0 ] && echo "$OUTC" | grep -q '设备已激活：dev-c'; then ok "R6 the same code succeeds on retry"; else bad "R6 the same code succeeds on retry (rc=$RCC)"; fi
KEY_C=$(devkey "$H_C")
cp -p "$TUNNEL_KEYS" "$ROOT/tunnel_keys.four"

# ------------------------------------------------------ R6 concurrency ----
echo "== concurrent registrations with one code =="
expect_ok "issue code 4" bash "$SCRIPTS/issue-4.sh"
CODE4=$(code_field 4 2)
PIDS=()
for i in 1 2 3 4 5 6 7 8; do
	h=$(act_home "P$i")
	( activate "$h" "par-$i" "$CODE4" >/dev/null 2>&1; echo $? >"$ROOT/pids/par-$i.rc" ) &
	PIDS+=($!)
done
wait "${PIDS[@]}"
SUCC=$(cat "$ROOT"/pids/par-*.rc | grep -c '^0$')
[ "$SUCC" -eq 1 ] && ok "R6 exactly one of eight concurrent registrations succeeds" || bad "R6 exactly one of eight concurrent registrations succeeds (got $SUCC)"
[ "$(lines)" -eq $((5+EXTRA)) ] && ok "R6 exactly one device line resulted" || bad "R6 exactly one device line resulted ($(lines) lines)"
prefix_intact && ok "R6 existing entries unchanged after the race" || bad "R6 existing entries unchanged after the race"
grep -q ' refused [0-9a-f]* [^ ]* code-used$' "$ROOT/var/enroll.log" && ok "R6 the losers were refused under the lock" || bad "R6 the losers were refused under the lock"
for i in 5 6 7; do expect_ok "issue code $i" bash "$SCRIPTS/issue-$i.sh"; done
PIDS=()
for i in 5 6 7; do
	h=$(act_home "Q$i")
	( activate "$h" "seq-$i" "$(code_field $i 2)" >/dev/null 2>&1; echo $? >"$ROOT/pids/seq-$i.rc" ) &
	PIDS+=($!)
done
wait "${PIDS[@]}"
[ "$(cat "$ROOT"/pids/seq-*.rc | grep -c '^0$')" -eq 3 ] && ok "R6 different codes register in parallel" || bad "R6 different codes register in parallel"
[ "$(lines)" -eq $((8+EXTRA)) ] && prefix_intact && ok "R6 eight device lines, original bytes intact" || bad "R6 eight device lines, original bytes intact ($(lines) lines)"
if tunnel_ok "$ROOT/dev-old1" && tunnel_ok "$ROOT/dev-old2"; then ok "R4 existing devices still connect after all of the above"; else bad "R4 existing devices still connect after all of the above"; fi

# --------------------------------------------- R4 expiry, revocation ----
echo "== expired, short-lived and revoked codes =="
OUTX=$(activate "$H_B" late-pc "$(code_field 17 2)" 2>&1); RCX=$?
if [ $RCX -ne 0 ] && echo "$OUTX" | grep -q '无效、已被使用或已过期'; then ok "R4 an already expired code is refused"; else bad "R4 an already expired code is refused (rc=$RCX)"; fi
expect_ok "issue an expired code (the server accepts the line)" bash "$SCRIPTS/issue-18.sh"
O=$(echo "$GOOD" | bash "$HELP" "$(code_field 18 4)" 2>&1)
echo "$O" | grep -qx 'ERR code-expired' && ok "helper re-checks expiry under the lock" || bad "helper re-checks expiry under the lock -> $O"
expect_ok "revoke expired test code 18" bash "$SCRIPTS/revoke-18.sh"
expect_ok "issue a 1-second code" bash "$SCRIPTS/issue-23.sh"
sleep 3
OUTS=$(activate "$H_B" slow-pc "$(code_field 23 2)" 2>&1); RCS=$?
if [ $RCS -ne 0 ] && echo "$OUTS" | grep -q '无效、已被使用或已过期'; then ok "R4 a code stops working at its expiry"; else bad "R4 a code stops working at its expiry (rc=$RCS)"; fi
expect_ok "issue code 8" bash "$SCRIPTS/issue-8.sh"
expect_ok "revoke code 8" bash "$SCRIPTS/revoke-8.sh"
OUTR=$(activate "$H_B" revoked-pc "$(code_field 8 2)" 2>&1); RCR=$?
if [ $RCR -ne 0 ] && echo "$OUTR" | grep -q '无效、已被使用或已过期'; then ok "R4 a revoked code is refused"; else bad "R4 a revoked code is refused (rc=$RCR)"; fi
grep -qF "ccd-code-$(code_field 8 4)" "$ENROLL_KEYS" && bad "R4 a revoked code is gone from the code file" || ok "R4 a revoked code is gone from the code file"
expect_ok "issue permanent code 20" bash "$SCRIPTS/issue-20.sh"
OUTP=$(activate "$H_B" perm-pc "$(code_field 20 2)" 2>&1); RCP=$?
if [ $RCP -eq 0 ] && echo "$OUTP" | grep -q '设备已激活：perm-pc'; then ok "a permanent code works"; else bad "a permanent code works (rc=$RCP)"; fi
LINES_NOW=$(lines)
if tunnel_ok "$ROOT/dev-old1" && tunnel_ok "$KEY_A" && tunnel_ok "$KEY_C"; then ok "R4 devices keep connecting after expiry, revocation and use"; else bad "R4 devices keep connecting after expiry, revocation and use"; fi
[ "$(lines)" -eq "$LINES_NOW" ] && ok "R4 refused codes added no device" || bad "R4 refused codes added no device"

# ------------------------------------------------------------- listing ----
# codes 2 and 9 were issued and never consumed; 1, 3 and 20 were consumed, 8 and 18 revoked, 10 consumed by the fresh device
OUTL=$(bash "$SCRIPTS/list.sh" 2>&1)
if echo "$OUTL" | grep -qx 'CCD_CODES_END' && echo "$OUTL" | grep -qx 'CCD_LOG_END' && echo "$OUTL" | grep -qF 'ccd-code-'"$(code_field 2 4)" && echo "$OUTL" | grep -qF ' enrolled '; then ok "list script returns outstanding codes and the enrollment log"; else bad "list script returns outstanding codes and the enrollment log"; fi
echo "$OUTL" | grep -qF 'ccd-code-'"$(code_field 9 4)" && ok "list script still shows the code of the refused attempt" || bad "list script still shows the code of the refused attempt"
for id in 1 3 20 8 18 $([ "$EXTRA" -eq 1 ] && echo 10); do
	echo "$OUTL" | grep -qF " ccd-code-$(code_field "$id" 4) " && bad "list script no longer shows code $id (consumed or revoked)" || ok "list script no longer shows code $id (consumed or revoked)"
done
echo "$OUTL" | grep -q ' write-failed [0-9a-f]* [^ ]* [^ ]* restored$' && ok "list script surfaces the recovered failure" || bad "list script surfaces the recovered failure"

# -------------------------------------------- R5 rollback, R6 recovery ----
echo "== rollback =="
cp "$ROOT/var/enroll.log" "$ROOT/enroll.log.before-rollback"
cp -p "$TUNNEL_KEYS" "$ROOT/tunnel_keys.pre-rollback"
OUT=$(bash "$SCRIPTS/rollback.sh" 2>&1); RCRB=$?
if [ $RCRB -eq 0 ] && echo "$OUT" | grep -qx 'CCD_ENROLL_ROLLBACK_OK'; then ok "R5 rollback script reports OK"; else bad "R5 rollback script reports OK (rc=$RCRB): $(echo "$OUT" | grep -v '^$' | tail -2)"; fi
same_as "$TUNNEL_KEYS" "$ROOT/tunnel_keys.pre-rollback" && ok "R5 rollback keeps every device, including those enrolled after enabling" || bad "R5 rollback keeps every device, including those enrolled after enabling"
same_as "$ROOT/sshd_config" "$ROOT/baseline/sshd_config" && ok "R5 sshd_config is back to its pre-enabling bytes" || { bad "R5 sshd_config is back to its pre-enabling bytes"; diff "$ROOT/baseline/sshd_config" "$ROOT/sshd_config" | head; }
eff "$TUNNEL_USER" >"$ROOT/eff_tunnel.rolled"
eff "$MGMT_USER" >"$ROOT/eff_mgmt.rolled"
same_as "$ROOT/baseline/eff_tunnel" "$ROOT/eff_tunnel.rolled" && ok "R5 tunnel account effective configuration identical after rollback" || bad "R5 tunnel account effective configuration identical after rollback"
same_as "$ROOT/baseline/eff_mgmt" "$ROOT/eff_mgmt.rolled" && ok "R5 management account effective configuration identical after rollback" || bad "R5 management account effective configuration identical after rollback"
id "$ENROLL_USER" >/dev/null 2>&1 && bad "R5 enrollment account removed" || ok "R5 enrollment account removed"
[ ! -e "$ENROLL_HOME" ] && ok "R5 enrollment home removed" || bad "R5 enrollment home removed"
if [ ! -e "$SUDOERS" ] && [ ! -e "$HELP" ] && [ ! -e "$ROOT/var/enroll.log" ]; then ok "R5 sudoers line, helper and log removed"; else bad "R5 sudoers line, helper and log removed"; fi
if tunnel_ok "$ROOT/dev-old1" && tunnel_ok "$KEY_A" && tunnel_ok "$KEY_C"; then ok "R5 old and new devices connect after rollback"; else bad "R5 old and new devices connect after rollback"; fi
expect_ok "R3 long-lived tunnel still works after the rollback reload" curl -sk --max-time 3 https://127.0.0.1:18788/health
expect_fail "R5 the enrollment account can no longer connect" timeout 20 ssh "${SSHOPTS[@]}" -i "$KEY2" -p "$PORT" "$E" true
echo "$(bash "$SCRIPTS/status.sh" 2>&1)" | grep -q '^CCD_ENROLL_DISABLED ' && ok "status reports disabled after rollback" || bad "status reports disabled after rollback"

echo "== a reload that fails restores sshd_config =="
printf '#!/bin/bash\nexit 1\n' >"$ROOT/bin/reload.sh"
OUT=$(bash "$SCRIPTS/enable.sh" 2>&1); RC=$?
if [ $RC -ne 0 ] && echo "$OUT" | grep -qx 'CCD_ENROLL_FAILED sshd-reload' && echo "$OUT" | grep -qx 'CCD_ENROLL_SSHD_RESTORED'; then ok "R6 a failing reload is reported and undone"; else bad "R6 a failing reload is reported and undone (rc=$RC): $(echo "$OUT" | tail -3)"; fi
same_as "$ROOT/sshd_config" "$ROOT/baseline/sshd_config" && ok "R6 sshd_config restored byte for byte after the failed enable" || { bad "R6 sshd_config restored byte for byte after the failed enable"; diff "$ROOT/baseline/sshd_config" "$ROOT/sshd_config" | head; }
if tunnel_ok "$ROOT/dev-old1"; then ok "R6 devices still connect after the failed enable"; else bad "R6 devices still connect after the failed enable"; fi
cp -p "$ROOT/reload.sh.good" "$ROOT/bin/reload.sh"
OUT=$(bash "$SCRIPTS/rollback.sh" 2>&1)
echo "$OUT" | grep -qx 'CCD_ENROLL_ROLLBACK_OK' && ok "R6 rollback cleans up what the failed enable left" || bad "R6 rollback cleans up what the failed enable left: $(echo "$OUT" | tail -2)"
same_as "$TUNNEL_KEYS" "$ROOT/tunnel_keys.pre-rollback" && ok "R6 device file untouched by the failed enable and its cleanup" || bad "R6 device file untouched by the failed enable and its cleanup"

printf '#!/bin/bash\nkill -HUP 999999\nexit 1\n' >"$ROOT/bin/reload.sh"
OUT=$(bash "$SCRIPTS/enable.sh" 2>&1); RC=$?
if [ $RC -ne 0 ] && echo "$OUT" | grep -q 'CCD_ENROLL_SSHD_RESTORED' && same_as "$ROOT/sshd_config" "$ROOT/baseline/sshd_config"; then ok "R6 a reload that fails late is undone as well"; else bad "R6 a reload that fails late is undone as well (rc=$RC)"; fi
cp -p "$ROOT/reload.sh.good" "$ROOT/bin/reload.sh"
OUT=$(bash "$SCRIPTS/rollback.sh" 2>&1)
echo "$OUT" | grep -qx 'CCD_ENROLL_ROLLBACK_OK' && ok "R6 rollback after the late failure" || bad "R6 rollback after the late failure: $(echo "$OUT" | tail -2)"
if tunnel_ok "$ROOT/dev-old1" && tunnel_ok "$KEY_A"; then ok "R6 devices still connect after the late reload failure"; else bad "R6 devices still connect after the late reload failure"; fi
same_as "$TUNNEL_KEYS" "$ROOT/tunnel_keys.pre-rollback" && prefix_intact && ok "R6 device file byte for byte as before the failure tests" || bad "R6 device file byte for byte as before the failure tests"
expect_ok "R3 long-lived tunnel survived every reload" curl -sk --max-time 3 https://127.0.0.1:18788/health

if [ "$FAIL" -ne 0 ] && [ -n "$RESULTS" ] && [ -d "$RESULTS" ]; then
	cp "$ROOT/sshd.log" "$RESULTS/sshd.log" 2>/dev/null
	cp "$ROOT/enroll.log.before-rollback" "$RESULTS/enroll.log" 2>/dev/null
	cp "$TUNNEL_KEYS" "$RESULTS/tunnel_authorized_keys" 2>/dev/null
	cp "$ROOT/sshd_config" "$RESULTS/sshd_config" 2>/dev/null
	echo "diagnostics copied to $RESULTS"
fi
echo
echo "RESULT PASS=$PASS FAIL=$FAIL NOT_RUN=$NR"
[ "$FAIL" -eq 0 ]
