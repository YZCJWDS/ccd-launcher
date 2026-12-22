#!/usr/bin/env bash
# Runs the real-sshd regression for activation-code self-enrollment from the
# Windows development box: builds the new launcher for Linux twice, renders the
# server scripts the way CCD-Admin would, and runs sshd_regression.sh inside
# WSL as root. Output is kept in dist-enroll-harness/.
#
#   CCD_WSL_DISTRO           WSL distribution to use (default Ubuntu-22.04-Server)
#   CCD_RELEASED_LAUNCHER    the released Linux launcher already installed on
#                            existing devices (default dist-1.6.5/...)
#   CCD_HARNESS_SSHD_LOGLEVEL  DEBUG1 or DEBUG3: more detail in the sshd log
#                            that is kept when a check fails
#
# The two builds of the new launcher are:
#   ccd-new-linux-amd64   a plain build, as the public sources produce it
#   ccd-priv-linux-amd64  a private-style build: the harness server's address,
#                         host key and certificate fingerprint injected at link
#                         time, the way devices receive their launcher, so that
#                         a brand-new device needs to trust nothing beforehand
set -euo pipefail

cd "$(dirname "$0")/../.."
DISTRO=${CCD_WSL_DISTRO:-Ubuntu-22.04-Server}
OUT=$(mktemp -d dist-enroll-harness-XXXXXXXX)
OLD=${CCD_RELEASED_LAUNCHER:-dist-1.6.5/ccd-1.6.5-linux-amd64}
[ -f "$OLD" ] || { echo "released launcher not found: $OLD"; exit 2; }

mkdir -p "$OUT/scripts" "$OUT/results" "$OUT/pki"
echo "== building the new launcher for linux/amd64 =="
GOOS=linux GOARCH=amd64 go build -ldflags '-X main.buildMode=public' -o "$OUT/ccd-new-linux-amd64" .

echo "== harness keys (throwaway, loopback only) =="
ssh-keygen -q -t ed25519 -N '' -C harness-host -f "$OUT/pki/ssh_host_ed25519_key"
# MSYS would turn the subject "/CN=…" into a Windows path; keep it as written.
MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes -keyout "$OUT/pki/tls.key" -out "$OUT/pki/tls.crt" -days 2 \
	-subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1 || { echo "openssl could not create the harness certificate"; exit 2; }
[ -s "$OUT/pki/tls.crt" ] && [ -s "$OUT/pki/tls.key" ] || { echo "harness certificate missing"; exit 2; }
FP=$(openssl x509 -in "$OUT/pki/tls.crt" -outform DER | sha256sum | cut -d' ' -f1)
KHLINE="[127.0.0.1]:22222 $(cat "$OUT/pki/ssh_host_ed25519_key.pub")"
echo "== building the private-style launcher for linux/amd64 =="
# Same link-time form as packaging/build_packages.py: -X "main.<var>=<value>".
LDFLAGS="-X main.buildMode=private -X main.deploySSHHost=127.0.0.1 -X main.deploySSHPort=22222 -X \"main.deployKnownHostsLine=$KHLINE\""
LDFLAGS="$LDFLAGS -X main.deployServerPort=8787 -X main.deployCertSHA256=$FP -X main.deployTunnelUser=ccdhtunnel"
GOOS=linux GOARCH=amd64 go build -o "$OUT/ccd-priv-linux-amd64" -ldflags "$LDFLAGS" .

echo "== rendering the server scripts =="
CCD_ENROLL_HARNESS_DIR="$(cygpath -w "$PWD/$OUT/scripts")" go test -count=1 -run 'TestRenderScriptsForHarness' ./cmd/ccdadmin
echo "== building isolated old/new self-update drivers =="
python -B packaging/enroll/build_update_harness.py "$OUT"

# wp: a Git Bash path (/e/x) as WSL sees it (/mnt/e/x). Arguments that start
# with / are otherwise rewritten by MSYS before wsl.exe sees them.
wp() { local p=$1; printf '/mnt/%s%s\n' "$(printf '%s' "${p:1:1}" | tr 'A-Z' 'a-z')" "${p:2}"; }
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
echo "== running inside WSL ($DISTRO) =="
wsl.exe -d "$DISTRO" -u root -- bash "$(wp "$PWD/packaging/enroll/sshd_regression.sh")" \
	"$(wp "$PWD/$OUT/scripts")" "$(wp "$PWD/$OUT/ccd-new-linux-amd64")" "$(wp "$PWD/$OLD")" \
	"$(wp "$PWD/$OUT/results")" "${CCD_HARNESS_SSHD_LOGLEVEL:-}" \
	"$(wp "$PWD/$OUT/ccd-priv-linux-amd64")" "$(wp "$PWD/$OUT/pki")" \
	"$(wp "$PWD/$OUT")" 2>&1 | tr -d '\r\0' | tee "$OUT/regression.log"
exit "${PIPESTATUS[0]}"
