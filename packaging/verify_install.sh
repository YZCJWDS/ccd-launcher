#!/usr/bin/env bash
# Isolated verification of the Ubuntu packaging flow: install, overwrite-upgrade
# and rollback. Every path is redirected into $WORK, so nothing outside it is
# touched — in particular no real ~/.ccd, no real SSH key, no real official
# client and no production host.
set -euo pipefail

NEW_TARBALL="${1:?usage: verify_install.sh <new.tar.gz> <old.tar.gz> [workdir]}"
OLD_TARBALL="${2:?usage: verify_install.sh <new.tar.gz> <old.tar.gz> [workdir]}"
WORK="${3:-$(mktemp -d /tmp/ccd-verify-XXXXXX)}"
EXPECTED_NEW="${EXPECTED_NEW:-}"
EXPECTED_OLD="${EXPECTED_OLD:-1.4.0}"

FAILURES=0
check() {
  if [ "$2" = "0" ]; then
    printf '  PASS  %s\n' "$1"
  else
    printf '  FAIL  %s %s\n' "$1" "${3:-}"
    FAILURES=$((FAILURES + 1))
  fi
}

version_of() { "$1" -version 2>/dev/null | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n1 || true; }

mkdir -p "$WORK/home" "$WORK/new" "$WORK/old"
tar -xzf "$NEW_TARBALL" -C "$WORK/new"
tar -xzf "$OLD_TARBALL" -C "$WORK/old"
NEW_PKG="$(find "$WORK/new" -mindepth 1 -maxdepth 1 -type d | head -n1)"
OLD_PKG="$(find "$WORK/old" -mindepth 1 -maxdepth 1 -type d | head -n1)"
HOME_DIR="$WORK/home"

# Derive the expected launcher version from the package itself: a hardcoded
# literal here silently turns a real upgrade into a false FAIL next release.
if [ -z "$EXPECTED_NEW" ]; then
  EXPECTED_NEW="$(sed -n 's/^LAUNCHER_VERSION=//p' "$NEW_PKG/package.env" | tr -d '\r' | head -n1)"
fi
if [ -z "$EXPECTED_NEW" ]; then
  echo "[!] cannot read LAUNCHER_VERSION from $NEW_PKG/package.env" >&2
  exit 1
fi
echo "=== expecting launcher $EXPECTED_NEW ==="

# pre-existing user state that must survive install, upgrade and rollback
mkdir -p "$HOME_DIR/.ccd" "$HOME_DIR/.ssh" "$HOME_DIR/.config/ccdt"
printf '{"marker":"user-config"}' >"$HOME_DIR/.ccd/config.json"
printf 'marker-private-key' >"$HOME_DIR/.ssh/ccd_tunnel_ed25519"
printf '{"marker":"official-login-state"}' >"$HOME_DIR/.config/ccdt/config.json"

install_args=(--cli-only --skip-path --target-home "$HOME_DIR")

echo "=== isolated work dir: $WORK ==="

echo "[1] fresh install (new package)"
(cd "$NEW_PKG" && ./install.sh "${install_args[@]}" >"$WORK/install1.log" 2>&1) || true
check 'new launcher installed' "$([ "$(version_of "$HOME_DIR/.local/bin/ccd")" = "$EXPECTED_NEW" ] && echo 0 || echo 1)" \
  "$(tail -n 5 "$WORK/install1.log")"
check 'official ccdt installed from the pinned archive' \
  "$([ -x "$HOME_DIR/.local/bin/ccdt" ] && echo 0 || echo 1)" "$(tail -n 5 "$WORK/install1.log")"
check 'user config preserved' "$(grep -q user-config "$HOME_DIR/.ccd/config.json" && echo 0 || echo 1)"
check 'SSH private key preserved' "$(grep -q marker-private-key "$HOME_DIR/.ssh/ccd_tunnel_ed25519" && echo 0 || echo 1)"
check 'official login state preserved' "$(grep -q official-login-state "$HOME_DIR/.config/ccdt/config.json" && echo 0 || echo 1)"

echo "[2] overwrite upgrade (new package over itself)"
(cd "$NEW_PKG" && ./install.sh "${install_args[@]}" >"$WORK/install2.log" 2>&1) || true
check 'launcher still the new version' "$([ "$(version_of "$HOME_DIR/.local/bin/ccd")" = "$EXPECTED_NEW" ] && echo 0 || echo 1)"
check 'user config still preserved' "$(grep -q user-config "$HOME_DIR/.ccd/config.json" && echo 0 || echo 1)"

echo "[3] a newer official client must never be downgraded"
cat >"$HOME_DIR/.local/bin/ccdt" <<'EOF'
#!/bin/sh
echo "ccdt v9.9.9"
EOF
chmod 0755 "$HOME_DIR/.local/bin/ccdt"
(cd "$NEW_PKG" && ./install.sh "${install_args[@]}" >"$WORK/install3.log" 2>&1) || true
check 'stub official client kept' "$(grep -q '9.9.9' "$HOME_DIR/.local/bin/ccdt" && echo 0 || echo 1)"
check 'installer reported the keep-existing decision' \
  "$(grep -q '9.9.9' "$WORK/install3.log" && echo 0 || echo 1)" "$(tail -n 5 "$WORK/install3.log")"

echo "[4] rollback (uninstall new, install old)"
"$HOME_DIR/.local/share/ccd/uninstall.sh" --target-home "$HOME_DIR" >"$WORK/uninstall.log" 2>&1 || true
check 'launcher removed by uninstall' "$([ ! -e "$HOME_DIR/.local/bin/ccd" ] && echo 0 || echo 1)"
check 'user config survives uninstall' "$(grep -q user-config "$HOME_DIR/.ccd/config.json" && echo 0 || echo 1)"
check 'SSH private key survives uninstall' "$(grep -q marker-private-key "$HOME_DIR/.ssh/ccd_tunnel_ed25519" && echo 0 || echo 1)"
(cd "$OLD_PKG" && ./install.sh "${install_args[@]}" >"$WORK/install4.log" 2>&1) || true
check 'version back to the old one' "$([ "$(version_of "$HOME_DIR/.local/bin/ccd")" = "$EXPECTED_OLD" ] && echo 0 || echo 1)" \
  "$(tail -n 5 "$WORK/install4.log")"

echo
if [ "$FAILURES" -gt 0 ]; then
  echo "[!] $FAILURES check(s) failed"
  exit 1
fi
echo "[+] install / overwrite-upgrade / rollback all passed"
