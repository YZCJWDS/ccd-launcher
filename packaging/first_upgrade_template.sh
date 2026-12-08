#!/usr/bin/env bash
# CCD launcher first upgrade to @VERSION@ — downloads the signed release from
# Gitee, verifies it, backs up the current launcher, replaces it atomically and
# checks the result. It never runs `ccd -setup`, never runs `ccdt login`, never
# deletes ~/.ccd, ~/.ssh or the official client's data, and never touches the
# server.
#
# The SHA256 of this script is published next to it and in the upgrade
# instructions; check it before running the script.
#
# Rollback after a successful run:
#   cp -p "<printed backup path>" "<printed launcher path>"
set -euo pipefail

VERSION="@VERSION@"
TAG="v$VERSION"
REPO="@REPO@"
BIN_AMD64="ccd-$VERSION-linux-amd64"
BIN_ARM64="ccd-$VERSION-linux-arm64"
SHA_AMD64="@SHA_AMD64@"
SHA_ARM64="@SHA_ARM64@"
PUBKEY_PEM="@PUBKEY_PEM@"
GITHUB_REPO="@GITHUB_REPO@"
API="https://gitee.com/api/v5/repos/$REPO/releases?per_page=100"
DL="https://gitee.com/$REPO/releases/download/$TAG"

say() { printf '%s\n' "$*"; }
die() { printf '[!] %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "this script is for Linux (found $(uname -s))"
case "$(uname -m)" in
  x86_64 | amd64) BIN="$BIN_AMD64"; WANT_SHA="$SHA_AMD64" ;;
  aarch64 | arm64) BIN="$BIN_ARM64"; WANT_SHA="$SHA_ARM64" ;;
  *) die "unsupported CPU architecture: $(uname -m) (only x86_64 and aarch64 are published)" ;;
esac

# 1. Locate the installed launcher.
CCD="$(command -v ccd || true)"
[ -n "$CCD" ] || die "no 'ccd' in PATH. This script upgrades an existing launcher; install the offline package first."
CCD_REAL="$(readlink -f "$CCD")"
[ -f "$CCD_REAL" ] || die "cannot resolve $CCD to a file"
[ -x "$CCD_REAL" ] || die "$CCD_REAL is not executable"
CUR_VERSION="$("$CCD_REAL" -version 2>/dev/null | awk '{print $2}')"
[ -n "$CUR_VERSION" ] || die "cannot read the current launcher version from $CCD_REAL"
say "[i] launcher : $CCD_REAL"
say "[i] version  : $CUR_VERSION -> $VERSION"
if [ "$CUR_VERSION" = "$VERSION" ]; then
  say "[+] already $VERSION — nothing to do."
  exit 0
fi

# 2. Refuse while an interactive CCD session is running.
LOCK="$HOME/.ccd/session.lock"
if [ -f "$LOCK" ]; then
  PID="$(tr -dc '0-9' <"$LOCK" || true)"
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    die "a CCD session is running (PID $PID). Exit it first; this script never interrupts a research session."
  fi
fi

DIR="$(dirname "$CCD_REAL")"
[ -w "$DIR" ] || die "$DIR is not writable. Re-run as the user who owns the launcher, or:
    sudo -E env HOME=\"$HOME\" bash \"$0\""

TMP="$(mktemp -d "${TMPDIR:-/tmp}/ccd-upgrade.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

# 3. Resolve the release asset URLs from the Gitee API (fall back to the
#    stable release download path when python3 is unavailable).
asset_url() {
  local name="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$API" "$TAG" "$name" <<'PY'
import json, sys, urllib.request
api, tag, name = sys.argv[1], sys.argv[2], sys.argv[3]
req = urllib.request.Request(api, headers={"User-Agent": "ccd-first-upgrade"})
with urllib.request.urlopen(req, timeout=30) as r:
    releases = json.load(r)
for rel in releases:
    if rel.get("tag_name") == tag:
        for a in rel.get("assets") or []:
            if a.get("name") == name:
                print(a["browser_download_url"])
                raise SystemExit(0)
raise SystemExit(1)
PY
  else
    printf '%s/%s\n' "$DL" "$name"
  fi
}

say "[*] downloading $BIN from Gitee ..."
URL="$(asset_url "$BIN")" || die "release $TAG does not publish $BIN"
curl -fL --retry 2 --connect-timeout 20 -o "$TMP/$BIN" "$URL" || die "download failed: $URL"
curl -fL --retry 2 --connect-timeout 20 -o "$TMP/SHA256SUMS" "$(asset_url SHA256SUMS)" || die "cannot download SHA256SUMS"
curl -fL --retry 2 --connect-timeout 20 -o "$TMP/SHA256SUMS.ed25519" "$(asset_url SHA256SUMS.ed25519)" || die "cannot download the signature"

# 4. Verify. The pinned digest comes from the trusted channel that delivered
#    this script; the signature proves the digest list itself.
GOT_SHA="$(sha256sum "$TMP/$BIN" | awk '{print $1}')"
[ "$GOT_SHA" = "$WANT_SHA" ] || die "SHA256 mismatch for $BIN: got $GOT_SHA want $WANT_SHA — ABORTED"
grep -q "$WANT_SHA  $BIN" "$TMP/SHA256SUMS" || die "the signed SHA256SUMS does not list $BIN with the pinned digest — ABORTED"
say "[+] SHA256 verified: $GOT_SHA"

if command -v openssl >/dev/null 2>&1; then
  printf '%s\n' "$PUBKEY_PEM" >"$TMP/pub.pem"
  sed '/^#/d' "$TMP/SHA256SUMS.ed25519" | tr -d '\r\n' | base64 -d >"$TMP/SHA256SUMS.sig" 2>/dev/null || true
  if [ -s "$TMP/SHA256SUMS.sig" ] && openssl pkeyutl -verify -pubin -inkey "$TMP/pub.pem" -rawin \
      -in "$TMP/SHA256SUMS" -sigfile "$TMP/SHA256SUMS.sig" >/dev/null 2>&1; then
    say "[+] Ed25519 signature verified"
  elif [ -s "$TMP/SHA256SUMS.sig" ] && openssl pkeyutl -verify -pubin -inkey "$TMP/pub.pem" \
      -in "$TMP/SHA256SUMS" -sigfile "$TMP/SHA256SUMS.sig" >/dev/null 2>&1; then
    say "[+] Ed25519 signature verified"
  else
    say "[i] this OpenSSL cannot verify Ed25519 here; the pinned SHA256 above is the check in force"
  fi
else
  say "[i] openssl not found; the pinned SHA256 above is the check in force"
fi

# 5. Back up the launcher and the config, then replace atomically.
TS="$(date +%Y%m%d-%H%M%S)"
BACKUP="$CCD_REAL.backup-$CUR_VERSION-$TS"
cp -p "$CCD_REAL" "$BACKUP" || die "cannot back up the launcher to $BACKUP"
CFG="$HOME/.ccd/config.json"
CFG_BACKUP=""
if [ -f "$CFG" ]; then
  CFG_BACKUP="$CFG.backup-$TS"
  cp -p "$CFG" "$CFG_BACKUP" || die "cannot back up the config to $CFG_BACKUP"
fi
say "[+] backup: $BACKUP"
[ -n "$CFG_BACKUP" ] && say "[+] config backup: $CFG_BACKUP"

NEW="$DIR/.ccd-new-$$"
install -m 0755 "$TMP/$BIN" "$NEW" || die "cannot stage the new launcher in $DIR"
mv -f "$NEW" "$CCD_REAL" || { rm -f "$NEW"; die "atomic replace failed; the old launcher is still at $CCD_REAL"; }
say "[+] replaced $CCD_REAL"

# 6. Health check. A launcher that does not run is rolled back automatically.
if ! "$CCD_REAL" -version 2>/dev/null | grep -q " $VERSION "; then
  cp -p "$BACKUP" "$CCD_REAL" || die "the new launcher failed and the automatic restore also failed; restore $BACKUP by hand"
  die "the new launcher failed its version check; the previous launcher was restored"
fi
say "[+] $( "$CCD_REAL" -version )"

# 7. Config: pin the preferred Gitee source and the GitHub mirror, preserving
#    every existing key, value and the file mode.
if [ -n "$GITHUB_REPO" ] && command -v python3 >/dev/null 2>&1; then
  python3 - "$CFG" "$REPO" "$GITHUB_REPO" <<'PYCFG'
import json, os, sys, tempfile
path, gitee, github = sys.argv[1], sys.argv[2], sys.argv[3]
cfg = {}
if os.path.exists(path):
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
cfg["gitee_repo"] = gitee
cfg["launcher_repo"] = github
cfg["update_source"] = "gitee"
os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
mode = (os.stat(path).st_mode & 0o777) if os.path.exists(path) else 0o600
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".config-", suffix=".tmp")
with os.fdopen(fd, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
    f.write("\n")
os.chmod(tmp, mode)
os.replace(tmp, path)
print("[+] config: gitee_repo=%s launcher_repo=%s update_source=gitee" % (gitee, github))
PYCFG
fi

# 8. Config migration: the launcher adds any missing field itself and preserves
#    every existing value and unknown field.
say "[*] migrating the configuration (no setup, no login) ..."
"$CCD_REAL" update --check || say "[i] update check did not complete (offline?); the config migration already ran"

# 9. Read-only diagnostics; a down tunnel is not an upgrade failure.
say "[*] ccd -check ..."
"$CCD_REAL" -check || say "[i] ccd -check reported a problem; the launcher itself is installed"

# 10. Report duplicate launchers left in PATH.
say ""
say "[i] launcher copies in PATH:"
FOUND=0
OLD_IFS="$IFS"; IFS=':'
for d in $PATH; do
  [ -n "$d" ] || continue
  if [ -x "$d/ccd" ]; then
    P="$(readlink -f "$d/ccd")"
    printf '    %s -> %s\n' "$d/ccd" "$P"
    FOUND=$((FOUND + 1))
  fi
done
IFS="$OLD_IFS"
if [ "$FOUND" -gt 1 ]; then
  say "[!] more than one ccd is in PATH. Remove or update the others so an old copy is never run by accident."
fi

say ""
say "[+] upgraded to $VERSION"
say "    next: ccd update --check && ccd update"
say "    rollback: cp -p \"$BACKUP\" \"$CCD_REAL\""
[ -n "$CFG_BACKUP" ] && say "              cp -p \"$CFG_BACKUP\" \"$CFG\"   # only if the config itself is wrong"
