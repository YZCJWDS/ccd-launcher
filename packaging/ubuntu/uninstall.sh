#!/usr/bin/env bash
set -euo pipefail

REMOVE_OFFICIAL=0
PURGE_CONFIG=0
TARGET_ROOT="${CCD_INSTALL_ROOT:-}"

usage() {
  cat <<'EOF'
用法: ./uninstall.sh [选项]
  --remove-official  一并移除官方 ccdt 与（如由包安装的）cc-desk-tunnel
  --purge-config     清理 ~/.ccd 配置目录（绝不删除 ~/.ssh 下的密钥或 ssh config）
  --target-home D    指定目标用户主目录（测试用）
  -h, --help         显示帮助
EOF
}

while (($#)); do
  case "$1" in
    --remove-official) REMOVE_OFFICIAL=1 ;;
    --purge-config) PURGE_CONFIG=1 ;;
    --target-home) shift; TARGET_ROOT="${1:-}"; [ -n "$TARGET_ROOT" ] || { echo "[!] --target-home 需要参数" >&2; exit 2; } ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[!] 未知参数：$1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

TARGET_USER="${SUDO_USER:-$(id -un)}"
if [ -n "$TARGET_ROOT" ]; then
  TARGET_HOME="$TARGET_ROOT"
else
  TARGET_HOME="$(getent passwd "$TARGET_USER" 2>/dev/null | cut -d: -f6 || true)"
  [ -n "$TARGET_HOME" ] || TARGET_HOME="$HOME"
fi
TARGET_GROUP="$(id -gn "$TARGET_USER" 2>/dev/null || id -gn)"

echo "=== CC Desk Tunnel 客户端卸载程序 (Ubuntu) ==="
echo "    安全保障：绝不删除 ~/.ssh 下的任何密钥、config 或无关 known_hosts。"

DESKTOP_DIRS=("$TARGET_HOME/Desktop" "$TARGET_HOME/桌面")
if command -v xdg-user-dir >/dev/null 2>&1; then
  xdg_desk="$(HOME="$TARGET_HOME" xdg-user-dir DESKTOP 2>/dev/null || true)"
  [ -z "$xdg_desk" ] || DESKTOP_DIRS+=("$xdg_desk")
fi

rm -f \
  "$TARGET_HOME/.local/bin/ccd" \
  "$TARGET_HOME/.local/share/applications/ccd-cli.desktop" \
  "$TARGET_HOME/.local/share/applications/ccd-gui.desktop" \
  "$TARGET_HOME/.local/share/icons/hicolor/256x256/apps/cc-desk-tunnel.png"

for d in "${DESKTOP_DIRS[@]}"; do
  [ -d "$d" ] && rm -f "$d/ccd-cli.desktop" "$d/ccd-gui.desktop"
done

rm -rf "$TARGET_HOME/.local/share/ccd"

for rc in "$TARGET_HOME/.bashrc" "$TARGET_HOME/.zshrc" "$TARGET_HOME/.profile"; do
  if [ -f "$rc" ] && grep -qs '# >>> ccd-client >>>' "$rc"; then
    tmp_rc="$(mktemp)"
    awk '
      BEGIN { skip=0 }
      /^# >>> ccd-client >>>$/ { skip=1; next }
      /^# <<< ccd-client <<</ { skip=0; next }
      skip==0 { print }
    ' "$rc" >"$tmp_rc"
    cat "$tmp_rc" >"$rc"
    rm -f "$tmp_rc"
    if [ "$(id -u)" -eq 0 ] && [ "$TARGET_USER" != "root" ]; then
      chown "$TARGET_USER:$TARGET_GROUP" "$rc"
    fi
  fi
done

if [ "$REMOVE_OFFICIAL" -eq 1 ]; then
  ccdt_link="$TARGET_HOME/.local/bin/ccdt"
  if [ -L "$ccdt_link" ]; then
    link_tgt="$(readlink "$ccdt_link" || true)"
    case "$link_tgt" in
      *ccdt*) rm -f "$ccdt_link" ;;
    esac
  fi
  rm -rf "$TARGET_HOME/.local/share/ccdt"
  if command -v dpkg >/dev/null 2>&1 && dpkg -s cc-desk-tunnel >/dev/null 2>&1; then
    echo "[*] 正在移除官方 cc-desk-tunnel 软件包 ..."
    if [ "$(id -u)" -eq 0 ]; then
      dpkg -r cc-desk-tunnel || true
    elif command -v sudo >/dev/null 2>&1; then
      sudo dpkg -r cc-desk-tunnel || true
    else
      echo "[!] 移除系统包 cc-desk-tunnel 需要 root 权限：sudo dpkg -r cc-desk-tunnel" >&2
    fi
  fi
fi

if [ "$PURGE_CONFIG" -eq 1 ]; then
  rm -rf "$TARGET_HOME/.ccd"
  echo "[-] 已清理 $TARGET_HOME/.ccd"
fi

echo "[+] 卸载完成。既有 ~/.ssh 配置与密钥及其他软件未受影响。"
