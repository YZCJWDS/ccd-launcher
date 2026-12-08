#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CLI_ONLY=0
SKIP_VERIFY=0
SKIP_PATH=0
TARGET_ROOT="${CCD_INSTALL_ROOT:-}"

usage() {
  cat <<'EOF'
用法: ./install.sh [选项]
  --cli-only       仅安装 CLI 启动器与官方 ccdt（不安装桌面 GUI .deb，无需 root）
  --skip-verify    跳过安装包内 SHA256SUMS 校验（不建议）
  --skip-path      不修改 shell 启动文件 PATH
  --target-home D  指定安装目标用户主目录（测试用）
  -h, --help       显示帮助
EOF
}

while (($#)); do
  case "$1" in
    --cli-only) CLI_ONLY=1 ;;
    --skip-verify) SKIP_VERIFY=1 ;;
    --skip-path) SKIP_PATH=1 ;;
    --target-home) shift; TARGET_ROOT="${1:-}"; [ -n "$TARGET_ROOT" ] || { echo "[!] --target-home 需要参数" >&2; exit 2; } ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[!] 未知参数：$1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

[ "$(uname -s)" = "Linux" ] || { echo "[!] 本安装脚本仅支持 Linux。" >&2; exit 1; }

HOST_ARCH="$(uname -m)"
PKG_INFO_FILE="$HERE/package.env"
[ -f "$PKG_INFO_FILE" ] || { echo "[!] 缺少 package.env" >&2; exit 1; }
PKG_ARCH="$(awk -F= '$1=="PKG_ARCH"{print $2}' "$PKG_INFO_FILE")"
CCDT_ARCHIVE="$(awk -F= '$1=="CCDT_ARCHIVE"{print $2}' "$PKG_INFO_FILE")"
CCDT_SHA256="$(awk -F= '$1=="CCDT_SHA256"{print $2}' "$PKG_INFO_FILE")"
GUI_DEB="$(awk -F= '$1=="GUI_DEB"{print $2}' "$PKG_INFO_FILE" || true)"
GUI_DEB_SHA256="$(awk -F= '$1=="GUI_DEB_SHA256"{print $2}' "$PKG_INFO_FILE" || true)"
LAUNCHER_VERSION="$(awk -F= '$1=="LAUNCHER_VERSION"{print $2}' "$PKG_INFO_FILE")"
OFFICIAL_VERSION="$(awk -F= '$1=="OFFICIAL_VERSION"{print $2}' "$PKG_INFO_FILE")"
[ -n "$LAUNCHER_VERSION" ] && [ -n "$OFFICIAL_VERSION" ] || { echo "[!] package.env 缺少 LAUNCHER_VERSION / OFFICIAL_VERSION" >&2; exit 1; }

echo "=== CC Desk Tunnel 客户端离线安装器 (启动器 v$LAUNCHER_VERSION / 官方 ccdt $OFFICIAL_VERSION) ==="
echo "    本安装器只覆盖启动器自身；已安装的官方 ccdt / 桌面端不会被降级或替换。"

case "$PKG_ARCH:$HOST_ARCH" in
  amd64:x86_64|amd64:amd64) ;;
  arm64:aarch64|arm64:arm64) ;;
  *)
    echo "[!] 架构不匹配：本安装包适用于 $PKG_ARCH，当前系统为 $HOST_ARCH" >&2
    exit 1
    ;;
esac

if [ "$SKIP_VERIFY" -eq 0 ]; then
  echo "[1/5] 校验安装包文件完整性 (SHA256SUMS) ..."
  command -v sha256sum >/dev/null 2>&1 || { echo "[!] 缺少 sha256sum 命令（请安装 coreutils）。" >&2; exit 1; }
  (cd "$HERE" && sha256sum -c SHA256SUMS)
  actual_ccdt="$(sha256sum "$HERE/official/$CCDT_ARCHIVE" | awk '{print $1}')"
  [ "$actual_ccdt" = "$CCDT_SHA256" ] || { echo "[!] 官方 ccdt 压缩包哈希不匹配！" >&2; exit 1; }
  if [ -n "$GUI_DEB" ]; then
    actual_deb="$(sha256sum "$HERE/official/$GUI_DEB" | awk '{print $1}')"
    [ "$actual_deb" = "$GUI_DEB_SHA256" ] || { echo "[!] 官方桌面 GUI .deb 哈希不匹配！" >&2; exit 1; }
  fi
fi

TARGET_USER="${SUDO_USER:-$(id -un)}"
if [ -n "$TARGET_ROOT" ]; then
  TARGET_HOME="$TARGET_ROOT"
else
  TARGET_HOME="$(getent passwd "$TARGET_USER" 2>/dev/null | cut -d: -f6 || true)"
  [ -n "$TARGET_HOME" ] || TARGET_HOME="$HOME"
fi
[ -d "$TARGET_HOME" ] || { echo "[!] 目标主目录不存在：$TARGET_HOME" >&2; exit 1; }
TARGET_GROUP="$(id -gn "$TARGET_USER" 2>/dev/null || id -gn)"

as_target() {
  if [ "$(id -u)" -eq 0 ] && [ "$TARGET_USER" != "root" ]; then
    if command -v sudo >/dev/null 2>&1; then
      sudo -u "$TARGET_USER" env HOME="$TARGET_HOME" "$@"
    else
      su -s /bin/bash "$TARGET_USER" -c "HOME=$(printf '%q' "$TARGET_HOME") $(printf '%q ' "$@")"
    fi
  else
    HOME="$TARGET_HOME" "$@"
  fi
}

fix_owner() {
  if [ "$(id -u)" -eq 0 ] && [ "$TARGET_USER" != "root" ]; then
    chown -R "$TARGET_USER:$TARGET_GROUP" "$@"
  fi
}

# installed_official_cli prints the version of the official ccdt already on this
# machine, or nothing. Running `ccdt --version` is read-only.
installed_official_cli() {
  local c out
  for c in "$TARGET_HOME/.local/bin/ccdt" \
           "$TARGET_HOME/.local/share/ccdt/bin/ccdt" \
           "/opt/CC Desk Tunnel/resources/ccdt/bin/ccdt"; do
    [ -x "$c" ] || continue
    out="$(as_target "$c" --version 2>/dev/null || true)"
    if printf '%s' "$out" | grep -Eio 'ccdt[[:space:]]+v?[0-9]+\.[0-9]+\.[0-9]+' >/dev/null 2>&1; then
      printf '%s' "$out" | grep -Eio '[0-9]+\.[0-9]+\.[0-9]+' | head -n1
      return 0
    fi
  done
  if command -v ccdt >/dev/null 2>&1; then
    out="$(ccdt --version 2>/dev/null || true)"
    if printf '%s' "$out" | grep -Eio 'ccdt[[:space:]]+v?[0-9]+\.[0-9]+\.[0-9]+' >/dev/null 2>&1; then
      printf '%s' "$out" | grep -Eio '[0-9]+\.[0-9]+\.[0-9]+' | head -n1
      return 0
    fi
  fi
  return 1
}

# version_ge returns 0 when $1 >= $2 (both plain x.y.z).
version_ge() {
  [ "$(printf '%s\n%s\n' "$2" "$1" | sort -t. -k1,1n -k2,2n -k3,3n | head -n1)" = "$2" ]
}

BIN_DIR="$TARGET_HOME/.local/bin"
SHARE_DIR="$TARGET_HOME/.local/share/ccd"
ICON_DIR="$TARGET_HOME/.local/share/icons/hicolor/256x256/apps"
APPS_DIR="$TARGET_HOME/.local/share/applications"

echo "[2/5] 安装 CCD 启动器与离线 payload 到 $TARGET_HOME/.local ..."
mkdir -p "$BIN_DIR" "$SHARE_DIR/official" "$SHARE_DIR/docs" "$ICON_DIR" "$APPS_DIR"
install -m 0755 "$HERE/bin/ccd" "$BIN_DIR/ccd"
install -m 0644 "$HERE/official/$CCDT_ARCHIVE" "$SHARE_DIR/official/$CCDT_ARCHIVE"
install -m 0644 "$HERE/SHA256SUMS" "$SHARE_DIR/SHA256SUMS"
install -m 0644 "$HERE/docs/安装与使用说明.html" "$SHARE_DIR/docs/安装与使用说明.html"
install -m 0755 "$HERE/uninstall.sh" "$SHARE_DIR/uninstall.sh"
install -m 0644 "$HERE/assets/cc-desk-tunnel.png" "$ICON_DIR/cc-desk-tunnel.png"
fix_owner "$TARGET_HOME/.local"

echo "[3/5] 离线安装官方 ccdt CLI ..."
INSTALLED_CLI="$(installed_official_cli || true)"
if [ -n "$INSTALLED_CLI" ] && version_ge "$INSTALLED_CLI" "$OFFICIAL_VERSION"; then
  echo "    本机已安装官方 ccdt $INSTALLED_CLI（不低于随包的 $OFFICIAL_VERSION）——保持不变，不降级、不替换。"
else
  if [ -n "$INSTALLED_CLI" ]; then
    echo "    本机官方 ccdt $INSTALLED_CLI 低于随包的 $OFFICIAL_VERSION，执行离线安装 ..."
  else
    echo "    离线安装官方 ccdt $OFFICIAL_VERSION CLI ..."
  fi
  TMP_WORK="$(mktemp -d)"
  trap 'rm -rf -- "$TMP_WORK"' EXIT
  tar -xzf "$HERE/official/$CCDT_ARCHIVE" -C "$TMP_WORK" --no-same-owner
  [ -f "$TMP_WORK/ccdt/install.sh" ] || { echo "[!] 离线包缺少 ccdt/install.sh" >&2; exit 1; }
  chmod 0755 "$TMP_WORK"
  fix_owner "$TMP_WORK"
  if [ "$SKIP_PATH" -eq 1 ]; then
    as_target env XDG_DATA_HOME="$TARGET_HOME/.local/share" PATH="$BIN_DIR:$PATH" SHELL="${SHELL:-/bin/bash}" sh "$TMP_WORK/ccdt/install.sh"
  else
    as_target env XDG_DATA_HOME="$TARGET_HOME/.local/share" SHELL="${SHELL:-/bin/bash}" sh "$TMP_WORK/ccdt/install.sh"
  fi
fi

GUI_INSTALLED=0
if [ -n "$GUI_DEB" ] && [ "$CLI_ONLY" -eq 0 ]; then
  if command -v dpkg >/dev/null 2>&1 && dpkg -s cc-desk-tunnel >/dev/null 2>&1; then
    echo "[4/5] 本机已安装官方桌面端 cc-desk-tunnel——保持不变（安装器不会替换已安装的官方客户端）。"
    echo "    如需手动重装，请自行运行 official 目录下的官方 .deb。"
    GUI_INSTALLED=1
  else
    echo "[4/5] 离线安装官方 CC Desk Tunnel $OFFICIAL_VERSION GUI (.deb) ..."
    if [ "$(id -u)" -ne 0 ]; then
      if command -v sudo >/dev/null 2>&1; then
        if ! sudo dpkg -i "$HERE/official/$GUI_DEB"; then
          echo "[!] dpkg 安装遇到未满足的系统依赖。" >&2
          echo "    若当前联网，可执行：sudo apt-get update && sudo apt-get install -f -y" >&2
          echo "    若只需纯 CLI：请改用 ./install.sh --cli-only" >&2
          exit 1
        fi
      else
        echo "[!] 安装 .deb 需要 root 权限，请使用 sudo ./install.sh 或加 --cli-only 参数。" >&2
        exit 1
      fi
    else
      if ! dpkg -i "$HERE/official/$GUI_DEB"; then
        echo "[!] dpkg 安装遇到未满足的系统依赖。" >&2
        echo "    若当前联网，可执行：sudo apt-get update && sudo apt-get install -f -y" >&2
        echo "    若只需纯 CLI：请改用 ./install.sh --cli-only" >&2
        exit 1
      fi
    fi
    GUI_INSTALLED=1
  fi
else
  echo "[4/5] 跳过官方 GUI .deb 安装（CLI 模式或该架构仅提供 CLI）。"
fi

if [ "$SKIP_PATH" -eq 0 ]; then
  rc_file="$TARGET_HOME/.bashrc"
  case "${SHELL:-}" in
    */zsh) rc_file="$TARGET_HOME/.zshrc" ;;
    */bash) rc_file="$TARGET_HOME/.bashrc" ;;
    *) [ -f "$TARGET_HOME/.profile" ] && rc_file="$TARGET_HOME/.profile" ;;
  esac
  touch "$rc_file"
  if ! grep -qs '# >>> ccd-client >>>' "$rc_file" && ! grep -qsF '$HOME/.local/bin' "$rc_file"; then
    cat >>"$rc_file" <<'EOF'

# >>> ccd-client >>>
case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) export PATH="$HOME/.local/bin:$PATH" ;;
esac
# <<< ccd-client <<<
EOF
  fi
  fix_owner "$rc_file"
fi

echo "[5/5] 创建 CLI / GUI .desktop 快捷方式 ..."
write_desktop_file() {
  local dest="$1" name="$2" name_en="$3" comment="$4" exec_cmd="$5" terminal="$6" extra="$7"
  cat >"$dest" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=${name}
Name[en_US]=${name_en}
Comment=${comment}
Exec=${exec_cmd}
Icon=cc-desk-tunnel
Terminal=${terminal}
Categories=Development;
StartupNotify=true
${extra}
EOF
  chmod 0755 "$dest"
  fix_owner "$dest"
}

write_desktop_file \
  "$APPS_DIR/ccd-cli.desktop" \
  "Claude Code 远程开发" \
  "Claude Code Remote (CLI)" \
  "自动维护受限 SSH 隧道并启动官方 ccdt CLI" \
  "\"$BIN_DIR/ccd\"" \
  "true" \
  ""

if [ "$GUI_INSTALLED" -eq 1 ]; then
  write_desktop_file \
    "$APPS_DIR/ccd-gui.desktop" \
    "Claude Code 远程开发 GUI" \
    "Claude Code Remote (GUI)" \
    "自动维护受限 SSH 隧道、共享租约并在退出时清理隧道" \
    "\"$BIN_DIR/ccd\" -gui" \
    "false" \
    "StartupWMClass=CC Desk Tunnel"
fi

DESKTOP_DIR=""
if command -v xdg-user-dir >/dev/null 2>&1; then
  DESKTOP_DIR="$(as_target xdg-user-dir DESKTOP 2>/dev/null || true)"
fi
if [ -z "$DESKTOP_DIR" ] || [ ! -d "$DESKTOP_DIR" ]; then
  if [ -d "$TARGET_HOME/Desktop" ]; then
    DESKTOP_DIR="$TARGET_HOME/Desktop"
  elif [ -d "$TARGET_HOME/桌面" ]; then
    DESKTOP_DIR="$TARGET_HOME/桌面"
  else
    DESKTOP_DIR=""
  fi
fi

if [ -n "$DESKTOP_DIR" ] && [ -d "$DESKTOP_DIR" ]; then
  cp -f "$APPS_DIR/ccd-cli.desktop" "$DESKTOP_DIR/ccd-cli.desktop"
  chmod 0755 "$DESKTOP_DIR/ccd-cli.desktop"
  if [ "$GUI_INSTALLED" -eq 1 ]; then
    cp -f "$APPS_DIR/ccd-gui.desktop" "$DESKTOP_DIR/ccd-gui.desktop"
    chmod 0755 "$DESKTOP_DIR/ccd-gui.desktop"
  fi
  fix_owner "$DESKTOP_DIR/ccd-cli.desktop"
  [ "$GUI_INSTALLED" -ne 1 ] || fix_owner "$DESKTOP_DIR/ccd-gui.desktop"
fi

if command -v update-desktop-database >/dev/null 2>&1; then
  as_target update-desktop-database "$APPS_DIR" >/dev/null 2>&1 || true
fi

echo
echo "[+] 安装完成！（不修改既有 SSH 配置，不创建常驻后台服务）"
echo "    说明文档：$SHARE_DIR/docs/安装与使用说明.html"
echo "    未改动：~/.ccd 配置、~/.ssh 密钥、官方 ccdt 的登录状态。"
echo "    首次使用请在新终端运行：ccd"
echo "    随后启动向导会为本机独立生成 SSH 密钥，并在 CCD-Admin.exe 中完成授权。"
