#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build the offline CCD client packages.

Everything that decides WHAT ends up in a package is explicit on the command
line, because the v1.4.0 release artefacts are still the ones in production:

  --launcher-version  the launcher version being released            (required)
  --official-version  the pinned official CCDT release to bundle
  --bin-dir           where the launcher binaries are built into
  --out-dir           where the packages are written

Two directories are never written to: ``launcher/dist`` (the v1.4.0 binaries
in production) and ``packages`` (the v1.4.0 packages in production).

The script refuses to build rather than guess:

* the launcher source constant ``appVersion`` must equal --launcher-version;
* every official artefact must match its pinned SHA256;
* the binaries must be built from that source in this run (or, with
  --skip-build, must already report that version);
* every packaged file must appear in SHA256SUMS and vice versa;
* no private key, token or credential file may be packaged.
"""

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

LAUNCHER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(LAUNCHER)

# The v1.4.0 outputs that are still in production. Never write here.
PROTECTED_DIRS = [
    os.path.join(LAUNCHER, "dist"),
    os.path.join(REPO, "packages"),
]

# Where the official, SHA256-pinned artefacts may live.
OFFICIAL_DIRS = [
    os.path.join(REPO, "installers"),
    os.path.join(REPO, "dist"),
]

# Official artefacts, keyed by the release they belong to. A release that is
# not listed here cannot be packaged: shipping an official binary whose SHA256
# we cannot verify is not an option.
PINNED_OFFICIAL = {
    "0.3.22": {
        "windows_cli": ("ccdt-0.3.22-windows-x64.zip",
                        "5a1d07cad752df7df9ab54706cb4445d84c0e690a7c5fa7861eb537b4ab9b5ca"),
        "windows_gui": ("CC-Desk-Tunnel-Setup-0.3.22-x64.exe",
                        "d60736ddac83b18385cc3cb5350390270abd5751497f12e6f3b6b1390056a44b"),
        "linux_amd64": ("ccdt-0.3.22-linux-x64.tar.gz",
                        "5e99b5c6aed900cda4cb3cdf16cac3ead1b248301d64c4801655fb0b93cec3de"),
        "linux_arm64": ("ccdt-0.3.22-linux-arm64.tar.gz",
                        "2e4d9e4e8353bad60d6212f07d707765c8980d92196e16d3e2e6af2042769175"),
        "linux_gui_deb": ("CC-Desk-Tunnel-0.3.22-linux-amd64.deb",
                          "4615662e043b70568e05cb472475a5d9dc52e42fd76d6c37646df1c5f8f6df05"),
    },
    # v0.3.25 — the release the production server actually runs (verified
    # 2026-12-08: container executes /data/program/0.3.25, /health reports
    # protocolVersion 32). Digests are verbatim from the official v0.3.25
    # SHA256SUMS / release.json.
    "0.3.25": {
        "windows_cli": ("ccdt-0.3.25-windows-x64.zip",
                        "c56bdca98f488719e8f92bfe19fc94f4068535e59263319e9f90b8b1d724ca59"),
        "windows_gui": ("CC-Desk-Tunnel-Setup-0.3.25-x64.exe",
                        "9f3cad0c46eed3ada370bc8e1c7f1dcefdd774fcce6fdfbb6a576db10b0203c0"),
        "linux_amd64": ("ccdt-0.3.25-linux-x64.tar.gz",
                        "4b5ad0ef52fe23bf04b5097477c0e412c86ab8a24e1f0f12534be3c010b494ba"),
        "linux_arm64": ("ccdt-0.3.25-linux-arm64.tar.gz",
                        "976f8dbdb6a4b8d5ff407ffba2ab731c021d1ab6068246e222e3dff00a82ffe2"),
        "linux_gui_deb": ("CC-Desk-Tunnel-0.3.25-linux-amd64.deb",
                          "095f3d2eac5fe90c7891760957aee34800aaead94b1abbbd104c44565445e755"),
    },
}

# A packaged installer must read its artefacts from package.env; a hardcoded
# version literal anywhere else means the installer and the package can drift.
INSTALLER_ENV_KEYS = ("CCDT_ARCHIVE", "CCDT_SHA256")

FORBIDDEN_BASENAMES = {
    ".env", "credentials", "credentials.json", "id_rsa", "id_ed25519",
    "id_ecdsa", "known_hosts", "ccd_tunnel_ed25519", "auth.json",
}
FORBIDDEN_SUFFIXES = (".pem", ".key", ".ppk", ".p12", ".pfx")
FORBIDDEN_CONTENT = [
    rb"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    rb"sk-ant-[A-Za-z0-9_-]{8,}",
    rb"(?i)\b(oauth|access|refresh)_token\b\s*[:=]\s*[\"']?[A-Za-z0-9._-]{8,}",
    rb"(?i)\bpassword\b\s*[:=]\s*[\"']?\S{6,}",
]
# Only the launcher's own text files are scanned: the official artefacts are
# covered by their pinned SHA256 and are far too large to pattern-match.
SCAN_MAX_BYTES = 1 << 20
SCAN_SKIP_SUFFIXES = (".zip", ".gz", ".tgz", ".exe", ".deb", ".ico", ".png")


class BuildError(RuntimeError):
    pass


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def write_utf8_bom(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(b"\xef\xbb\xbf" + content.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))


def write_lf(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(content.replace("\r\n", "\n").encode("utf-8"))


def copy_file(src: str, dst: str) -> None:
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copy2(src, dst)


def read_source_constant(name: str) -> str:
    with open(os.path.join(LAUNCHER, "main.go"), "r", encoding="utf-8") as f:
        text = f.read()
    # appVersion is declared with `var` (a release build may stamp it with
    # -ldflags); defaultVer and friends stay constants.
    m = re.search(r'^\s*(?:var\s+)?' + re.escape(name) + r'\s*=\s*"([^"]+)"', text, re.M)
    if not m:
        raise BuildError(f"main.go 中找不到 {name}")
    return m.group(1)


def find_official(name: str, want_sha: str) -> str:
    for d in OFFICIAL_DIRS:
        p = os.path.join(d, name)
        if os.path.isfile(p):
            got = sha256_file(p)
            if got != want_sha:
                raise BuildError(f"官方文件 SHA256 不匹配：{name}\n  实际 {got}\n  固定 {want_sha}")
            return p
    raise BuildError(f"找不到官方文件 {name}（已查找：{', '.join(OFFICIAL_DIRS)}）")


# ---------- launcher binaries ----------

def go_build(out_path: str, pkg: str, goos: str, goarch: str, ldflags: str = "") -> None:
    env = dict(os.environ, GOOS=goos, GOARCH=goarch, CGO_ENABLED="0")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    cmd = ["go", "build", "-trimpath", "-buildvcs=false"]
    if ldflags:
        cmd += ["-ldflags", ldflags]
    cmd += ["-o", out_path, pkg]
    subprocess.run(cmd, cwd=LAUNCHER, env=env, check=True)


def read_deploy_ldflags(path: str) -> str:
    """Link-time deployment profile (server address, TLS fingerprint, host key).

    It comes from an UNTRACKED local file so the public source carries none of
    it; a package built without it is a public build and asks the user for the
    server during onboarding.
    """
    if not path or not os.path.isfile(path):
        return ""
    mapping = [
        ("CCD_DEPLOY_SSH_HOST", "deploySSHHost"),
        ("CCD_DEPLOY_SSH_PORT", "deploySSHPort"),
        ("CCD_DEPLOY_SERVER_PORT", "deployServerPort"),
        ("CCD_DEPLOY_SERVER_URL", "deployServerURL"),
        ("CCD_DEPLOY_CERT_SHA256", "deployCertSHA256"),
        ("CCD_DEPLOY_KNOWN_HOSTS", "deployKnownHostsLine"),
        ("CCD_DEPLOY_TUNNEL_USER", "deployTunnelUser"),
        ("CCD_LAUNCHER_REPO", "deployLauncherRepo"),
    ]
    values = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip()
    parts = []
    for key, var in mapping:
        value = values.get(key, "")
        if not value:
            continue
        if '"' in value or "\n" in value:
            raise BuildError(f"{key} 含引号或换行，无法安全注入")
        parts.append(f'-X "main.{var}={value}"')
    return " ".join(parts)


def build_binaries(bin_dir: str, version: str, deploy_ldflags: str = "") -> None:
    go_build(os.path.join(bin_dir, "CCD.exe"), ".", "windows", "amd64", deploy_ldflags)
    go_build(os.path.join(bin_dir, "CCD-GUI.exe"), "./cmd/ccdgui", "windows", "amd64",
             f"-X main.buildVersion={version}")
    go_build(os.path.join(bin_dir, "ccd-linux-amd64"), ".", "linux", "amd64", deploy_ldflags)
    go_build(os.path.join(bin_dir, "ccd-linux-arm64"), ".", "linux", "arm64", deploy_ldflags)


def verify_binary_version(path: str, version: str, runnable: bool) -> None:
    if not os.path.isfile(path):
        raise BuildError(f"缺少启动器二进制：{path}")
    if runnable:
        out = subprocess.run([path, "-version"], capture_output=True, text=True)
        text = (out.stdout or "") + (out.stderr or "")
        if version not in text:
            raise BuildError(f"{os.path.basename(path)} 报告的版本不是 {version}：{text.strip()!r}")
        return
    # A cross-compiled binary cannot be executed here. The build above used the
    # source whose appVersion was already checked, so this only guards against
    # a stale file being picked up by --skip-build.
    with open(path, "rb") as f:
        if version.encode("utf-8") not in f.read():
            raise BuildError(f"{os.path.basename(path)} 中找不到版本字符串 {version}（疑似旧文件）")


def verify_binaries(bin_dir: str, version: str) -> None:
    verify_binary_version(os.path.join(bin_dir, "CCD.exe"), version, os.name == "nt")
    verify_binary_version(os.path.join(bin_dir, "CCD-GUI.exe"), version, False)
    verify_binary_version(os.path.join(bin_dir, "ccd-linux-amd64"), version, False)
    verify_binary_version(os.path.join(bin_dir, "ccd-linux-arm64"), version, False)


# ---------- package helpers ----------

def generate_manifest(pkg_dir: str, rel_paths: list[str]) -> str:
    lines = []
    for rel in rel_paths:
        full = os.path.join(pkg_dir, rel.replace("/", os.sep))
        lines.append(f"{sha256_file(full)}  {rel}")
    out = os.path.join(pkg_dir, "SHA256SUMS")
    write_lf(out, "\n".join(lines) + "\n")
    return out


def assert_manifest_complete(pkg_dir: str) -> None:
    listed = {}
    with open(os.path.join(pkg_dir, "SHA256SUMS"), "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            digest, rel = line.split("  ", 1)
            listed[rel.replace("/", os.sep)] = digest

    on_disk = set()
    for root, _, files in os.walk(pkg_dir):
        for fn in files:
            rel = os.path.relpath(os.path.join(root, fn), pkg_dir)
            if rel != "SHA256SUMS":
                on_disk.add(rel)

    missing = on_disk - set(listed)
    extra = set(listed) - on_disk
    if missing or extra:
        raise BuildError(
            "SHA256SUMS 与包内容不一致：\n"
            f"  未校验的文件：{sorted(missing)}\n"
            f"  清单中不存在的文件：{sorted(extra)}"
        )
    for rel in sorted(on_disk):
        got = sha256_file(os.path.join(pkg_dir, rel))
        if listed[rel] != got:
            raise BuildError(f"包内文件哈希与清单不符：{rel}")


def assert_no_secrets(pkg_dir: str) -> None:
    for root, _, files in os.walk(pkg_dir):
        for fn in files:
            full = os.path.join(root, fn)
            base = fn.lower()
            if base in FORBIDDEN_BASENAMES or base.endswith(FORBIDDEN_SUFFIXES):
                raise BuildError(f"安装包内不允许出现凭据文件：{os.path.relpath(full, pkg_dir)}")
            if base.endswith(SCAN_SKIP_SUFFIXES):
                continue
            if os.path.getsize(full) > SCAN_MAX_BYTES:
                continue
            with open(full, "rb") as f:
                data = f.read()
            for pat in FORBIDDEN_CONTENT:
                if re.search(pat, data):
                    raise BuildError(
                        f"安装包内文件 {os.path.relpath(full, pkg_dir)} 命中凭据特征 {pat.decode('utf-8', 'replace')}"
                    )


def assert_installer_refs(path: str, allowed_versions: set[str], require_env_keys: bool) -> None:
    with open(path, "r", encoding="utf-8-sig") as f:
        text = f.read()
    if require_env_keys:
        for key in INSTALLER_ENV_KEYS:
            if key not in text:
                raise BuildError(f"{os.path.basename(path)} 未从 package.env 读取 {key}")
    stray = sorted({m.group(0) for m in re.finditer(r"\b\d+\.\d+\.\d+\b", text)} - allowed_versions)
    if stray:
        raise BuildError(
            f"{os.path.basename(path)} 中出现与本次发布无关的版本号 {stray}；"
            "安装脚本必须从 package.env 读取版本，不能硬编码。"
        )


def assert_wrapper_targets_launcher() -> None:
    src = os.path.join(LAUNCHER, "cmd", "ccdgui", "main_windows.go")
    with open(src, "r", encoding="utf-8") as f:
        text = f.read()
    if '"CCD.exe"' not in text:
        raise BuildError("cmd/ccdgui/main_windows.go 不再以同目录的 CCD.exe 为目标，GUI 包装器与包的布局不一致")


# ---------- packages ----------

def build_windows_x64(stage_root: str, out_dir: str, bin_dir: str, launcher_ver: str,
                      official: dict, official_ver: str) -> str:
    cli_name, cli_sha = official["windows_cli"]
    gui_name, gui_sha = official["windows_gui"]
    pkg_name = f"CCD-Client-{launcher_ver}-windows-x64"
    pkg_dir = os.path.join(stage_root, pkg_name)
    os.makedirs(pkg_dir, exist_ok=True)

    cli_src = find_official(cli_name, cli_sha)
    gui_src = find_official(gui_name, gui_sha)

    copy_file(os.path.join(bin_dir, "CCD.exe"), os.path.join(pkg_dir, "bin", "CCD.exe"))
    copy_file(os.path.join(bin_dir, "CCD-GUI.exe"), os.path.join(pkg_dir, "bin", "CCD-GUI.exe"))
    copy_file(os.path.join(LAUNCHER, "assets", "ccd.ico"), os.path.join(pkg_dir, "assets", "ccd.ico"))
    copy_file(os.path.join(LAUNCHER, "docs", "安装与使用说明.html"),
              os.path.join(pkg_dir, "docs", "安装与使用说明.html"))
    copy_file(cli_src, os.path.join(pkg_dir, "official", cli_name))
    copy_file(gui_src, os.path.join(pkg_dir, "official", gui_name))

    pkg_env = (
        f"LAUNCHER_VERSION={launcher_ver}\n"
        f"OFFICIAL_VERSION={official_ver}\n"
        f"CCDT_ARCHIVE={cli_name}\n"
        f"CCDT_SHA256={cli_sha}\n"
        f"GUI_SETUP={gui_name}\n"
        f"GUI_SETUP_SHA256={gui_sha}\n"
    )
    write_lf(os.path.join(pkg_dir, "package.env"), pkg_env)

    for ps_name in ("install.ps1", "uninstall.ps1"):
        src = os.path.join(LAUNCHER, "packaging", "windows", ps_name)
        assert_installer_refs(src, {launcher_ver, official_ver}, ps_name == "install.ps1")
        txt = open(src, "r", encoding="utf-8-sig").read()
        write_utf8_bom(os.path.join(pkg_dir, ps_name), txt)
    for cmd_name in ("install.cmd", "uninstall.cmd"):
        txt = open(os.path.join(LAUNCHER, "packaging", "windows", cmd_name), "r", encoding="utf-8").read()
        with open(os.path.join(pkg_dir, cmd_name), "wb") as f:
            f.write(txt.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii"))

    readme = (
        f"CC Desk Tunnel 客户端 (Windows x64 / 启动器 v{launcher_ver} / 官方 ccdt {official_ver})\n"
        "=================================================================================\n"
        "1. 双击 install.cmd（或 powershell -ExecutionPolicy Bypass -File .\\install.ps1）完成离线安装。\n"
        "2. 安装脚本不会降级或替换本机已安装的官方客户端：已安装的官方 ccdt / 桌面端会被保留。\n"
        "3. 首次启动请双击桌面「Claude Code 远程开发」生成本机独立 SSH 密钥，并通过现有 CCD-Admin.exe 完成授权。\n"
        "4. 日常可通过桌面「Claude Code 远程开发」或「Claude Code 远程开发 GUI」启动（共享同一 SSH 隧道）。\n"
        "5. 详细中文图文指引请打开 docs\\安装与使用说明.html；卸载请运行 uninstall.cmd。\n"
    )
    write_utf8_bom(os.path.join(pkg_dir, "README.txt"), readme)

    manifest_files = [
        "bin/CCD.exe",
        "bin/CCD-GUI.exe",
        "assets/ccd.ico",
        "docs/安装与使用说明.html",
        f"official/{cli_name}",
        f"official/{gui_name}",
        "package.env",
        "install.ps1",
        "install.cmd",
        "uninstall.ps1",
        "uninstall.cmd",
        "README.txt",
    ]
    generate_manifest(pkg_dir, manifest_files)
    assert_manifest_complete(pkg_dir)
    assert_no_secrets(pkg_dir)

    zip_out = os.path.join(out_dir, f"{pkg_name}.zip")
    with zipfile.ZipFile(zip_out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(pkg_dir):
            for fn in sorted(files):
                full = os.path.join(root, fn)
                arc = os.path.relpath(full, stage_root).replace(os.sep, "/")
                zf.write(full, arc)
    return zip_out


def build_ubuntu_tarball(stage_root: str, out_dir: str, bin_dir: str, launcher_ver: str,
                         official: dict, official_ver: str, arch: str, has_gui: bool) -> str:
    if arch == "amd64":
        bin_src = os.path.join(bin_dir, "ccd-linux-amd64")
        ccdt_name, ccdt_sha = official["linux_amd64"]
    elif arch == "arm64":
        bin_src = os.path.join(bin_dir, "ccd-linux-arm64")
        ccdt_name, ccdt_sha = official["linux_arm64"]
    else:
        raise BuildError(f"未知架构 {arch}")

    pkg_name = f"ccd-client-{launcher_ver}-ubuntu-{arch}" + ("" if has_gui else "-cli")
    pkg_dir = os.path.join(stage_root, pkg_name)
    os.makedirs(pkg_dir, exist_ok=True)

    ccdt_src = find_official(ccdt_name, ccdt_sha)
    copy_file(bin_src, os.path.join(pkg_dir, "bin", "ccd"))
    copy_file(ccdt_src, os.path.join(pkg_dir, "official", ccdt_name))
    copy_file(os.path.join(LAUNCHER, "assets", "cc-desk-tunnel.png"),
              os.path.join(pkg_dir, "assets", "cc-desk-tunnel.png"))
    copy_file(os.path.join(LAUNCHER, "docs", "安装与使用说明.html"),
              os.path.join(pkg_dir, "docs", "安装与使用说明.html"))

    manifest_files = [
        "bin/ccd",
        "assets/cc-desk-tunnel.png",
        "docs/安装与使用说明.html",
        f"official/{ccdt_name}",
    ]

    gui_deb_name = ""
    gui_deb_sha = ""
    if has_gui:
        gui_deb_name, gui_deb_sha = official["linux_gui_deb"]
        deb_src = find_official(gui_deb_name, gui_deb_sha)
        copy_file(deb_src, os.path.join(pkg_dir, "official", gui_deb_name))
        manifest_files.append(f"official/{gui_deb_name}")

    pkg_env = (
        f"LAUNCHER_VERSION={launcher_ver}\n"
        f"OFFICIAL_VERSION={official_ver}\n"
        f"PKG_ARCH={arch}\n"
        f"CCDT_ARCHIVE={ccdt_name}\n"
        f"CCDT_SHA256={ccdt_sha}\n"
        f"GUI_DEB={gui_deb_name}\n"
        f"GUI_DEB_SHA256={gui_deb_sha}\n"
    )
    write_lf(os.path.join(pkg_dir, "package.env"), pkg_env)
    manifest_files.append("package.env")

    for sh_name in ("install.sh", "uninstall.sh"):
        src = os.path.join(LAUNCHER, "packaging", "ubuntu", sh_name)
        assert_installer_refs(src, {launcher_ver, official_ver}, sh_name == "install.sh")
        txt = open(src, "r", encoding="utf-8").read()
        write_lf(os.path.join(pkg_dir, sh_name), txt)
        manifest_files.append(sh_name)

    mode_desc = "CLI + GUI (含官方 .deb 桌面客户端)" if has_gui else "CLI (命令行客户端)"
    readme = (
        f"CC Desk Tunnel 客户端 (Ubuntu {arch} - {mode_desc})\n"
        f"启动器 v{launcher_ver} / 官方 ccdt {official_ver}\n"
        "=====================================================================\n"
        "1. 校验完整性：sha256sum -c SHA256SUMS\n"
        f"2. 执行安装：{'sudo ./install.sh  (若仅需 CLI 可加 --cli-only)' if has_gui else './install.sh'}\n"
        "3. 安装脚本不会降级或替换本机已安装的官方客户端：已安装的官方 ccdt / 桌面端会被保留。\n"
        "4. 首次运行：执行 ccd 自动生成本机独立 SSH 密钥，并通过现有 CCD-Admin.exe 完成授权。\n"
        "5. 详细中文说明见 docs/安装与使用说明.html；安全卸载执行 ~/.local/share/ccd/uninstall.sh。\n"
    )
    write_lf(os.path.join(pkg_dir, "README.txt"), readme)
    manifest_files.append("README.txt")

    generate_manifest(pkg_dir, manifest_files)
    assert_manifest_complete(pkg_dir)
    assert_no_secrets(pkg_dir)

    tgz_out = os.path.join(out_dir, f"{pkg_name}.tar.gz")
    exec_paths = {"bin/ccd", "install.sh", "uninstall.sh"}
    with tarfile.open(tgz_out, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        for root, dirs, files in os.walk(pkg_dir):
            dirs.sort()
            rel_dir = os.path.relpath(root, stage_root).replace(os.sep, "/")
            d_ti = tf.gettarinfo(root, arcname=rel_dir)
            d_ti.uid = 0
            d_ti.gid = 0
            d_ti.uname = "root"
            d_ti.gname = "root"
            d_ti.mode = 0o755
            tf.addfile(d_ti)
            for fn in sorted(files):
                full = os.path.join(root, fn)
                arc = os.path.relpath(full, stage_root).replace(os.sep, "/")
                rel_in_pkg = os.path.relpath(full, pkg_dir).replace(os.sep, "/")
                ti = tf.gettarinfo(full, arcname=arc)
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                ti.mode = 0o755 if rel_in_pkg in exec_paths else 0o644
                with open(full, "rb") as fh:
                    tf.addfile(ti, fh)
    return tgz_out


# ---------- entry point ----------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="构建 CCD 客户端离线安装包")
    p.add_argument("--launcher-version", required=True,
                   help="本次发布的启动器版本，例如 1.5.1；必须与 main.go 的 appVersion 一致")
    p.add_argument("--official-version", default=None,
                   help="随包分发的官方 ccdt 版本；默认取 main.go 的 defaultVer")
    p.add_argument("--bin-dir", default=None,
                   help="启动器二进制输出目录（默认 launcher/dist-<launcher-version>）")
    p.add_argument("--out-dir", default=None,
                   help="安装包输出目录（默认 <repo>/packages-<launcher-version>）")
    p.add_argument("--skip-build", action="store_true",
                   help="不重新编译，直接使用 --bin-dir 中已有的二进制（仍会校验版本）")
    p.add_argument("--allow-existing-out", action="store_true",
                   help="允许输出目录已存在且非空（默认拒绝，避免覆盖已有发布产物）")
    p.add_argument("--deploy-env", default=os.path.join(LAUNCHER, "packaging", "deploy.local.env"),
                   help="部署默认值文件（不随仓库分发；缺省则构建公开版本）")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    launcher_ver = args.launcher_version.strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", launcher_ver):
        raise BuildError(f"--launcher-version 必须是 x.y.z：{launcher_ver!r}")

    src_ver = read_source_constant("appVersion")
    if src_ver != launcher_ver:
        raise BuildError(f"main.go 的 appVersion 是 {src_ver}，与 --launcher-version {launcher_ver} 不一致")

    official_ver = (args.official_version or read_source_constant("defaultVer")).strip()
    if official_ver not in PINNED_OFFICIAL:
        raise BuildError(
            f"官方版本 {official_ver} 没有固定 SHA256，无法随包分发；"
            f"已固定：{', '.join(sorted(PINNED_OFFICIAL))}"
        )
    official = PINNED_OFFICIAL[official_ver]

    bin_dir = os.path.abspath(args.bin_dir or os.path.join(LAUNCHER, f"dist-{launcher_ver}"))
    out_dir = os.path.abspath(args.out_dir or os.path.join(REPO, f"packages-{launcher_ver}"))
    for protected in PROTECTED_DIRS:
        if os.path.normcase(bin_dir) == os.path.normcase(os.path.abspath(protected)):
            raise BuildError(f"拒绝写入生产在用目录：{protected}")
        if os.path.normcase(out_dir) == os.path.normcase(os.path.abspath(protected)):
            raise BuildError(f"拒绝写入生产在用目录：{protected}")

    if os.path.isdir(out_dir) and os.listdir(out_dir) and not args.allow_existing_out:
        raise BuildError(f"输出目录已存在且非空：{out_dir}（如确需覆盖请加 --allow-existing-out）")

    assert_wrapper_targets_launcher()

    if args.skip_build:
        print(f"[*] 复用已有二进制：{bin_dir}")
    else:
        deploy_ldflags = read_deploy_ldflags(os.path.abspath(args.deploy_env))
        if deploy_ldflags:
            print(f"[*] 注入部署默认值：{args.deploy_env}")
        else:
            print("[i] 未注入部署默认值：本次为公开构建")
        print(f"[*] 编译启动器 {launcher_ver} -> {bin_dir}")
        build_binaries(bin_dir, launcher_ver, deploy_ldflags)
    verify_binaries(bin_dir, launcher_ver)

    os.makedirs(out_dir, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ccd-pkg-stage-") as stage:
        deliverables = [
            build_windows_x64(stage, out_dir, bin_dir, launcher_ver, official, official_ver),
            build_ubuntu_tarball(stage, out_dir, bin_dir, launcher_ver, official, official_ver, "amd64", True),
            build_ubuntu_tarball(stage, out_dir, bin_dir, launcher_ver, official, official_ver, "arm64", False),
        ]

    docs_src = os.path.join(LAUNCHER, "docs", "安装与使用说明.html")
    docs_dst = os.path.join(out_dir, "安装与使用说明.html")
    copy_file(docs_src, docs_dst)

    sums_lines = []
    for p in deliverables + [docs_dst]:
        fn = os.path.basename(p)
        h = sha256_file(p)
        sums_lines.append(f"{h}  {fn}")
        print(f"[+] {fn} ({os.path.getsize(p)} bytes) sha256={h}")
    write_lf(os.path.join(out_dir, "SHA256SUMS"), "\n".join(sums_lines) + "\n")

    print(f"[+] 完成：{out_dir}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BuildError as e:
        print(f"[!] {e}", file=sys.stderr)
        sys.exit(1)
