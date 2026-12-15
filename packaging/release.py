#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build and sign a CCD launcher release.

Subcommands
-----------
  keygen   create an Ed25519 signing key pair (private key stays OUTSIDE the repo)
  build    cross-compile the launcher, generate compat.json + SHA256SUMS, sign both
  verify   verify signatures and digests of an existing release directory

Why the signing step exists
---------------------------
A SHA256 downloaded from the same server as the binary proves only that the
download was not corrupted: the server that could serve a malicious binary can
serve a matching digest. The release is therefore signed with an Ed25519 key
whose PUBLIC half is compiled into the launcher (signing.go). The private key
never enters this repository, a release artifact or a client.

Usage
-----
  python packaging/release.py keygen --out ../secrets/ccd-release-ed25519.json
  python packaging/release.py build --version 1.6.0
  python packaging/release.py build --version 1.6.0 --skip-build
  python packaging/release.py verify --dir release-1.6.0
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

LAUNCHER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(LAUNCHER)
DEFAULT_KEY = os.path.join(REPO, "secrets", "ccd-release-ed25519.json")
DEFAULT_COMPAT = os.path.join(LAUNCHER, "packaging", "compat.json")
DEFAULT_GITEE_REPO = "yzcjwds/ccd-launcher"
DEFAULT_GITHUB_REPO = "YZCJWDS/ccd-launcher"
UPGRADE_TEMPLATE = os.path.join(LAUNCHER, "packaging", "first_upgrade_template.sh")

# Directories that hold the v1.4.0 production artefacts. Never written to.
PROTECTED_DIRS = [
    os.path.join(LAUNCHER, "dist"),
    os.path.join(REPO, "packages"),
]

ARTIFACTS = [
    ("windows/amd64", "ccd-{ver}-windows-amd64.exe"),
    ("linux/amd64", "ccd-{ver}-linux-amd64"),
    ("linux/arm64", "ccd-{ver}-linux-arm64"),
]
GUI_ARTIFACT = "ccd-gui-{ver}-windows-amd64.exe"


class ReleaseError(Exception):
    pass


# ---------- helpers ----------

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_source_version() -> str:
    with open(os.path.join(LAUNCHER, "main.go"), "r", encoding="utf-8") as f:
        text = f.read()
    m = re.search(r'^\s*(?:var\s+)?appVersion\s*=\s*"([^"]+)"', text, re.M)
    if not m:
        raise ReleaseError("main.go 中找不到 appVersion")
    return m.group(1)


def read_embedded_public_key() -> str:
    with open(os.path.join(LAUNCHER, "signing.go"), "r", encoding="utf-8") as f:
        text = f.read()
    m = re.search(r'var\s+releasePublicKeyB64\s*=\s*"([^"]+)"', text)
    if not m:
        raise ReleaseError("signing.go 中找不到 releasePublicKeyB64")
    return m.group(1)


def load_key(path: str) -> dict:
    if not os.path.isfile(path):
        raise ReleaseError(
            f"找不到签名私钥 {path}\n"
            "  先用 `python packaging/release.py keygen --out <path>` 生成，"
            "并把私钥离线备份、不要提交到仓库"
        )
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if data.get("algorithm") != "ed25519":
        raise ReleaseError(f"{path} 不是 Ed25519 私钥文件")
    return data


def sign_file(priv_b64: str, path: str, sig_path: str) -> None:
    from cryptography.hazmat.primitives.asymmetric import ed25519

    priv = ed25519.Ed25519PrivateKey.from_private_bytes(base64.b64decode(priv_b64))
    with open(path, "rb") as f:
        data = f.read()
    sig = priv.sign(data)
    with open(sig_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("# CCD launcher release signature (ed25519, base64 of the raw 64-byte signature)\n")
        f.write(base64.b64encode(sig).decode() + "\n")


def verify_file(pub_b64: str, path: str, sig_path: str) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519

    with open(path, "rb") as f:
        data = f.read()
    with open(sig_path, "r", encoding="utf-8") as f:
        lines = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    if len(lines) != 1:
        raise ReleaseError(f"{sig_path} 不是单行 base64 签名")
    sig = base64.b64decode(lines[0].removeprefix("ed25519:"))
    pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
    try:
        pub.verify(sig, data)
    except InvalidSignature:
        raise ReleaseError(f"{path} 的签名校验失败")


def write_lf(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def parse_deploy_env(path: str) -> dict:
    env = {}
    if not path or not os.path.isfile(path):
        return env
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def deploy_ldflags(env: dict) -> str:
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
    parts = []
    for env_key, var in mapping:
        value = env.get(env_key, "")
        if not value:
            continue
        if '"' in value or "\n" in value:
            raise ReleaseError(f"{env_key} 含引号或换行，无法安全注入")
        parts.append(f'-X "main.{var}={value}"')
    return " ".join(parts)


# ---------- compat manifest ----------

def load_compat(path: str) -> dict:
    if not os.path.isfile(path):
        raise ReleaseError(f"找不到兼容清单 {path}")
    with open(path, "r", encoding="utf-8") as f:
        m = json.load(f)
    validate_compat(m)
    return m


def validate_compat(m: dict) -> None:
    if m.get("schema") != 1:
        raise ReleaseError("compat.json 的 schema 必须是 1")
    if not isinstance(m.get("manifest_version"), int) or m["manifest_version"] <= 0:
        raise ReleaseError("compat.json 需要正整数 manifest_version")
    clients = m.get("clients") or []
    if not clients:
        raise ReleaseError("compat.json 没有任何客户端条目")
    seen = set()
    for c in clients:
        ver = c.get("version", "")
        if not re.fullmatch(r"\d+\.\d+\.\d+", ver):
            raise ReleaseError(f"compat.json 版本号不合法：{ver!r}")
        if ver in seen:
            raise ReleaseError(f"compat.json 重复版本：{ver}")
        seen.add(ver)
        if not isinstance(c.get("protocol"), int) or c["protocol"] <= 0:
            raise ReleaseError(f"compat.json 的 {ver} 缺少 protocol")
        if c.get("release_repo") != "sun168567/cc-desk-tunnel":
            raise ReleaseError(f"compat.json 的 {ver} 必须指向官方仓库")
        if not str(c.get("release_tag", "")).startswith("v"):
            raise ReleaseError(f"compat.json 的 {ver} 缺少 release_tag")
        assets = c.get("assets") or []
        if not assets:
            raise ReleaseError(f"compat.json 的 {ver} 没有产物")
        for a in assets:
            kind = a.get("kind") or "cli"
            if kind not in ("cli", "gui", "server"):
                raise ReleaseError(f"compat.json 的 {ver} 含未知产物类型 {kind!r}")
            if kind != "server":
                if a.get("os") not in ("windows", "linux"):
                    raise ReleaseError(f"compat.json 的 {ver} 含不支持的系统 {a.get('os')!r}")
                if a.get("arch") not in ("amd64", "arm64"):
                    raise ReleaseError(f"compat.json 的 {ver} 含不支持的架构 {a.get('arch')!r}")
            if not re.fullmatch(r"[0-9a-f]{64}", a.get("sha256", "")):
                raise ReleaseError(f"compat.json 的 {ver} 产物 {a.get('name')} 缺少完整 SHA256")


# ---------- commands ----------

def cmd_keygen(args) -> int:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    out = os.path.abspath(args.out)
    if os.path.exists(out):
        raise ReleaseError(f"{out} 已存在，拒绝覆盖签名私钥")
    os.makedirs(os.path.dirname(out), mode=0o700, exist_ok=True)
    key = ed25519.Ed25519PrivateKey.generate()
    raw = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    data = {
        "algorithm": "ed25519",
        "created": "release-key",
        "private_key_b64": base64.b64encode(raw).decode(),
        "public_key_b64": base64.b64encode(pub).decode(),
        "warning": "KEEP PRIVATE. Never commit, package or upload. Back it up offline.",
    }
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    print(f"[+] 私钥已写入 {out}（权限 600，务必离线备份，绝不提交）")
    print(f"[+] 公钥（base64）：{data['public_key_b64']}")
    print("[*] 把公钥写入 signing.go：")
    print(f'    var releasePublicKeyB64 = "{data["public_key_b64"]}"')
    print("[*] 重新编译启动器后，该私钥签出的清单才会被接受。")
    return 0


def go_build(out_path: str, pkg: str, goos: str, goarch: str, ldflags: str) -> None:
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    env = dict(os.environ, GOOS=goos, GOARCH=goarch, CGO_ENABLED="0")
    cmd = ["go", "build", "-trimpath", "-buildvcs=false"]
    if ldflags:
        cmd += ["-ldflags", ldflags]
    cmd += ["-o", out_path, pkg]
    subprocess.run(cmd, cwd=LAUNCHER, env=env, check=True)


def verify_binary(path: str, version: str, runnable: bool) -> None:
    if not os.path.isfile(path):
        raise ReleaseError(f"缺少产物 {path}")
    if runnable:
        out = subprocess.run([path, "-version"], capture_output=True, text=True, timeout=60)
        if out.returncode != 0 or version not in out.stdout:
            raise ReleaseError(f"{os.path.basename(path)} 版本校验失败：{out.stdout!r} {out.stderr!r}")
    else:
        with open(path, "rb") as f:
            data = f.read()
        if version.encode() not in data:
            raise ReleaseError(f"{os.path.basename(path)} 中找不到版本字符串 {version}")


def cmd_build(args) -> int:
    version = args.version.strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ReleaseError(f"--version 必须是 x.y.z：{version!r}")
    src = read_source_version()
    if src != version:
        raise ReleaseError(f"main.go 的 appVersion 是 {src}，与 --version {version} 不一致")

    key = load_key(os.path.abspath(args.key_file))
    embedded = read_embedded_public_key()
    if key.get("public_key_b64") != embedded:
        raise ReleaseError(
            "签名私钥与 signing.go 内置公钥不匹配：\n"
            f"  私钥公钥 {key.get('public_key_b64')}\n  内置公钥 {embedded}\n"
            "  这样的签名发布后客户端会拒绝安装。"
        )

    dist_dir = os.path.abspath(args.bin_dir or os.path.join(LAUNCHER, f"dist-{version}"))
    out_dir = os.path.abspath(args.out_dir or os.path.join(LAUNCHER, f"release-{version}"))
    for protected in PROTECTED_DIRS:
        if os.path.normcase(out_dir) == os.path.normcase(os.path.abspath(protected)):
            raise ReleaseError(f"拒绝写入生产在用目录：{protected}")

    env = parse_deploy_env(os.path.abspath(args.deploy_env))
    ld = deploy_ldflags(env)
    if ld:
        print(f"[*] 已注入部署默认值（来自 {args.deploy_env}）：{', '.join(sorted(env))}")
    else:
        print("[i] 未注入部署默认值：这是公开构建（不含服务器地址/指纹/主机公钥）")

    os.makedirs(out_dir, exist_ok=True)
    if os.listdir(out_dir) and not args.allow_existing_out:
        raise ReleaseError(f"输出目录已存在且非空：{out_dir}（如确需覆盖请加 --allow-existing-out）")

    built = {}
    for platform, pattern in ARTIFACTS:
        goos, goarch = platform.split("/")
        out = os.path.join(dist_dir, pattern.format(ver=version))
        if not args.skip_build:
            print(f"[*] 编译 {platform} -> {out}")
            go_build(out, ".", goos, goarch, ld)
        verify_binary(out, version, runnable=(goos == "windows") == (os.name == "nt") and goarch == host_arch())
        built[platform] = out

    gui = os.path.join(dist_dir, "CCD-GUI.exe")
    if not args.skip_build:
        print("[*] 编译 Windows GUI 包装器")
        go_build(gui, "./cmd/ccdgui", "windows", "amd64", f"-X main.buildVersion={version}")
    if os.path.isfile(gui):
        built["windows/gui"] = gui

    # Stage release assets with self-describing names.
    staged = []
    for platform, pattern in ARTIFACTS:
        name = pattern.format(ver=version)
        dst = os.path.join(out_dir, name)
        shutil.copyfile(built[platform], dst)
        os.chmod(dst, 0o755)
        staged.append(name)
    if "windows/gui" in built:
        name = GUI_ARTIFACT.format(ver=version)
        dst = os.path.join(out_dir, name)
        shutil.copyfile(built["windows/gui"], dst)
        staged.append(name)

    # The first-upgrade script carries the pinned digests and the public key,
    # so it is generated after the binaries exist and is itself published.
    script_name = f"ccd-first-upgrade-{version}.sh"
    script_path = os.path.join(out_dir, script_name)
    pub_pem = public_key_pem(key["public_key_b64"])
    with open(UPGRADE_TEMPLATE, "r", encoding="utf-8") as f:
        script = f.read()
    replacements = {
        "@VERSION@": version,
        "@REPO@": args.gitee_repo,
        "@SHA_AMD64@": sha256_file(os.path.join(out_dir, f"ccd-{version}-linux-amd64")),
        "@SHA_ARM64@": sha256_file(os.path.join(out_dir, f"ccd-{version}-linux-arm64")),
        "@PUBKEY_PEM@": pub_pem,
        "@GITHUB_REPO@": args.github_repo,
    }
    for k, v in replacements.items():
        script = script.replace(k, v)
    if "@" + "VERSION" + "@" in script:
        raise ReleaseError("the upgrade script template was not fully substituted")
    write_lf(script_path, script)
    os.chmod(script_path, 0o755)
    staged.append(script_name)

    compat_src = os.path.abspath(args.compat or DEFAULT_COMPAT)
    compat = load_compat(compat_src)
    compat_dst = os.path.join(out_dir, "compat.json")
    with open(compat_dst, "w", encoding="utf-8", newline="\n") as f:
        json.dump(compat, f, indent=2, ensure_ascii=False)
        f.write("\n")
    staged.append("compat.json")

    sums = []
    for name in staged:
        p = os.path.join(out_dir, name)
        digest = sha256_file(p)
        sums.append(f"{digest}  {name}")
        print(f"[+] {name} ({os.path.getsize(p)} bytes) sha256={digest}")
    sums_path = os.path.join(out_dir, "SHA256SUMS")
    write_lf(sums_path, "\n".join(sorted(sums)) + "\n")

    print("[*] 签名 SHA256SUMS 与 compat.json")
    sign_file(key["private_key_b64"], sums_path, sums_path + ".ed25519")
    sign_file(key["private_key_b64"], compat_dst, compat_dst + ".ed25519")

    print("[*] 自校验签名与摘要")
    verify_release_dir(out_dir, embedded)

    print(f"[+] 发布目录：{out_dir}")
    print("[i] 上传到 GitHub Release 时保持文件名不变；启动器按文件名选择产物。")
    return 0


def public_key_pem(pub_b64: str) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
    return pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")


def verify_release_dir(directory: str, pub_b64: str) -> None:
    sums_path = os.path.join(directory, "SHA256SUMS")
    if not os.path.isfile(sums_path):
        raise ReleaseError(f"{directory} 缺少 SHA256SUMS")
    verify_file(pub_b64, sums_path, sums_path + ".ed25519")
    compat_path = os.path.join(directory, "compat.json")
    if not os.path.isfile(compat_path):
        raise ReleaseError(f"{directory} 缺少 compat.json")
    verify_file(pub_b64, compat_path, compat_path + ".ed25519")
    load_compat(compat_path)

    listed = {}
    with open(sums_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            digest, name = line.split(None, 1)
            listed[name] = digest
    for name, digest in listed.items():
        path = os.path.join(directory, name)
        if not os.path.isfile(path):
            raise ReleaseError(f"SHA256SUMS 列出了 {name}，但文件不存在")
        got = sha256_file(path)
        if got != digest:
            raise ReleaseError(f"{name} 的 SHA256 不匹配：{got} != {digest}")
    for name in os.listdir(directory):
        if name in ("SHA256SUMS", "SHA256SUMS.ed25519", "compat.json.ed25519"):
            continue
        if name not in listed:
            raise ReleaseError(f"{name} 未列入 SHA256SUMS")
    print(f"[+] 签名与 {len(listed)} 个摘要全部校验通过")


def cmd_verify(args) -> int:
    pub = args.public_key or read_embedded_public_key()
    verify_release_dir(os.path.abspath(args.dir), pub)
    return 0


def host_arch() -> str:
    return "amd64" if sys.maxsize > 2**32 else "386"


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="构建并签名 CCD 启动器发布产物")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="生成 Ed25519 签名密钥")
    k.add_argument("--out", default=DEFAULT_KEY)
    k.set_defaults(func=cmd_keygen)

    b = sub.add_parser("build", help="构建并签名一个发布")
    b.add_argument("--version", required=True)
    b.add_argument("--bin-dir", default="")
    b.add_argument("--out-dir", default="")
    b.add_argument("--key-file", default=DEFAULT_KEY)
    b.add_argument("--deploy-env", default=os.path.join(LAUNCHER, "packaging", "deploy.local.env"))
    b.add_argument("--compat", default=DEFAULT_COMPAT)
    b.add_argument("--gitee-repo", default=DEFAULT_GITEE_REPO,
                   help="Gitee owner/repo embedded in the first-upgrade script")
    b.add_argument("--github-repo", default=DEFAULT_GITHUB_REPO,
                   help="GitHub mirror embedded in the first-upgrade script config")
    b.add_argument("--skip-build", action="store_true")
    b.add_argument("--allow-existing-out", action="store_true")
    b.set_defaults(func=cmd_build)

    v = sub.add_parser("verify", help="校验一个发布目录的签名与摘要")
    v.add_argument("--dir", required=True)
    v.add_argument("--public-key", default="")
    v.set_defaults(func=cmd_verify)
    return p.parse_args(argv)


def main() -> int:
    args = parse_args()
    return args.func(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ReleaseError as e:
        print(f"[!] {e}", file=sys.stderr)
        sys.exit(1)
