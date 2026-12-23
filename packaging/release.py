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
  python packaging/release.py build --version 1.6.3  # clean HEAD tagged v1.6.3
  python packaging/release.py verify --dir release-1.6.3
"""

import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile

LAUNCHER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(LAUNCHER)
DEFAULT_KEY = os.path.join(REPO, "secrets", "ccd-release-ed25519.json")
DEFAULT_COMPAT = os.path.join(LAUNCHER, "internal", "protocol", "compat.json")
DEFAULT_GITEE_REPO = "yzcjwds/ccd-launcher"
DEFAULT_GITHUB_REPO = "YZCJWDS/ccd-launcher"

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
COMMIT_RE = r"[0-9a-f]{40}"
VERSION_RE = r"[0-9]+\.[0-9]+\.[0-9]+"
SIDECARS = {"SHA256SUMS", "SHA256SUMS.ed25519", "compat.json.ed25519"}
DEPLOY_DEFAULTS = {
    "main.deploySSHHost": "", "main.deploySSHPort": "22",
    "main.deployServerPort": "8787", "main.deployServerURL": "",
    "main.deployCertSHA256": "", "main.deployKnownHostsLine": "",
    "main.deployTunnelUser": "ccd-tunnel", "main.deployLauncherRepo": "",
    "main.deployKnownHostsToken": "",
}
DEPLOY_ENV_TO_STAMP = {
    "CCD_DEPLOY_SSH_HOST": "main.deploySSHHost",
    "CCD_DEPLOY_SSH_PORT": "main.deploySSHPort",
    "CCD_DEPLOY_SERVER_PORT": "main.deployServerPort",
    "CCD_DEPLOY_SERVER_URL": "main.deployServerURL",
    "CCD_DEPLOY_CERT_SHA256": "main.deployCertSHA256",
    "CCD_DEPLOY_KNOWN_HOSTS": "main.deployKnownHostsLine",
    "CCD_DEPLOY_TUNNEL_USER": "main.deployTunnelUser",
    "CCD_LAUNCHER_REPO": "main.deployLauncherRepo",
}


class ReleaseError(Exception):
    pass


# ---------- helpers ----------

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_source_version(root=None) -> str:
    with open(os.path.join(root or LAUNCHER, "main.go"), "r", encoding="utf-8") as f:
        text = f.read()
    m = re.search(r'^\s*(?:var\s+)?appVersion\s*=\s*"([^"]+)"', text, re.M)
    if not m:
        raise ReleaseError("main.go 中找不到 appVersion")
    return m.group(1)


def read_embedded_public_key(root=None) -> str:
    with open(os.path.join(root or LAUNCHER, "signing.go"), "r", encoding="utf-8") as f:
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


def sign_compat_bundle(priv_b64: str, manifest: dict) -> bytes:
    """Create a single purpose-bound envelope for the protocol manifest."""
    from cryptography.hazmat.primitives.asymmetric import ed25519

    payload = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    purpose, key_id = "ccd.compatibility.manifest.v1", "release-v1"
    schema, sequence = manifest["schema_version"], manifest["sequence"]
    digest = hashlib.sha256(payload).hexdigest()
    message = f"{purpose}\n{key_id}\n{schema}\n{sequence}\n{digest}".encode("ascii")
    private = ed25519.Ed25519PrivateKey.from_private_bytes(base64.b64decode(priv_b64))
    signature = base64.b64encode(private.sign(message)).decode("ascii")
    envelope = {
        "purpose": purpose, "key_id": key_id,
        "schema_version": schema, "sequence": sequence,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signature": signature,
    }
    return (json.dumps(envelope, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def verify_compat_bundle(pub_b64: str, data: bytes) -> dict:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519

    try:
        envelope = json.loads(data)
        if envelope.get("purpose") != "ccd.compatibility.manifest.v1" or envelope.get("key_id") != "release-v1":
            raise ReleaseError("compatibility bundle purpose or key id mismatch")
        raw = base64.b64decode(envelope["payload"], validate=True)
        payload = json.loads(raw)
        digest = hashlib.sha256(raw).hexdigest()
        schema, sequence = envelope["schema_version"], envelope["sequence"]
        message = f"{envelope['purpose']}\n{envelope['key_id']}\n{schema}\n{sequence}\n{digest}".encode("ascii")
        signature = base64.b64decode(envelope["signature"], validate=True)
        public = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64, validate=True))
        public.verify(signature, message)
        if payload.get("schema_version") != schema or payload.get("sequence") != sequence:
            raise ReleaseError("compatibility bundle metadata does not match payload")
        validate_compat(payload)
        return payload
    except ReleaseError:
        raise
    except (InvalidSignature, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ReleaseError("compatibility bundle signature or structure is invalid") from exc


def verify_file(pub_b64: str, path: str, sig_path: str) -> bytes:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519

    with open(path, "rb") as f:
        data = f.read()
    with open(sig_path, "r", encoding="utf-8") as f:
        lines = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    if len(lines) != 1:
        raise ReleaseError(f"{sig_path} 不是单行 base64 签名")
    try:
        sig = base64.b64decode(lines[0].removeprefix("ed25519:"), validate=True)
        pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64, validate=True))
        pub.verify(sig, data)
    except (InvalidSignature, ValueError):
        raise ReleaseError(f"{path} 的签名校验失败")
    return data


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
    parts = []
    for env_key, stamp in DEPLOY_ENV_TO_STAMP.items():
        value = env.get(env_key, "")
        if not value:
            continue
        if '"' in value or "\n" in value:
            raise ReleaseError(f"{env_key} 含引号或换行，无法安全注入")
        parts.append(f'-X "{stamp}={value}"')
    return " ".join(parts)


def deployment_stamps(env: dict) -> dict:
    stamps = dict(DEPLOY_DEFAULTS)
    for env_key, stamp in DEPLOY_ENV_TO_STAMP.items():
        if env.get(env_key):
            stamps[stamp] = env[env_key]
    return stamps


def validate_private_deployment(env: dict) -> None:
    required = ("CCD_DEPLOY_SSH_HOST", "CCD_DEPLOY_CERT_SHA256", "CCD_DEPLOY_KNOWN_HOSTS")
    if any(not env.get(key, "").strip() for key in required):
        raise ReleaseError("private deployment requires SSH host, TLS fingerprint and SSH host key")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", env["CCD_DEPLOY_CERT_SHA256"].replace(":", "")):
        raise ReleaseError("private deployment has an invalid TLS fingerprint")
    fields = env["CCD_DEPLOY_KNOWN_HOSTS"].split()
    if len(fields) < 3 or not fields[1].startswith(("ssh-", "ecdsa-")):
        raise ReleaseError("private deployment has an invalid known_hosts line")
    for key in ("CCD_DEPLOY_SSH_PORT", "CCD_DEPLOY_SERVER_PORT"):
        value = env.get(key, "22" if key.endswith("SSH_PORT") else "8787")
        if not value.isdigit() or not 1 <= int(value) <= 65535:
            raise ReleaseError("private deployment has an invalid port")


def verify_public_text(data: bytes, name: str) -> None:
    patterns = [
        rb"(?i)(?:CCD_DEPLOY_[A-Z_]+|main\.deploy[A-Za-z]+)\s*=",
        rb"(?i)(?:BUILD_MODE\s*[=:]\s*private|main\.buildMode=private)",
        rb"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-\S+)\s+[A-Za-z0-9+/]{40,}",
        rb"""(?i)(?:cert_sha256|tls_fingerprint|ssh_host|known_hosts_line)["']?\s*[:=]\s*["']?[A-Za-z0-9\[]""",
    ]
    if any(re.search(p, data) for p in patterns):
        raise ReleaseError(f"{name}: deployment parameter or private build marker in public attachment")
    for token in re.findall(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", data):
        try:
            addr = ipaddress.ip_address(token.decode())
        except ValueError:
            continue
        if not (addr.is_loopback or addr.is_unspecified or
                any(addr in ipaddress.ip_network(net) for net in
                    ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))):
            raise ReleaseError(f"{name}: non-example server address in public attachment")


# ---------- local source gate ----------

def tool_env() -> dict:
    # In particular, do not inherit a different index/worktree, replacement
    # refs, a Go workspace, an overlay, or user-supplied compiler/linker flags.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "GO"))}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_ATTR_NOSYSTEM="1", GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
               GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="file",
               GOENV="off", GOWORK="off", GOFLAGS="", GOTOOLCHAIN="local",
               GOPROXY="off", CGO_ENABLED="0")
    return env


def git(root, *args) -> bytes:
    cmd = ["git", "--no-optional-locks", "-c", f"core.hooksPath={os.devnull}",
           "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", *args]
    result = subprocess.run(cmd, cwd=root, env=tool_env(), capture_output=True)
    if result.returncode:
        raise ReleaseError(f"git {args[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def commit_at(root, ref: str) -> str:
    value = git(root, "rev-parse", "--verify", ref + "^{commit}").strip().decode("ascii")
    if not re.fullmatch(COMMIT_RE, value):
        raise ReleaseError(f"Expected a full commit SHA for {ref}")
    return value


def check_tree(root: Path, commit: str, *, detached: bool) -> None:
    status = ["status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none"]
    if detached:
        if git(root, "rev-parse", "--abbrev-ref", "HEAD").strip() != b"HEAD":
            raise ReleaseError("Build checkout is not detached")
        status.append("--ignored")
    if git(root, *status):
        raise ReleaseError("Release requires a clean Git tree, including untracked files")
    if any(not entry.startswith(b"H ") for entry in git(root, "ls-files", "-v", "-z").split(b"\0") if entry):
        raise ReleaseError("Refusing hidden index changes (skip-worktree or assume-unchanged)")

    # 'git status' can be clean even when a filter changed the source bytes.
    # Compare against the commit, not the index or a filtered working copy.
    files = set()
    for entry in git(root, "ls-tree", "-rz", commit).split(b"\0"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        mode, kind, oid = meta.split()
        rel = name.decode("utf-8")
        path = root / rel
        if (kind != b"blob" or mode not in (b"100644", b"100755") or
                rel.lower() == "packaging/deploy.local.env" or path.resolve() != path):
            raise ReleaseError(f"Unsupported release source: {rel}")
        data = path.read_bytes()
        if not detached and b"\0" not in data:
            # Operator checkouts may have Git's normal CRLF conversions.
            data = data.replace(b"\r\n", b"\n")
        actual = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
        if actual != oid.decode("ascii"):
            raise ReleaseError(f"{rel} differs from its committed blob")
        files.add(rel)
    if not {"main.go", "signing.go", "go.mod", "internal/protocol/compat.json",
            "packaging/first_upgrade_template.sh"} <= files:
        raise ReleaseError("Missing tracked release source files")
    if detached:
        # Also catch ignored files, empty directories and nested repositories.
        expected = {part for name in files for part in (Path(name), *Path(name).parents)}
        for directory, dirs, names in os.walk(root):
            if Path(directory) == root:
                dirs.remove(".git")
            for name in dirs + names:
                rel = (Path(directory) / name).relative_to(root)
                if rel not in expected:
                    raise ReleaseError(f"Unexpected build input: {rel}")


def require_source(version: str, *, checkout=None, expected=None) -> str:
    if not re.fullmatch(VERSION_RE, version):
        raise ReleaseError(f"--version must be x.y.z: {version!r}")
    root = Path(checkout or LAUNCHER).resolve()
    if Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel").strip())).resolve() != root:
        raise ReleaseError("Launcher must be the root of its own Git repository")
    head = commit_at(root, "HEAD")
    if expected is not None and head != expected:
        raise ReleaseError(f"HEAD changed from {expected} to {head}")
    # Resolve the exact tag ref (never a similarly named branch), then peel
    # its object id. Neither build nor publish creates or moves a tag.
    tag = "refs/tags/v" + version
    tag_id = git(root, "show-ref", "--verify", "--hash", tag).strip().decode("ascii")
    if commit_at(root, tag_id) != head:
        raise ReleaseError(f"{tag} does not point to HEAD {head}")
    check_tree(root, head, detached=checkout is not None)
    src = read_source_version(root)
    if src != version:
        raise ReleaseError(f"main.go appVersion {src} != {version}")
    return head


def detached_checkout(root: Path, version: str, commit: str) -> None:
    # A separate local clone avoids the operator's hooks, info/attributes,
    # filter configuration and ignored files. Never write the original .git.
    git(LAUNCHER, "clone", "--local", "--shared", "--no-checkout", "--template=",
        "--", LAUNCHER, str(root))
    info = root / ".git" / "info"
    info.mkdir(exist_ok=True)
    write_lf(info / "attributes", "* -text -eol -filter -ident -working-tree-encoding\n")
    git(root, "checkout", "--detach", commit)
    require_source(version, checkout=root, expected=commit)


# ---------- compat manifest ----------

def load_compat(path: str) -> dict:
    if not os.path.isfile(path):
        raise ReleaseError(f"找不到兼容清单 {path}")
    with open(path, "r", encoding="utf-8") as f:
        m = json.load(f)
    validate_compat(m)
    return m


def validate_compat(m: dict) -> None:
    if m.get("schema_version") != 1:
        raise ReleaseError("compat.json 的 schema_version 必须是 1")
    if not isinstance(m.get("sequence"), int) or m["sequence"] <= 0:
        raise ReleaseError("compat.json 需要正整数 sequence")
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
        if c.get("release_tag") != "v" + ver:
            raise ReleaseError(f"compat.json 的 {ver} 缺少 release_tag")
        assets = c.get("assets") or []
        if not assets and not c.get("recognition_only"):
            raise ReleaseError(f"compat.json 的 {ver} 没有产物")
        if c.get("recognition_only") and (c.get("tested") or c.get("approved")):
            raise ReleaseError(f"compat.json 的 {ver} 识别-only 条目不能标记 tested/approved")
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


def binaries(version: str):
    for target, pattern in ARTIFACTS:
        yield target, pattern.format(ver=version), False
    yield "windows/amd64", GUI_ARTIFACT.format(ver=version), True


def package_names(version: str) -> set:
    return {f"CCD-Client-{version}-windows-x64.zip",
            f"ccd-client-{version}-ubuntu-amd64.tar.gz",
            f"ccd-client-{version}-ubuntu-arm64-cli.tar.gz"}


def verify_package(path, mode, version=None, commit=None):
    # Lazy import: package tooling shares the binary inspector in this module.
    import build_packages
    try:
        build_packages.verify_package_attachment(str(path), mode, version, commit)
    except build_packages.BuildError as exc:
        raise ReleaseError(str(exc)) from exc


def go_build(root: Path, out: Path, target: str, gui: bool, version: str,
             commit: str, mode: str, deploy: str) -> None:
    goos, goarch = target.split("/")
    var = "buildVersion" if gui else "appVersion"
    flags = f"-X main.buildCommit={commit} -X main.{var}={version} -X main.buildMode={mode}"
    if deploy and not gui:
        flags += " " + deploy
    cmd = ["go", "build", "-trimpath", "-buildvcs=true", "-mod=readonly",
           "-ldflags", flags, "-o", str(out), "./cmd/ccdgui" if gui else "."]
    # CalledProcessError would expose the private deployment flags.
    result = subprocess.run(cmd, cwd=root, env=dict(tool_env(), GOOS=goos, GOARCH=goarch),
                            capture_output=True)
    if result.returncode:
        detail = "" if deploy and not gui else result.stderr.decode(errors="replace").strip()
        raise ReleaseError(f"go build failed for {out.name} (exit {result.returncode}) {detail}")


def image_ranges(data: bytes, target: str):
    """Map addresses from go tool nm to file bytes for our three 64-bit targets."""
    if target == "windows/amd64" and data.startswith(b"MZ"):
        pe, = struct.unpack_from("<I", data, 0x3c)
        magic, machine, count, opt_size = struct.unpack_from("<4sHH12xH", data, pe)
        opt = pe + 24
        if magic != b"PE\0\0" or machine != 0x8664 or data[opt:opt+2] != b"\x0b\x02":
            raise ReleaseError("Expected an amd64 PE32+ image")
        base, = struct.unpack_from("<Q", data, opt + 24)
        for i in range(count):
            virtual, addr, size, offset = struct.unpack_from("<IIII", data, opt + opt_size + i * 40 + 8)
            yield base + addr, max(virtual, size), offset, size
    elif target.startswith("linux/") and data.startswith(b"\x7fELF\x02\x01"):
        machine, = struct.unpack_from("<H", data, 18)
        if machine != {"linux/amd64": 62, "linux/arm64": 183}[target]:
            raise ReleaseError(f"Expected a {target} ELF image")
        phoff, = struct.unpack_from("<Q", data, 32)
        step, count = struct.unpack_from("<HH", data, 54)
        for i in range(count):
            kind, offset, addr, size, memory = struct.unpack_from("<I4xQQ8xQQ", data, phoff + i * step)
            if kind == 1:  # PT_LOAD
                yield addr, memory, offset, size
    else:
        raise ReleaseError(f"Not a {target} binary")


def verify_stamps(path: Path, target: str, stamps: dict) -> None:
    # -trimpath intentionally omits -ldflags from Go build info. A SHA in
    # vcs.revision alone does not prove that -X set a live string variable.
    nm = subprocess.run(["go", "tool", "nm", str(path)], cwd=path.parent,
                        env=tool_env(), capture_output=True)
    if nm.returncode:
        raise ReleaseError(f"Cannot inspect symbols in {path.name}")
    symbols = {}
    for line in nm.stdout.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2].startswith(b"main."):
            name = fields[2].decode(errors="replace")
            if name in stamps or name.removesuffix(".str") in stamps:
                if name in symbols:
                    raise ReleaseError(f"{path.name}: duplicate {name}")
                symbols[name] = int(fields[0], 16)
    data = path.read_bytes()
    ranges = list(image_ranges(data, target))

    def at(addr, length):
        for start, size, offset, raw_size in ranges:
            if start <= addr and addr + length <= start + size:
                pos = offset + addr - start
                available = max(0, min(length, raw_size - (addr - start)))
                return data[pos:pos + available] + b"\0" * (length - available)
        raise ReleaseError(f"Invalid linked address in {path.name}")

    for name, value in stamps.items():
        encoded = value.encode("utf-8")
        if name not in symbols:
            raise ReleaseError(f"{path.name}: missing linker stamp {name}")
        ptr, length = struct.unpack("<QQ", at(symbols[name], 16))
        string_symbol = symbols.get(name + ".str")
        if (length != len(encoded) or
                (string_symbol is not None and ptr != string_symbol) or
                (length and at(ptr, length) != encoded)):
            raise ReleaseError(f"{path.name}: incorrect linker stamp {name}")


def verify_present_stamps(path: Path, target: str, stamps: dict) -> None:
    """Check every requested linker value that the final binary actually carries."""
    nm = subprocess.run(["go", "tool", "nm", str(path)], cwd=path.parent,
                        env=tool_env(), capture_output=True)
    if nm.returncode:
        raise ReleaseError(f"Cannot inspect symbols in {path.name}")
    symbol_types = {}
    for line in nm.stdout.splitlines():
        fields = line.split()
        if len(fields) == 3:
            symbol_types[fields[2].decode(errors="replace")] = fields[1].decode(errors="replace")
    # Inspect live defaults too: source literals do not have a .str symbol.
    # Only variables eliminated as unused by the linker may be absent.
    present = {name: value for name, value in stamps.items()
               if name in symbol_types or name + ".str" in symbol_types}
    if present:
        verify_stamps(path, target, present)


def verify_binary(path: Path, target: str, gui: bool, version: str, commit: str,
                  mode: str | None, *, run: bool, deployment=None) -> None:
    result = subprocess.run(["go", "version", "-m", "-json", str(path)], cwd=path.parent,
                            env=tool_env(), capture_output=True)
    if result.returncode:
        raise ReleaseError(f"Cannot read Go metadata for {path.name}")
    info = json.loads(result.stdout)
    settings = {item["Key"]: item["Value"] for item in info["Settings"]}
    if mode == "public" and re.search(r"main\.deploy[A-Za-z]+\s*=", settings.get("-ldflags", "")):
        raise ReleaseError(f"{path.name}: deployment linker input in public binary")
    goos, goarch = target.split("/")
    required = {"vcs": "git", "vcs.revision": commit, "vcs.modified": "false",
                "GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0", "-trimpath": "true"}
    package = "ccdlauncher/cmd/ccdgui" if gui else "ccdlauncher"
    if (info["Path"] != package or info["Main"]["Path"] != "ccdlauncher" or
            info["Main"]["Version"] != "v" + version or len(settings) != len(info["Settings"]) or
            any(settings.get(k) != v for k, v in required.items())):
        raise ReleaseError(f"{path.name}: wrong package, version, platform or dirty Go metadata")
    stamps = {"main.buildCommit": commit,
              "main.buildVersion" if gui else "main.appVersion": version}
    if mode is not None:
        stamps["main.buildMode"] = mode
    verify_stamps(path, target, stamps)
    if not gui and mode == "public":
        verify_present_stamps(path, target, DEPLOY_DEFAULTS)
    elif not gui and deployment is not None:
        verify_present_stamps(path, target, deployment)
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine)
    if run and not gui and target == f"{platform.system().lower()}/{arch}":
        result = subprocess.run([str(path), "-version"], cwd=path.parent, env=tool_env(),
                                capture_output=True, text=True, timeout=60)
        wanted = f"ccd-launcher {version} ({target}) commit={commit}\n"
        if result.returncode or result.stdout != wanted or result.stderr:
            raise ReleaseError(f"{path.name}: unexpected -version output")


def verify_binaries(directory: Path, version: str, commit: str, mode: str | None = None, *,
                    run=True, deployment=None) -> None:
    for target, name, gui in binaries(version):
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise ReleaseError(f"Missing binary: {name}")
        verify_binary(path, target, gui, version, commit, mode, run=run, deployment=deployment)


def output_dirs(args, version: str):
    root = Path(LAUNCHER).resolve()
    mode = args.mode
    dist = Path(args.bin_dir or root / f"dist-{mode}-{version}").resolve()
    out = Path(args.out_dir or root / f"release-{mode}-{version}").resolve()
    protected = [Path(p).resolve() for p in PROTECTED_DIRS] + [root / ".git"]
    if dist.is_relative_to(out) or out.is_relative_to(dist):
        raise ReleaseError("Build and release directories must be separate")
    for directory in (dist, out):
        if any(directory.is_relative_to(p) for p in protected):
            raise ReleaseError(f"Refusing to write protected directory {directory}")
        if directory.exists() and (not directory.is_dir() or any(directory.iterdir())):
            raise ReleaseError(f"Output directory must be new or empty: {directory}")
    return dist, out


def cmd_build(args) -> int:
    version = args.version
    if args.skip_build or args.allow_existing_out:
        raise ReleaseError("Reusing binaries or overwriting releases is not permitted")
    if Path(args.compat).resolve() != Path(DEFAULT_COMPAT).resolve():
        raise ReleaseError("Release builds require the committed compatibility manifest")
    if args.mode == "private":
        if not args.deploy_env:
            raise ReleaseError("private builds require an explicit --deploy-env")
        deploy_path = Path(args.deploy_env).expanduser().resolve()
        if not deploy_path.is_file():
            raise ReleaseError("private build deployment configuration does not exist")
    elif args.deploy_env:
        raise ReleaseError("public builds do not accept or read deployment configuration; omit --deploy-env")
    else:
        deploy_path = None
    commit = require_source(version)
    dist, out = output_dirs(args, version)
    with tempfile.TemporaryDirectory(prefix="ccd-build-") as tmp:
        root = Path(tmp).resolve() / "source"
        stage = root.parent / "stage"
        detached_checkout(root, version, commit)
        embedded = read_embedded_public_key(root)
        if embedded != read_embedded_public_key():
            raise ReleaseError("Checkout signing key does not match source")
        key = load_key(os.path.abspath(args.key_file))
        if key.get("public_key_b64") != embedded:
            raise ReleaseError("签名私钥与 signing.go 内置公钥不匹配")

        # Public builds never resolve or open a deployment configuration. The
        # private path is accepted only after an explicit mode and file.
        deploy_env = parse_deploy_env(str(deploy_path)) if deploy_path is not None else {}
        if args.mode == "private":
            validate_private_deployment(deploy_env)
        deploy = deploy_ldflags(deploy_env)
        stage.mkdir()
        for target, name, gui in binaries(version):
            print(f"[*] go build {name} ({commit})")
            go_build(root, stage / name, target, gui, version, commit, args.mode, deploy)
        require_source(version, checkout=root, expected=commit)
        verify_binaries(stage, version, commit, args.mode,
                        deployment=deployment_stamps(deploy_env) if args.mode == "private" else None)
        require_source(version, expected=commit)
        sign_stage(args, root, stage, commit, key)
        verify_release_dir(stage, read_embedded_public_key(root), version=version,
                           commit=commit, require_mode=args.mode)

        # Expose only a complete self-verified release, never reuse old files.
        output_dirs(args, version)
        dist.mkdir(parents=True, exist_ok=True)
        for _, name, gui in binaries(version):
            shutil.copy2(stage / name, dist / ("CCD-GUI.exe" if gui else name))
        write_lf(dist / "BUILD_MODE", args.mode + "\n")
        shutil.copytree(stage, out, dirs_exist_ok=True)
        verify_release_dir(out, read_embedded_public_key(root), version=version,
                           commit=commit, require_mode=args.mode)
    print(f"[+] {args.mode} 发布目录：{out} ({commit})")
    return 0


def sign_stage(args, root: Path, out_dir: Path, commit: str, key: dict) -> None:
    version = args.version
    staged = [name for _, name, _ in binaries(version)]

    # The first-upgrade script carries the pinned digests and the public key,
    # so it is generated after the binaries exist and is itself published.
    script_name = f"ccd-first-upgrade-{version}.sh"
    script_path = os.path.join(out_dir, script_name)
    pub_pem = public_key_pem(key["public_key_b64"])
    with open(root / "packaging" / "first_upgrade_template.sh", "r", encoding="utf-8") as f:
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

    compat = load_compat(root / "internal" / "protocol" / "compat.json")
    compat_dst = os.path.join(out_dir, "compat.json")
    with open(compat_dst, "w", encoding="utf-8", newline="\n") as f:
        json.dump(compat, f, indent=2, ensure_ascii=False)
        f.write("\n")
    staged.append("compat.json")
    bundle_dst = os.path.join(out_dir, "compat.bundle")
    with open(bundle_dst, "wb") as f:
        f.write(sign_compat_bundle(key["private_key_b64"], compat))
    staged.append("compat.bundle")

    write_lf(out_dir / "BUILD_COMMIT", commit + "\n")
    staged.append("BUILD_COMMIT")
    write_lf(out_dir / "BUILD_MODE", args.mode + "\n")
    staged.append("BUILD_MODE")

    for item in args.package:
        source = Path(item).resolve()
        if source.name not in package_names(version) or source.name in staged:
            raise ReleaseError("Unexpected or duplicate offline package")
        shutil.copyfile(source, out_dir / source.name)
        verify_package(out_dir / source.name, args.mode, version, commit)
        staged.append(source.name)

    sums = []
    for name in staged:
        p = os.path.join(out_dir, name)
        digest = sha256_file(p)
        sums.append(f"{digest}  {name}")
        print(f"[+] {name} ({os.path.getsize(p)} bytes) sha256={digest}")
    sums_path = os.path.join(out_dir, "SHA256SUMS")
    write_lf(sums_path, "\n".join(sorted(sums)) + "\n")

    print("[*] 签名 SHA256SUMS、compat.json 与 purpose-bound compat.bundle")
    sign_file(key["private_key_b64"], sums_path, sums_path + ".ed25519")
    sign_file(key["private_key_b64"], compat_dst, compat_dst + ".ed25519")


def public_key_pem(pub_b64: str) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
    return pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")


def verify_release_dir(directory, pub_b64: str, *, version=None, commit=None, require_mode=None) -> None:
    root = Path(directory).absolute()
    files = set()
    for path in root.iterdir():
        if path.is_symlink() or not path.is_file():
            raise ReleaseError(f"Unexpected release entry: {path.name}")
        files.add(path.name)
    missing = (SIDECARS | {"compat.json", "compat.bundle"}) - files
    if missing:
        raise ReleaseError(f"Missing release files: {sorted(missing)}")

    # Parse exactly the bytes that passed both local signature checks.
    sums = verify_file(pub_b64, root / "SHA256SUMS", root / "SHA256SUMS.ed25519")
    compat = verify_file(pub_b64, root / "compat.json", root / "compat.json.ed25519")
    validate_compat(json.loads(compat))
    bundle = verify_compat_bundle(pub_b64, (root / "compat.bundle").read_bytes())
    if bundle != json.loads(compat):
        raise ReleaseError("compat.bundle payload differs from compat.json")
    listed = {}
    for line in sums.decode("ascii").splitlines():
        if not line:
            continue
        match = re.fullmatch(r"([0-9a-f]{64})  ([a-zA-Z0-9][a-zA-Z0-9_.-]*)", line)
        if not match or match[2] in listed:
            raise ReleaseError("Malformed or duplicate entry in SHA256SUMS")
        listed[match[2]] = match[1]
    if set(listed) != files - SIDECARS:
        raise ReleaseError("Release files differ from SHA256SUMS")
    if commit is not None and "BUILD_COMMIT" not in listed:
        raise ReleaseError("Missing signed BUILD_COMMIT")
    mode = None
    if "BUILD_MODE" in listed:
        mode_data = (root / "BUILD_MODE").read_bytes()
        if mode_data not in (b"public\n", b"private\n"):
            raise ReleaseError("Malformed BUILD_MODE")
        mode = mode_data[:-1].decode("ascii")
    if require_mode is not None and mode != require_mode:
        raise ReleaseError(f"Release build mode is {mode or 'missing'}, expected {require_mode}")
    if version is None:
        versions = {m[1] for name in listed
                    if (m := re.fullmatch(rf"ccd-({VERSION_RE})-windows-amd64\.exe", name))}
        if len(versions) != 1:
            raise ReleaseError("Cannot determine release version from SHA256SUMS")
        version = versions.pop()
    required = {name for _, name, _ in binaries(version)} | {"compat.json", "compat.bundle"}
    # v1.6.0 predated the first-upgrade script. Through v1.6.2 there was no
    # signed commit. This compatibility path is never used for publication.
    if "BUILD_COMMIT" in listed or tuple(map(int, version.split("."))) > (1, 6, 2):
        required.add("BUILD_COMMIT")
    if mode is not None or require_mode is not None:
        required.add("BUILD_MODE")
    if version != "1.6.0" or "BUILD_COMMIT" in required:
        required.add(f"ccd-first-upgrade-{version}.sh")
    packages = set(listed) & package_names(version)
    required.update(packages)
    if set(listed) != required:
        raise ReleaseError(f"Incorrect asset set for v{version}: {sorted(set(listed) ^ required)}")
    for name, digest in listed.items():
        if sha256_file(root / name) != digest:
            raise ReleaseError(f"{name}: SHA256 mismatch")
        if mode == "public" and name not in packages and name not in {n for _, n, _ in binaries(version)}:
            verify_public_text((root / name).read_bytes(), name)
    for name in packages:
        if mode is None:
            raise ReleaseError("Offline package requires a signed build mode")
        provenance = (root / "BUILD_COMMIT").read_text(encoding="ascii").strip()
        verify_package(root / name, mode, version, provenance)
    if "BUILD_COMMIT" in listed:
        data = (root / "BUILD_COMMIT").read_bytes()
        if not re.fullmatch(COMMIT_RE + "\n", data.decode("ascii")):
            raise ReleaseError("Malformed BUILD_COMMIT")
        provenance = data[:-1].decode("ascii")
        if commit is not None and provenance != commit:
            raise ReleaseError("Signed BUILD_COMMIT does not match HEAD")
        # Offline verification can be given an arbitrary public key. Never
        # execute a downloaded artifact in that mode.
        verify_binaries(root, version, provenance, mode, run=commit is not None)
    print(f"[+] 签名与 {len(listed)} 个摘要全部校验通过")


def verify_for_publish(directory, version: str) -> str:
    """Return the verified full HEAD, or raise ReleaseError before any publishing."""
    try:
        commit = require_source(version)
        verify_release_dir(directory, read_embedded_public_key(), version=version,
                           commit=commit, require_mode="public")
        return require_source(version, expected=commit)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, struct.error,
            subprocess.SubprocessError) as exc:
        raise ReleaseError(f"Local release verification failed: {exc}") from exc


def cmd_verify(args) -> int:
    pub = args.public_key or read_embedded_public_key()
    verify_release_dir(os.path.abspath(args.dir), pub)
    return 0


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="构建并签名 CCD 启动器发布产物")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="生成 Ed25519 签名密钥")
    k.add_argument("--out", default=DEFAULT_KEY)
    k.set_defaults(func=cmd_keygen)

    b = sub.add_parser("build", help="构建并签名一个发布")
    b.add_argument("--version", required=True)
    b.add_argument("--package", action="append", default=[],
                   help="Final offline archive to verify, sign and publish (repeatable)")
    b.add_argument("--mode", choices=("public", "private"), default="public",
                   help="构建模式；私有模式还必须显式指定 --deploy-env")
    b.add_argument("--bin-dir", default="")
    b.add_argument("--out-dir", default="")
    b.add_argument("--key-file", default=DEFAULT_KEY)
    b.add_argument("--deploy-env", default=None,
                   help="仅 --mode private 使用的部署配置文件；public 模式不接受此参数")
    b.add_argument("--compat", default=DEFAULT_COMPAT)
    b.add_argument("--gitee-repo", default=DEFAULT_GITEE_REPO,
                   help="Gitee owner/repo embedded in the first-upgrade script")
    b.add_argument("--github-repo", default=DEFAULT_GITHUB_REPO,
                   help="GitHub mirror embedded in the first-upgrade script config")
    b.add_argument("--skip-build", action="store_true", help=argparse.SUPPRESS)
    b.add_argument("--allow-existing-out", action="store_true", help=argparse.SUPPRESS)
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
    except (ReleaseError, OSError, ValueError, TypeError, KeyError, AttributeError,
            struct.error, subprocess.SubprocessError) as e:
        print(f"[!] {e}", file=sys.stderr)
        sys.exit(1)
