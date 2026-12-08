#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Publish a signed CCD launcher release to Gitee and verify the download.

The Gitee API is not the GitHub API: a release is created with
POST /repos/{owner}/{repo}/releases and each file is uploaded separately with
POST /repos/{owner}/{repo}/releases/{id}/attach_files (multipart). The download
URL of an uploaded file is the one the API reports in
assets[].browser_download_url.

Authentication (never paste a token into a chat or a command line):
  1. create a Gitee personal access token in the web UI (official flow), then
  2. save it to ../secrets/gitee-token.txt with mode 600, or export GITEE_TOKEN,
     or store it with `git credential approve` for host gitee.com.
The token is read from the file/environment/credential helper and is never
printed.

Usage
-----
  python packaging/gitee_release.py publish --version 1.6.1
  python packaging/gitee_release.py verify  --version 1.6.1
"""

import argparse
import base64
import getpass
import hashlib
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

LAUNCHER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(LAUNCHER)
DEFAULT_TOKEN_FILE = os.path.join(REPO, "secrets", "gitee-token.txt")
DEFAULT_GITEE_REPO = "yzcjwds/ccd-launcher"
API = "https://gitee.com/api/v5"
REQUIRED = [
    "ccd-{ver}-linux-amd64",
    "ccd-{ver}-linux-arm64",
    "ccd-{ver}-windows-amd64.exe",
    "ccd-gui-{ver}-windows-amd64.exe",
    "compat.json",
    "compat.json.ed25519",
    "SHA256SUMS",
    "SHA256SUMS.ed25519",
    "ccd-first-upgrade-{ver}.sh",
]


class GiteeError(Exception):
    pass


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_token(token_file: str) -> str:
    if token_file and os.path.isfile(token_file):
        with open(token_file, "r", encoding="utf-8") as f:
            token = f.read().strip()
        if token:
            return token
    env = os.environ.get("GITEE_TOKEN", "").strip()
    if env:
        return env
    try:
        out = subprocess.run(
            ["git", "credential", "fill"],
            input="protocol=https\nhost=gitee.com\n\n",
            capture_output=True, text=True, timeout=30,
        )
        for line in out.stdout.splitlines():
            if line.startswith("password="):
                token = line.split("=", 1)[1].strip()
                # A short account password is not an API token; do not try it.
                if len(token) >= 20:
                    return token
    except Exception:
        pass
    raise GiteeError(
        "no Gitee access token found.\n"
        f"  Save one to {token_file} (mode 600), or export GITEE_TOKEN.\n"
        "  Create it in Gitee: 设置 → 私人令牌 (official flow). Never paste it into a chat."
    )


def api(method: str, path: str, token: str, payload=None, multipart=None):
    url = API + path
    headers = {"User-Agent": "ccd-release-publisher", "Accept": "application/json"}
    data = None
    if multipart is not None:
        boundary, body = multipart
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        data = body
    elif payload is not None:
        headers["Content-Type"] = "application/json;charset=UTF-8"
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            body = resp.read()
            return resp.status, body
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def find_release(repo: str, tag: str, token: str):
    status, body = api("GET", f"/repos/{repo}/releases?per_page=100", token)
    if status != 200:
        raise GiteeError(f"cannot list releases: HTTP {status} {body[:200]!r}")
    for rel in json.loads(body):
        if rel.get("tag_name") == tag:
            return rel
    return None


def create_release(repo: str, tag: str, version: str, token: str):
    payload = {
        "access_token": token,
        "tag_name": tag,
        "name": f"CCD launcher {version}",
        "body": (
            f"CCD 启动器 {version}。\n\n"
            "- 启动器自更新（Ed25519 签名 + 完整 SHA256 校验 + 失败回滚）\n"
            "- Gitee 为首选更新源，GitHub 为备用源\n"
            "- 官方客户端版本由签名兼容清单按服务端协议选择\n\n"
            "首次升级：下载 ccd-first-upgrade-" + version + ".sh 并校验其 SHA256 后执行。\n"
            "之后：ccd update --check && ccd update"
        ),
        "target_commitish": "main",
        "prerelease": False,
    }
    status, body = api("POST", f"/repos/{repo}/releases", token, payload=payload)
    if status in (200, 201):
        return json.loads(body)
    existing = find_release(repo, tag, token)
    if existing:
        return existing
    raise GiteeError(f"cannot create release {tag}: HTTP {status} {body[:300]!r}")


def upload_asset(repo: str, release_id: int, path: str, token: str):
    name = os.path.basename(path)
    boundary = "----ccd" + base64.b16encode(os.urandom(8)).decode()
    with open(path, "rb") as f:
        content = f.read()
    parts = []
    parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"access_token\"\r\n\r\n{token}\r\n".encode())
    parts.append(
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
        f"Content-Type: application/octet-stream\r\n\r\n".encode()
    )
    parts.append(content)
    parts.append(f"\r\n--{boundary}--\r\n".encode())
    body = b"".join(parts)
    status, resp = api(
        "POST", f"/repos/{repo}/releases/{release_id}/attach_files?access_token={urllib.parse.quote(token)}",
        token, multipart=(boundary, body),
    )
    if status in (200, 201):
        return True
    text = resp.decode("utf-8", "replace")
    if "已存在" in text or "already" in text.lower():
        return False
    raise GiteeError(f"upload of {name} failed: HTTP {status} {text[:300]!r}")


def local_files(release_dir: str, version: str):
    files = []
    for name in REQUIRED:
        p = os.path.join(release_dir, name.format(ver=version))
        if not os.path.isfile(p):
            raise GiteeError(f"missing release artifact: {p}")
        files.append(p)
    return files


def publish(args) -> int:
    token = resolve_token(args.token_file)
    repo = args.repo
    tag = f"v{args.version}"
    release_dir = os.path.abspath(args.dir or os.path.join(LAUNCHER, f"release-{args.version}"))
    files = local_files(release_dir, args.version)

    # Never publish an unsigned release.
    verify = subprocess.run(
        [sys.executable, os.path.join(LAUNCHER, "packaging", "release.py"), "verify", "--dir", release_dir],
        capture_output=True, text=True,
    )
    if verify.returncode != 0:
        raise GiteeError("the local release directory does not verify:\n" + verify.stdout + verify.stderr)
    print("[+] local signatures and digests verified")

    rel = create_release(repo, tag, args.version, token)
    print(f"[+] release {tag} id={rel['id']}")
    existing = {a.get("name") for a in (rel.get("assets") or [])}
    for path in files:
        name = os.path.basename(path)
        if name in existing:
            print(f"[=] {name} already attached")
            continue
        upload_asset(repo, rel["id"], path, token)
        print(f"[+] uploaded {name} ({os.path.getsize(path)} bytes)")

    # Re-read the release and require every file to be listed.
    rel = find_release(repo, tag, token) or {}
    assets = {a.get("name"): a for a in (rel.get("assets") or [])}
    missing = [os.path.basename(p) for p in files if os.path.basename(p) not in assets]
    if missing:
        raise GiteeError(f"the release is missing assets after upload: {missing}")
    print(f"[+] all {len(files)} assets are listed on the release")
    verify_downloads(repo, tag, files, assets)
    return 0


def verify(args) -> int:
    # A public repository can be read without a token.
    token = ""
    repo = args.repo
    tag = f"v{args.version}"
    release_dir = os.path.abspath(args.dir or os.path.join(LAUNCHER, f"release-{args.version}"))
    files = local_files(release_dir, args.version)
    rel = find_release(repo, tag, token)
    if not rel:
        raise GiteeError(f"release {tag} not found on {repo}")
    assets = {a.get("name"): a for a in (rel.get("assets") or [])}
    verify_downloads(repo, tag, files, assets)
    return 0


def verify_downloads(repo: str, tag: str, files, assets) -> None:
    print(f"[*] downloading every asset of {tag} back from Gitee and comparing SHA256 ...")
    bad = 0
    for path in files:
        name = os.path.basename(path)
        a = assets.get(name)
        if not a:
            print(f"  FAIL  {name}: not listed")
            bad += 1
            continue
        url = a.get("browser_download_url") or f"https://gitee.com/{repo}/releases/download/{tag}/{name}"
        req = urllib.request.Request(url, headers={"User-Agent": "ccd-release-verifier"})
        with urllib.request.urlopen(req, timeout=180) as resp:
            data = resp.read()
        got = hashlib.sha256(data).hexdigest()
        want = sha256_file(path)
        ok = got == want
        print(f"  {'OK  ' if ok else 'FAIL'}  {name}  {got}")
        bad += 0 if ok else 1
    if bad:
        raise GiteeError(f"{bad} downloaded asset(s) do not match the local signed files")
    print("[+] every downloaded asset matches the local signed file")


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Publish a signed CCD launcher release to Gitee")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("publish", "verify"):
        s = sub.add_parser(name)
        s.add_argument("--version", required=True)
        s.add_argument("--repo", default=DEFAULT_GITEE_REPO)
        s.add_argument("--dir", default="")
        s.add_argument("--token-file", default=DEFAULT_TOKEN_FILE)
    return p.parse_args(argv)


def main() -> int:
    args = parse_args()
    return publish(args) if args.cmd == "publish" else verify(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except GiteeError as e:
        print(f"[!] {e}", file=sys.stderr)
        sys.exit(1)
