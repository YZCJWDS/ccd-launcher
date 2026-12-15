#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gitee transport only. All publication goes through publish_release.py."""
import base64
import json
import os
import subprocess
import urllib.error
import urllib.parse
import urllib.request

LAUNCHER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(LAUNCHER)
DEFAULT_TOKEN_FILE = os.path.join(REPO, "secrets", "gitee-token.txt")
DEFAULT_GITEE_REPO = "yzcjwds/ccd-launcher"
API = "https://gitee.com/api/v5"


class GiteeError(Exception):
    pass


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


def create_release(repo: str, tag: str, version: str, token: str, *, commit: str):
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
        "target_commitish": commit,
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


if __name__ == "__main__":
    raise SystemExit("Single-platform publishing is disabled. Use publish_release.py.")
