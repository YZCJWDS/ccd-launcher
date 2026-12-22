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


def verify_release_quota(repo: str, tag: str, paths, token: str):
    """Fail closed when known Gitee release assets would exceed its 1 GB quota."""
    total = 0
    target_names = set()
    page = 1
    while True:
        status, body = api(
            "GET", f"/repos/{repo}/releases?per_page=100&page={page}", token
        )
        if status != 200:
            raise GiteeError(f"cannot inspect Gitee attachment quota: HTTP {status}")
        releases = json.loads(body)
        if not isinstance(releases, list):
            raise GiteeError("cannot inspect Gitee attachment quota: malformed release list")
        for release in releases:
            assets = release.get("assets", [])
            if not isinstance(assets, list):
                raise GiteeError("cannot inspect Gitee attachment quota: malformed asset list")
            if release.get("tag_name") == tag:
                target_names.update(a.get("name") for a in assets if isinstance(a, dict))
            for asset in assets:
                size = asset.get("size") if isinstance(asset, dict) else None
                if not isinstance(size, int) or size < 0:
                    url = asset.get("browser_download_url") if isinstance(asset, dict) else None
                    if not isinstance(url, str) or urllib.parse.urlparse(url).hostname != "gitee.com":
                        raise GiteeError("cannot verify Gitee attachment quota: unsafe or missing asset URL")
                    request = urllib.request.Request(
                        url, method="HEAD", headers={"User-Agent": "ccd-release-check"}
                    )
                    try:
                        with urllib.request.urlopen(request, timeout=45) as response:
                            raw_size = response.headers.get("Content-Length", "")
                            if not response.geturl().startswith("https://"):
                                raise GiteeError("cannot verify Gitee attachment quota: insecure redirect")
                            if raw_size.isdigit():
                                size = int(raw_size)
                            else:
                                # Gitee's generated source archives omit Content-Length.
                                # Stream and count them without retaining the payload.
                                size = 0
                                while True:
                                    chunk = response.read(1024 * 1024)
                                    if not chunk:
                                        break
                                    size += len(chunk)
                                    if size > 1_000_000_000:
                                        raise GiteeError("Gitee attachment exceeds 1 GB while measuring quota")
                    except (OSError, urllib.error.URLError) as exc:
                        raise GiteeError("cannot inspect an existing Gitee attachment size") from exc
                total += size
        if len(releases) < 100:
            break
        page += 1
    added = sum(os.path.getsize(path) for path in paths if os.path.basename(path) not in target_names)
    if total + added > 1_000_000_000:
        raise GiteeError(
            f"Gitee known release assets plus this release would exceed 1 GB ({total + added} bytes)"
        )
    return total, added


def create_release(repo: str, tag: str, version: str, token: str, *, commit: str, notes: str = ""):
    payload = {
        "access_token": token,
        "tag_name": tag,
        "name": f"CCD launcher {version}",
        "body": notes or (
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
