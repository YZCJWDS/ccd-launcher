#!/usr/bin/env python3
"""Discover upstream CCDT protocol evidence and emit unsigned review candidates.

This tool never loads a signing key and never publishes a runtime trust file.
"""
import argparse
import hashlib
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO = "sun168567/cc-desk-tunnel"
API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
PROTOCOL_PATH = "packages/protocol/src/index.ts"
RELEASE_JSON_NAMES = {"release.json", "sha256sums", "sha256sums.txt"}
TAG_RE = re.compile(r"^v(?P<version>\d+\.\d+\.\d+)$")
PROTOCOL_RE = re.compile(r"\bPROTOCOL_VERSION\s*=\s*(\d+)\b")


def request(url: str, *, accept: str = "application/vnd.github+json") -> bytes:
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "ccd-compat-discovery/1"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.read()


def tag_commit(tag: str, api_base: str = API) -> str:
    ref_url = f"{api_base}/repos/{REPO}/git/ref/tags/{urllib.parse.quote(tag, safe='')}"
    ref = json.loads(request(ref_url))
    obj = ref.get("object", {})
    if obj.get("type") == "tag":
        obj = json.loads(request(f"{api_base}/repos/{REPO}/git/tags/{obj['sha']}")).get("object", {})
    commit = obj.get("sha", "")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError(f"cannot resolve an immutable commit for {tag}")
    return commit


def protocol_evidence(source: bytes) -> int:
    text = source.decode("utf-8", errors="strict")
    match = PROTOCOL_RE.search(text)
    if not match:
        raise ValueError("official protocol source has no PROTOCOL_VERSION integer")
    return int(match.group(1))


def classify_asset(name: str):
    lower = name.lower()
    if not (lower.endswith((".zip", ".tar.gz", ".deb", ".exe"))):
        return None
    if "server" in lower:
        return {"kind": "server"}
    os_name = "windows" if "windows" in lower or "setup-" in lower else "linux" if "linux" in lower else None
    if not os_name:
        return None
    arch = "arm64" if any(token in lower for token in ("arm64", "aarch64")) else "amd64" if any(token in lower for token in ("x64", "amd64", "x86_64")) else None
    if not arch:
        return None
    kind = "gui" if "setup" in lower or lower.endswith(".deb") else "cli"
    return {"kind": kind, "os": os_name, "arch": arch}


def stream_sha256(url: str) -> tuple[str, int]:
    req = urllib.request.Request(url, headers={"Accept": "application/octet-stream", "User-Agent": "ccd-compat-discovery/1"})
    digest, size = hashlib.sha256(), 0
    with urllib.request.urlopen(req, timeout=60) as resp:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def discover_release(release: dict, *, api_base: str = API, raw_base: str = RAW) -> dict | None:
    tag = release.get("tag_name", "")
    match = TAG_RE.fullmatch(tag)
    if not match or release.get("draft") or release.get("prerelease"):
        return None
    version = match.group("version")
    commit = tag_commit(tag, api_base)
    source_url = f"{raw_base}/{REPO}/{commit}/{PROTOCOL_PATH}"
    source = request(source_url, accept="text/plain")
    protocol = protocol_evidence(source)
    evidence = {
        "protocol_source": PROTOCOL_PATH,
        "protocol_source_sha256": hashlib.sha256(source).hexdigest(),
        "protocol_source_url": source_url,
        "protocol_constant": protocol,
    }
    assets = []
    release_json_digest = ""
    for asset in release.get("assets", []):
        name, url = asset.get("name", ""), asset.get("browser_download_url", "")
        if name.lower() in RELEASE_JSON_NAMES:
            digest, _ = stream_sha256(url)
            release_json_digest = digest
            continue
        platform = classify_asset(name)
        if not platform:
            continue
        api_digest = asset.get("digest", "")
        if api_digest.startswith("sha256:") and re.fullmatch(r"[0-9a-f]{64}", api_digest[7:]):
            digest, size = api_digest[7:], int(asset.get("size", 0))
        else:
            digest, size = stream_sha256(url)
        row = {**platform, "name": name, "sha256": digest, "size": size}
        assets.append(row)
    return {
        "version": version, "protocol": protocol, "tested": False, "approved": False,
        "recognition_only": True, "release_repo": REPO, "release_tag": tag,
        "upstream_commit": commit, "source_evidence": evidence,
        "release_json_sha256": release_json_digest, "assets": assets,
        "review_status": "pending",
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--since-version", default="0.0.0")
    parser.add_argument("--output", type=Path, default=Path("compat-candidate.json"))
    parser.add_argument("--api-base", default=API, help=argparse.SUPPRESS)
    parser.add_argument("--raw-base", default=RAW, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    url = f"{args.api_base}/repos/{REPO}/releases?per_page=100"
    releases = json.loads(request(url))
    candidates = []
    for rel in releases:
        tag = rel.get("tag_name", "")
        match = TAG_RE.fullmatch(tag)
        if not match or tuple(map(int, match.group(1).split("."))) <= tuple(map(int, args.since_version.split("."))):
            continue
        candidate = discover_release(rel, api_base=args.api_base, raw_base=args.raw_base)
        if candidate:
            candidates.append(candidate)
    output = {"schema_version": 1, "generated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
              "source": REPO, "signed": False, "requires_admin_review_and_signature": True, "candidates": candidates}
    args.output.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(candidates)} unsigned review candidate(s) to {args.output}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, urllib.error.URLError, json.JSONDecodeError) as exc:
        print(f"discovery failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
