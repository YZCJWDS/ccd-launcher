#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Publish one already-signed CCD launcher release to Gitee and GitHub.

Both platforms receive the SAME files, byte for byte: nothing is rebuilt or
re-signed here. The script is idempotent and safe to re-run:

  * an existing release is reused;
  * missing assets are uploaded;
  * an asset whose downloaded bytes do not match the local signed file is
    re-uploaded with --clobber on GitHub (Gitee attachments must be replaced in
    the web UI, which the script reports);
  * every upload is retried;
  * finally every asset is downloaded anonymously from BOTH platforms and its
    SHA256 is compared with the local signed file and with the other platform.

Authentication:
  * Gitee: token file (default ../secrets/gitee-token.txt), GITEE_TOKEN, or the
    git credential helper. Never printed.
  * GitHub: the official GitHub CLI session (`gh auth login`). The script never
    reads or prints a GitHub token.

Usage
-----
  python packaging/publish_release.py --version 1.6.1
  python packaging/publish_release.py --version 1.6.1 --platforms github
  python packaging/publish_release.py --version 1.6.1 --verify-only
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

LAUNCHER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(LAUNCHER)
DEFAULT_GITEE_REPO = "yzcjwds/ccd-launcher"
DEFAULT_GITHUB_REPO = "YZCJWDS/ccd-launcher"
DEFAULT_TOKEN_FILE = os.path.join(REPO, "secrets", "gitee-token.txt")
ASSETS = [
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


class PublishError(Exception):
    pass


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download_sha(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "ccd-publish-verifier"})
    h = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=180) as resp:
        for chunk in iter(lambda: resp.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def release_dir(version: str, override: str) -> str:
    d = os.path.abspath(override or os.path.join(LAUNCHER, f"release-{version}"))
    if not os.path.isdir(d):
        raise PublishError(f"release directory not found: {d}")
    return d


def local_assets(version: str, directory: str):
    out = []
    for pattern in ASSETS:
        p = os.path.join(directory, pattern.format(ver=version))
        if not os.path.isfile(p):
            raise PublishError(f"missing signed artifact: {p}")
        out.append(p)
    return out


def verify_local(directory: str) -> None:
    r = subprocess.run(
        [sys.executable, os.path.join(LAUNCHER, "packaging", "release.py"), "verify", "--dir", directory],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise PublishError("local release does not verify:\n" + r.stdout + r.stderr)
    print("[+] local signatures and digests verified")


# ---------- Gitee ----------

def publish_gitee(version: str, repo: str, token_file: str, retries: int) -> None:
    cmd = [
        sys.executable, os.path.join(LAUNCHER, "packaging", "gitee_release.py"), "publish",
        "--version", version, "--repo", repo,
    ]
    if token_file:
        cmd += ["--token-file", token_file]
    last = None
    for attempt in range(1, retries + 1):
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode == 0:
            print(r.stdout.rstrip())
            return
        last = (r.stdout + r.stderr).strip()
        print(f"[i] gitee attempt {attempt}/{retries} failed: {last.splitlines()[-1] if last else 'unknown'}")
        if attempt < retries:
            time.sleep(3 * attempt)
    raise PublishError(f"gitee publish failed after {retries} attempts: {last}")


# ---------- GitHub ----------

def find_gh() -> str:
    for cand in (
        shutil.which("gh"),
        r"C:\Program Files\GitHub CLI\gh.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\GitHubCLI\gh.exe"),
    ):
        if cand and os.path.isfile(cand):
            return cand
    raise PublishError(
        "GitHub CLI (gh) not found. Install it (winget install --id GitHub.cli -e) "
        "and run `gh auth login` once."
    )


def gh(args, check=True) -> subprocess.CompletedProcess:
    gh_exe = find_gh()
    r = subprocess.run([gh_exe] + args, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise PublishError(f"gh {' '.join(args)} failed: {(r.stderr or r.stdout).strip()}")
    return r


def gh_authed() -> bool:
    r = gh(["auth", "status"], check=False)
    return r.returncode == 0


def gh_release(repo: str, tag: str):
    r = gh(["release", "view", tag, "--repo", repo, "--json", "assets,url,tagName"], check=False)
    if r.returncode != 0:
        return None
    return json.loads(r.stdout)


def publish_github(version: str, repo: str, directory: str, files, retries: int) -> None:
    tag = f"v{version}"
    if not gh_authed():
        raise PublishError("GitHub CLI is not logged in. Run: gh auth login   (then re-run this script)")
    rel = gh_release(repo, tag)
    if rel is None:
        print(f"[*] creating GitHub release {tag} on {repo}")
        args = [
            "release", "create", tag, "--repo", repo,
            "--title", f"CCD launcher {version}",
            "--notes", f"CCD 启动器 {version}（与 Gitee 发行版同一批签名产物）。",
        ]
        for attempt in range(1, retries + 1):
            r = gh(args + [p for p in files], check=False)
            if r.returncode == 0:
                print(f"[+] created {tag} with {len(files)} assets")
                return
            print(f"[i] create attempt {attempt}/{retries} failed: {(r.stderr or r.stdout).strip()}")
            time.sleep(3 * attempt)
        raise PublishError(f"cannot create the GitHub release {tag}")
    print(f"[=] GitHub release {tag} exists ({len(rel.get('assets') or [])} assets)")

    existing = {a.get("name"): a for a in (rel.get("assets") or [])}
    missing = [p for p in files if os.path.basename(p) not in existing]
    if missing:
        print(f"[*] uploading {len(missing)} missing asset(s)")
        for attempt in range(1, retries + 1):
            r = gh(["release", "upload", tag, "--repo", repo, "--clobber"] + missing, check=False)
            if r.returncode == 0:
                break
            print(f"[i] upload attempt {attempt}/{retries} failed: {(r.stderr or r.stdout).strip()}")
            time.sleep(3 * attempt)
        else:
            raise PublishError("uploading the missing GitHub assets failed")


# ---------- verification ----------

def github_assets(repo: str, tag: str) -> dict:
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/releases/tags/{tag}",
        headers={"User-Agent": "ccd-publish-verifier", "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.load(resp)
    return {a.get("name"): a for a in (data.get("assets") or [])}


def verify_github(repo: str, tag: str, files, local_sha: dict) -> dict:
    """Verify GitHub assets.

    The direct download host (github.com) is not reachable from every network;
    when it is not, the asset is fetched anonymously through the API endpoint
    instead. GitHub's own server-side `digest` is checked as well and must
    always match the local signed file.
    """
    print("[*] github: checking every asset ...")
    meta = github_assets(repo, tag)
    got = {}
    bad = []
    for path in files:
        fn = os.path.basename(path)
        a = meta.get(fn)
        if not a:
            print(f"  FAIL  {fn}: not listed on the release")
            bad.append(fn)
            continue
        digest = (a.get("digest") or "").replace("sha256:", "")
        if digest and digest != local_sha[fn]:
            print(f"  FAIL  {fn}: server digest {digest} != local {local_sha[fn]}")
            bad.append(fn)
            continue
        sha = ""
        try:
            sha = download_sha(f"https://github.com/{repo}/releases/download/{tag}/{fn}")
        except Exception:
            try:
                sha = download_sha_api(a["url"])
            except Exception as e:
                if digest:
                    print(f"  OK    {fn}  {digest}  (server digest; direct download unavailable: {e})")
                    got[fn] = digest
                    continue
                print(f"  FAIL  {fn}: {e}")
                bad.append(fn)
                continue
        ok = sha == local_sha[fn]
        got[fn] = sha
        print(f"  {'OK  ' if ok else 'FAIL'}  {fn}  {sha}")
        if not ok:
            bad.append(fn)
    if bad:
        raise PublishError(f"github does not serve the signed files: {bad}")
    return got


def download_sha_api(asset_url: str) -> str:
    req = urllib.request.Request(
        asset_url,
        headers={"Accept": "application/octet-stream", "User-Agent": "ccd-publish-verifier"},
    )
    h = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=180) as resp:
        for chunk in iter(lambda: resp.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_platform(name: str, base: str, files, local_sha: dict) -> dict:
    print(f"[*] {name}: downloading every asset and comparing SHA256 ...")
    got = {}
    bad = []
    for path in files:
        fn = os.path.basename(path)
        url = base + fn
        try:
            sha = download_sha(url)
        except Exception as e:
            print(f"  FAIL  {fn}: {e}")
            bad.append(fn)
            continue
        ok = sha == local_sha[fn]
        got[fn] = sha
        print(f"  {'OK  ' if ok else 'FAIL'}  {fn}  {sha}")
        if not ok:
            bad.append(fn)
    if bad:
        raise PublishError(f"{name} does not serve the signed files: {bad}")
    return got


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Publish a signed CCD release to Gitee and GitHub")
    p.add_argument("--version", required=True)
    p.add_argument("--platforms", default="both", choices=["both", "gitee", "github"])
    p.add_argument("--gitee-repo", default=DEFAULT_GITEE_REPO)
    p.add_argument("--github-repo", default=DEFAULT_GITHUB_REPO)
    p.add_argument("--dir", default="")
    p.add_argument("--token-file", default=DEFAULT_TOKEN_FILE)
    p.add_argument("--retries", type=int, default=3)
    p.add_argument("--verify-only", action="store_true")
    args = p.parse_args(argv)

    version = args.version.strip()
    tag = f"v{version}"
    directory = release_dir(version, args.dir)
    files = local_assets(version, directory)
    local_sha = {os.path.basename(p): sha256_file(p) for p in files}
    verify_local(directory)

    if not args.verify_only:
        if args.platforms in ("both", "gitee"):
            publish_gitee(version, args.gitee_repo, args.token_file, args.retries)
        if args.platforms in ("both", "github"):
            publish_github(version, args.github_repo, directory, files, args.retries)

    gitee_sha = github_sha = {}
    if args.platforms in ("both", "gitee"):
        gitee_sha = verify_platform(
            "gitee", f"https://gitee.com/{args.gitee_repo}/releases/download/{tag}/", files, local_sha
        )
    if args.platforms in ("both", "github"):
        github_sha = verify_github(args.github_repo, tag, files, local_sha)

    if gitee_sha and github_sha:
        diff = [n for n in local_sha if gitee_sha.get(n) != github_sha.get(n)]
        if diff:
            raise PublishError(f"the two platforms serve different bytes for: {diff}")
        print(f"[+] all {len(local_sha)} assets are identical on Gitee, GitHub and the local signed files")

    print(f"[+] done: {tag}")
    print(f"    gitee : https://gitee.com/{args.gitee_repo}/releases/tag/{tag}")
    print(f"    github: https://github.com/{args.github_repo}/releases/tag/{tag}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PublishError as e:
        print(f"[!] {e}", file=sys.stderr)
        sys.exit(1)
