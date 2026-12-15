#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Publish the signed compatibility manifest as its own release channel.

Tag: compat-YYYY.MM.DD (or --tag). Assets: compat.json + compat.json.ed25519.
Gitee and GitHub both receive the same files; the launcher reads the newest
compat-* release, so an official client update never needs a launcher build.
"""
import argparse, os, shutil, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gitee_release as g

LAUNCHER = g.LAUNCHER
DEFAULT_DIR = os.path.join(LAUNCHER, "release-1.6.2")
FILES = ["compat.json", "compat.json.ed25519"]


def gh_exe():
    for c in (shutil.which("gh"), r"C:/Program Files/GitHub CLI/gh.exe"):
        if c and os.path.isfile(c):
            return c
    raise g.GiteeError("GitHub CLI (gh) not found; install it and run gh auth login")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--tag", required=True, help="compat-YYYY.MM.DD")
    p.add_argument("--dir", default=DEFAULT_DIR)
    p.add_argument("--gitee-repo", default=g.DEFAULT_GITEE_REPO)
    p.add_argument("--github-repo", default="YZCJWDS/ccd-launcher")
    p.add_argument("--token-file", default=g.DEFAULT_TOKEN_FILE)
    a = p.parse_args()
    if not a.tag.startswith("compat-"):
        raise g.GiteeError("the tag must start with compat-")
    files = [os.path.join(a.dir, f) for f in FILES]
    for f in files:
        if not os.path.isfile(f):
            raise g.GiteeError(f"missing {f}")
    token = g.resolve_token(a.token_file)
    rel = g.create_release(a.gitee_repo, a.tag, a.tag, token)
    have = {x.get("name") for x in (rel.get("assets") or [])}
    for f in files:
        if os.path.basename(f) in have:
            print(f"[=] gitee: {os.path.basename(f)} already attached")
            continue
        g.upload_asset(a.gitee_repo, rel["id"], f, token)
        print(f"[+] gitee: uploaded {os.path.basename(f)}")
    gh = gh_exe()
    view = subprocess.run([gh, "release", "view", a.tag, "--repo", a.github_repo], capture_output=True, text=True)
    if view.returncode != 0:
        r = subprocess.run([gh, "release", "create", a.tag, "--repo", a.github_repo,
                            "--title", f"CCD compatibility manifest {a.tag}",
                            "--notes", "Signed official-client compatibility manifest. Independent of launcher releases."] + files,
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise g.GiteeError(f"github create failed: {r.stderr or r.stdout}")
        print("[+] github: release created")
    else:
        r = subprocess.run([gh, "release", "upload", a.tag, "--repo", a.github_repo, "--clobber"] + files,
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise g.GiteeError(f"github upload failed: {r.stderr or r.stdout}")
        print("[+] github: assets uploaded")
    # Read back both platforms.
    import hashlib, urllib.request
    for base in (f"https://gitee.com/{a.gitee_repo}/releases/download/{a.tag}/",
                 f"https://github.com/{a.github_repo}/releases/download/{a.tag}/"):
        for f in files:
            try:
                req = urllib.request.Request(base + os.path.basename(f), headers={"User-Agent": "ccd-compat"})
                with urllib.request.urlopen(req, timeout=120) as r:
                    data = r.read()
                want = hashlib.sha256(open(f, "rb").read()).hexdigest()
                got = hashlib.sha256(data).hexdigest()
                print(("  OK  " if got == want else "  FAIL"), base.split("/")[2], os.path.basename(f), got)
                if got != want:
                    raise g.GiteeError("downloaded manifest does not match")
            except Exception as e:
                print(f"  SKIP {base.split('/')[2]} {os.path.basename(f)}: {e}")
    print(f"[+] compat channel {a.tag} published")


if __name__ == "__main__":
    try:
        sys.exit(main() or 0)
    except g.GiteeError as e:
        print(f"[!] {e}", file=sys.stderr)
        sys.exit(1)
