#!/usr/bin/env python3
"""One verified staging directory for both mirrors. No builds or tag changes."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

import gitee_release as g
from publish_gate import REPOS, PublishError, verify_local, verify_sources


def github(*args, missing_ok=False):
    exe = shutil.which("gh") or r"C:\Program Files\GitHub CLI\gh.exe"
    r = subprocess.run([exe, "release", *args, "--repo", REPOS["github"]],
                       capture_output=True, text=True, timeout=600)
    if r.returncode:
        if missing_ok and "release not found" in r.stderr.lower():
            return None
        raise PublishError(f"GitHub {args[0]} failed")
    return r.stdout


def changelog_notes(version: str) -> str:
    changelog = Path(g.LAUNCHER) / "CHANGELOG.md"
    text = changelog.read_text(encoding="utf-8")
    match = re.search(
        rf"^## v{re.escape(version)}（[^\n]*\n(.*?)(?=^## v|\Z)",
        text, re.MULTILINE | re.DOTALL,
    )
    if not match or not match.group(1).strip():
        raise PublishError(f"CHANGELOG.md has no release notes for v{version}")
    return match.group(1).strip()


def check_gitee_local_sizes(source: Path, names) -> int:
    sizes = {name: (source / name).stat().st_size for name in names}
    oversized = {name: size for name, size in sizes.items() if size > 100_000_000}
    if oversized:
        raise PublishError(f"Gitee per-attachment limit (100 MB) exceeded: {sorted(oversized)}")
    total = sum(sizes.values())
    if total > 1_000_000_000:
        raise PublishError("Gitee repository attachment limit (1 GB) exceeded by this release set")
    print(f"[+] Gitee size preflight: {len(sizes)} files, {total} bytes; each below 100 MB")
    return total


def attach(platform, signed, tag, paths, token_file, notes):
    if platform == "gitee":
        repo = REPOS[platform]
        token = g.resolve_token(token_file)
        rel = g.find_release(repo, tag, token) or g.create_release(
            repo, tag, signed.version, token, commit=signed.commit, notes=notes)
        if rel.get("tag_name") != tag or rel.get("prerelease"):
            raise PublishError("Gitee did not return the requested stable release")
        have = {a["name"] for a in rel.get("assets", [])}
        for path in paths:
            if path.name not in have:
                g.upload_asset(repo, rel["id"], str(path), token)
        return
    info = github("view", tag, "--json", "assets,isDraft,isPrerelease,tagName", missing_ok=True)
    if info is None:
        github("create", tag, "--verify-tag", "--title", f"CCD launcher {tag}",
               "--notes", notes,
               *(["--latest=false"] if tag.startswith("compat-") else []), *map(str, paths))
        return
    rel = json.loads(info)
    if rel["isDraft"] or rel["isPrerelease"] or rel["tagName"] != tag:
        raise PublishError("GitHub did not return the requested stable release")
    have = {a["name"] for a in rel["assets"]}
    missing = [str(p) for p in paths if p.name not in have]
    if missing:
        github("upload", tag, *missing)


def readback(platform, signed, tag, stage, names, dest):
    base = f"https://{platform}.com/{REPOS[platform]}/releases/download/{tag}"
    dest.mkdir()
    for name in names:
        request = urllib.request.Request(f"{base}/{name}", headers={"User-Agent": "ccd-release-check"})
        size = (stage / name).stat().st_size
        with urllib.request.urlopen(request, timeout=180) as response:
            if not response.geturl().startswith("https://"):
                raise PublishError("insecure redirect")
            data = response.read(size + 1)
        if len(data) != size or data != (stage / name).read_bytes():
            raise PublishError(f"{platform}: differing attachment {name}")
        (dest / name).write_bytes(data)
        shutil.copymode(stage / name, dest / name)
    if tag.startswith("compat-"):
        # Signature and payload are identical to the already verified pair.
        signed.check_copy(stage)
    else:
        signed.check_copy(dest)
    print(f"[+] {platform}: {len(names)} signed-set attachments verified")


def main(argv=None, *, compat=False):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    if compat:
        parser.add_argument("--tag", required=True)
    parser.add_argument("--dir", type=Path)
    parser.add_argument("--token-file", default=g.DEFAULT_TOKEN_FILE)
    parser.add_argument("--retries", type=int, default=3, choices=range(1, 6))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--preflight-only", action="store_true", help="local only, no remote calls")
    mode.add_argument("--verify-only", action="store_true", help="also check both public mirrors without uploading")
    mode.add_argument("--publish", action="store_true", help="explicitly permit both uploads")
    args = parser.parse_args(argv)
    tag = args.tag if compat else "v" + args.version
    if compat and not re.fullmatch(r"compat-[1-9][0-9]*", tag):
        raise PublishError("new compatibility releases require the unique monotonic tag compat-<sequence>; historical date tags are verify-only")
    source = args.dir or Path(g.LAUNCHER) / f"release-public-{args.version}"
    signed = verify_local(source, args.version)
    if compat:
        try:
            manifest = json.loads((source / "compat.json").read_text(encoding="utf-8"))
        except (OSError, ValueError, KeyError) as exc:
            raise PublishError(f"cannot read compatibility sequence: {exc}") from exc
        if tag != f"compat-{manifest.get('sequence')}":
            raise PublishError("compatibility tag must equal the manifest sequence")
    names = ["compat.json", "compat.json.ed25519", "compat.bundle"] if compat else list(signed.hashes)
    check_gitee_local_sizes(source, names)
    notes = changelog_notes(args.version) if not compat else f"Signed compatibility manifest from {signed.commit}"
    with tempfile.TemporaryDirectory(prefix="ccd-publish-") as tmp:
        stage = Path(tmp) / "signed"
        signed.stage(source, stage)
        print(f"[+] verified local set: {tag} {signed.commit} ({len(names)} attachments)")
        if not args.verify_only and not args.publish:
            return 0
        verify_sources(signed, tag)
        if args.publish:
            for platform in REPOS:
                if platform == "gitee":
                    token = g.resolve_token(args.token_file)
                    existing, added = g.verify_release_quota(
                        REPOS[platform], tag, [stage / n for n in names], token
                    )
                    print(f"[+] Gitee known release attachment usage: {existing} bytes; adding {added} bytes")
                for attempt in range(1, args.retries + 1):
                    signed.check_copy(stage)
                    try:
                        attach(platform, signed, tag, [stage / n for n in names], args.token_file, notes)
                        break
                    except (PublishError, g.GiteeError, OSError, subprocess.SubprocessError):
                        if attempt == args.retries:
                            raise PublishError(f"{platform}: upload failed; re-run to reconcile") from None
                        time.sleep(2 * attempt)
        for platform in REPOS:
            readback(platform, signed, tag, stage, names, Path(tmp) / platform)
        verify_sources(signed, tag)
    return 0


def cli(*, compat=False):
    try:
        return main(compat=compat)
    except PublishError as exc:
        print(f"[!] {exc}", file=sys.stderr)
    except (OSError, ValueError, KeyError, g.GiteeError, subprocess.SubprocessError) as exc:
        print(f"[!] Publication stopped: {type(exc).__name__}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(cli())
