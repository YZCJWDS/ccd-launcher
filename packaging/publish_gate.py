"""Local signed-set and anonymous source checks shared by both channels."""

from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import release


REPOS = {"gitee": "yzcjwds/ccd-launcher", "github": "YZCJWDS/ccd-launcher"}


class PublishError(Exception):
    pass


@dataclass(frozen=True)
class SignedSet:
    version: str
    commit: str
    hashes: dict

    def check_copy(self, directory: Path) -> None:
        # Check detached signatures on the actual copy, not just its metadata.
        if verify_local(directory, self.version) != self:
            raise PublishError("signed set differs from local preflight")

    def stage(self, source: Path, dest: Path) -> None:
        # Never reopen the operator's directory separately for each platform.
        dest.mkdir()
        for name in self.hashes:
            shutil.copy(source / name, dest / name)
        self.check_copy(dest)


def verify_local(directory: Path, version: str) -> SignedSet:
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise PublishError("--version must be x.y.z")
    # Historical `release.py verify` intentionally has a weaker contract.
    # Never use it as a fallback, including in remote verification mode.
    try:
        commit = release.verify_for_publish(str(directory), version)
    except release.ReleaseError as exc:
        raise PublishError(f"publish verification failed: {exc}") from exc
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise PublishError("publish verification did not return a full commit SHA")

    names = [pattern.format(ver=version) for _, pattern in release.ARTIFACTS]
    names += [release.GUI_ARTIFACT.format(ver=version), f"ccd-first-upgrade-{version}.sh",
              "BUILD_COMMIT", "BUILD_MODE", "compat.json", "compat.json.ed25519", "compat.bundle",
              "SHA256SUMS", "SHA256SUMS.ed25519"]
    names += sorted(set(os.listdir(directory)) & release.package_names(version))
    if set(os.listdir(directory)) != set(names):
        raise PublishError("release directory does not contain exactly the publication assets")
    hashes = {}
    for name in names:
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise PublishError(f"not a regular release file: {name}")
        hashes[name] = release.sha256_file(path)
    return SignedSet(version, commit, hashes)


def _public_git(root: str, *args: str) -> str:
    # An empty home and config prevent credential helpers, .netrc, URL rewrites,
    # local replace refs and the operator's existing remotes from proving access.
    env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "TEMP", "TMP", "TMPDIR")
           if k in os.environ}
    env.update(HOME=root, USERPROFILE=root, XDG_CONFIG_HOME=root,
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https")
    result = subprocess.run(
        ["git", "-c", "credential.helper=", "-c", "http.followRedirects=false", *args],
        cwd=root, env=env, stdin=subprocess.DEVNULL, capture_output=True,
        text=True, check=True, timeout=120,
    )
    return result.stdout.strip()


def verify_sources(signed: SignedSet, tag: str) -> None:
    version_tag = f"v{signed.version}"
    tags = [version_tag] if version_tag == tag else [version_tag, tag]
    for platform, repo in REPOS.items():
        # One fresh, unshallow view per host per check. Fetch only to disposable
        # non-tag refs: never push, retarget a tag or change the local checkout.
        with tempfile.TemporaryDirectory(prefix="ccd-source-") as root:
            try:
                _public_git(root, "init", "--bare", "--template=")
                _public_git(root, "fetch", "--no-tags", "--no-recurse-submodules",
                            "--no-write-fetch-head", f"https://{platform}.com/{repo}.git",
                            "refs/heads/main:refs/check/main",
                            *(f"refs/tags/{name}:refs/check/{name}" for name in tags))
                for name in tags:
                    # Peel annotated tags; comparing tag object IDs is incorrect.
                    actual = _public_git(root, "rev-parse", "--verify", f"refs/check/{name}^{{commit}}")
                    if actual != signed.commit:
                        raise PublishError(f"{platform}: {name} does not point at {signed.commit}")
                _public_git(root, "merge-base", "--is-ancestor", signed.commit, "refs/check/main")
            except (OSError, subprocess.SubprocessError) as exc:
                raise PublishError(
                    f"{platform}: cannot prove public tags {tags} and main containing {signed.commit}"
                ) from exc
