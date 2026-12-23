"""Run with python -B -m unittest discover -s packaging -p test_release_gate.py."""

import contextlib
import base64
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import release
import build_packages
import publish_gate
import discover_compat


VERSION = "1.6.3"
MAIN = r'''package main
import ("fmt"; "os"; "runtime")
var appVersion = "1.6.3"
var buildCommit = "dev"
var buildMode = "source"
var deploySSHHost = ""
var deploySSHPort = "22"
var deployServerPort = "8787"
var deployServerURL = ""
var deployCertSHA256 = ""
var deployKnownHostsLine = ""
var deployTunnelUser = "ccd-tunnel"
var deployLauncherRepo = ""
var deployKnownHostsToken = ""
func main() {
    if len(os.Args) > 2 { fmt.Print(buildMode, deploySSHHost, deploySSHPort, deployServerPort, deployServerURL, deployCertSHA256, deployKnownHostsLine, deployTunnelUser, deployLauncherRepo, deployKnownHostsToken) }
    fmt.Printf("ccd-launcher %s (%s/%s) commit=%s\n", appVersion, runtime.GOOS, runtime.GOARCH, buildCommit)
}
'''
GUI = '''package main
var buildVersion = "dev"
var buildCommit = "dev"
var buildMode = "source"
func main() { if buildMode == "private" { println("private") }; println(buildVersion, buildCommit) }
'''
COMPAT = {"schema_version": 1, "sequence": 1, "clients": [{
    "version": "0.0.1", "protocol": 1, "release_repo": "sun168567/cc-desk-tunnel",
    "release_tag": "v0.0.1", "assets": [{"os": "linux", "arch": "amd64", "sha256": "1" * 64}]
}]}


class Fixture:
    """Only temporary objects and refs. Never invoke the operator's Git or signing setup."""

    def __init__(self, tmp):
        self.root = Path(tmp).resolve() / "fixture"
        self.root.mkdir()
        self.key = self.root.parent / "fixture-key.json"
        with contextlib.redirect_stdout(io.StringIO()):
            release.cmd_keygen(release.parse_args(["keygen", "--out", str(self.key)]))
        self.keys = release.load_key(self.key)
        self.pub = self.keys["public_key_b64"]
        self.git("init", "--template=", "-b", "fixture")
        self.write(".gitignore", "dist-*/\nrelease-*/\npackaging/deploy.local.env\nignored.go\n")
        self.write(".gitattributes", "* text=auto eol=lf\n*.cmd text eol=crlf\nmain.go filter=fixture\n")
        self.write("example.cmd", "echo fixture\n")
        self.write("go.mod", "module ccdlauncher\n\ngo 1.27\n")
        self.write("main.go", MAIN)
        self.write("signing.go", f'package main\nvar releasePublicKeyB64 = "{self.pub}"\n')
        self.write("cmd/ccdgui/main.go", GUI)
        self.write("internal/protocol/compat.json", json.dumps(COMPAT))
        self.write("packaging/first_upgrade_template.sh", "#!/bin/sh\n# @VERSION@ @SHA_AMD64@ @SHA_ARM64@\n")
        for name in ("install.ps1", "install.cmd", "uninstall.ps1", "uninstall.cmd"):
            self.write("packaging/windows/" + name, "# fixture\n")
        self.write("docs/安装与使用说明.html", "<p>fixture</p>\n")
        self.write("assets/ccd.ico", "fixture icon")
        self.git("add", ".")
        tree = self.git("write-tree")
        ident = "fixture <fixture@example.invalid> 1735689600 +0000"
        self.sha = self.git("hash-object", "-w", "-t", "commit", "--stdin", input=(
            f"tree {tree}\nauthor {ident}\ncommitter {ident}\n\nfixture\n"))
        self.write(".git/refs/heads/fixture", self.sha + "\n")
        tag = self.git("hash-object", "-w", "-t", "tag", "--stdin", input=(
            f"object {self.sha}\ntype commit\ntag v{VERSION}\ntagger {ident}\n\nfixture\n"))
        self.tag = self.write(f".git/refs/tags/v{VERSION}", tag + "\n")
        self.write("ignored.go", "this must never compile\n")
        self.write("packaging/deploy.local.env", "CCD_DEPLOY_SSH_HOST=fixture.invalid\n"
                   "CCD_DEPLOY_CERT_SHA256=" + "a" * 64 + "\n"
                   "CCD_DEPLOY_KNOWN_HOSTS=fixture.invalid ssh-ed25519 " + "A" * 64 + "\n")
        self.out = self.root / f"release-public-{VERSION}"
        self.deploy = self.root / "packaging" / "deploy.local.env"

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        release.write_lf(path, text)
        return path

    def git(self, *args, input=None):
        return subprocess.run(["git", *args], cwd=self.root, env=release.tool_env(),
                              input=input.encode() if input else None,
                              check=True, capture_output=True).stdout.decode().strip()

    def patch(self):
        return mock.patch.multiple(release, LAUNCHER=str(self.root), DEFAULT_KEY=str(self.key),
                                   DEFAULT_COMPAT=str(self.root / "internal/protocol/compat.json"),
                                   PROTECTED_DIRS=[self.root / "dist", self.root.parent / "packages"])

    def build(self, *args):
        with self.patch(), contextlib.redirect_stdout(io.StringIO()):
            return release.cmd_build(release.parse_args(["build", "--version", VERSION, *args]))

    def sign(self, directory, file="SHA256SUMS"):
        release.sign_file(self.keys["private_key_b64"], directory / file, directory / (file + ".ed25519"))


class CompatibilityEnvelopeTests(unittest.TestCase):
    def test_single_file_envelope_is_purpose_bound_and_sequence_preserving(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        key = ed25519.Ed25519PrivateKey.generate()
        raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        secret = base64.b64encode(raw).decode()
        pub = base64.b64encode(public).decode()
        manifest = json.loads(json.dumps(COMPAT))
        manifest["schema_version"] = 1
        manifest["sequence"] = 42
        bundle = release.sign_compat_bundle(secret, manifest)
        self.assertEqual(release.verify_compat_bundle(pub, bundle), manifest)
        envelope = json.loads(bundle)
        self.assertEqual(envelope["purpose"], "ccd.compatibility.manifest.v1")
        self.assertEqual(envelope["sequence"], 42)
        envelope["purpose"] = "ccd.launcher.release.v1"
        with self.assertRaisesRegex(release.ReleaseError, "purpose"):
            release.verify_compat_bundle(pub, json.dumps(envelope).encode())

    def test_upstream_protocol_evidence_is_exact_and_assets_are_classified(self):
        self.assertEqual(discover_compat.protocol_evidence(b"export const PROTOCOL_VERSION = 38;\n"), 38)
        with self.assertRaisesRegex(ValueError, "no PROTOCOL_VERSION"):
            discover_compat.protocol_evidence(b"export const PROTOCOL_VERSION = unknown;")
        self.assertEqual(discover_compat.classify_asset("ccdt-0.3.34-linux-arm64.tar.gz"),
                         {"kind": "cli", "os": "linux", "arch": "arm64"})
        self.assertEqual(discover_compat.classify_asset("CC-Desk-Tunnel-Setup-0.3.34-x64.exe"),
                         {"kind": "gui", "os": "windows", "arch": "amd64"})


class SourceGateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.f = Fixture(tmp.name)
        patch = self.f.patch()
        patch.start()
        self.addCleanup(patch.stop)

    def test_dirty_untracked_and_staged_rejected_before_loading_key(self):
        f = self.f
        f.git("config", "status.showUntrackedFiles", "no")
        f.write("nested/extra.txt", "untracked")
        with mock.patch.object(release, "load_key", side_effect=AssertionError):
            with self.assertRaisesRegex(release.ReleaseError, "clean Git"):
                f.build()
            f.git("add", "nested/extra.txt")
            with self.assertRaisesRegex(release.ReleaseError, "clean Git"):
                f.build()

    def test_dirty_and_assume_unchanged(self):
        f = self.f
        f.write("main.go", MAIN + "// dirty\n")
        with self.assertRaisesRegex(release.ReleaseError, "clean Git"):
            release.require_source(VERSION)
        f.git("update-index", "--assume-unchanged", "main.go")
        with self.assertRaises(release.ReleaseError):
            release.require_source(VERSION)

    def test_only_exact_tag_and_matching_source(self):
        f = self.f
        f.tag.unlink()
        f.write(f".git/refs/heads/v{VERSION}", f.sha + "\n")
        with self.assertRaises(release.ReleaseError):
            release.require_source(VERSION)
        self.assertFalse(f.tag.exists())
        f.write(".git/refs/tags/v1.6.4", f.sha + "\n")
        with self.assertRaisesRegex(release.ReleaseError, "appVersion"):
            release.require_source("1.6.4")
        f.write(f".git/refs/tags/v{VERSION}", f.sha + "\n")
        self.assertEqual(release.require_source(VERSION), f.sha)
        other = f.git("cat-file", "commit", f.sha) + " changed\n"
        other_sha = f.git("hash-object", "-w", "-t", "commit", "--stdin", input=other)
        f.write(".git/refs/heads/fixture", other_sha + "\n")
        with self.assertRaisesRegex(release.ReleaseError, "does not point to HEAD"):
            release.require_source(VERSION)
        self.assertEqual(f.tag.read_text().strip(), f.sha)

    def test_detached_checkout_has_no_smudge_or_ignored_inputs(self):
        f = self.f
        f.git("config", "filter.fixture.smudge", "sed s/1.6.3/9.9.9/g")
        f.git("config", "filter.fixture.clean", "sed s/9.9.9/1.6.3/g")
        clone = f.root.parent / "checkout"
        with mock.patch.dict(os.environ, GIT_CONFIG_GLOBAL=str(f.root / ".git/config")):
            release.detached_checkout(clone, VERSION, f.sha)
        self.assertEqual((clone / "main.go").read_bytes(), MAIN.encode())
        self.assertEqual((clone / "example.cmd").read_bytes(), b"echo fixture\n")
        self.assertFalse((clone / "packaging/deploy.local.env").exists())
        self.assertFalse((clone / "ignored.go").exists())
        self.assertEqual(release.git(clone, "rev-parse", "--abbrev-ref", "HEAD").strip(), b"HEAD")
        release.write_lf(clone / "ignored.go", "package main\n")
        with self.assertRaisesRegex(release.ReleaseError, "clean Git"):
            release.require_source(VERSION, checkout=clone, expected=f.sha)

    def test_clean_filter_cannot_mask_changed_bytes(self):
        f = self.f
        f.git("config", "filter.fixture.clean", "sed s/9.9.9/1.6.3/g")
        f.write("main.go", MAIN.replace(VERSION, "9.9.9"))
        self.assertFalse(f.git("status", "--porcelain"))
        with self.assertRaisesRegex(release.ReleaseError, "committed blob"):
            release.require_source(VERSION)

    def test_public_build_never_opens_local_deployment_file(self):
        with mock.patch.object(release, "parse_deploy_env", side_effect=AssertionError("read deployment file")):
            self.f.build()
        self.assertTrue((self.f.out / "BUILD_MODE").is_file())
        self.assertEqual((self.f.out / "BUILD_MODE").read_text(), "public\n")

    def test_private_mode_requires_explicit_deployment_file_and_public_rejects_one(self):
        with self.assertRaisesRegex(release.ReleaseError, "explicit --deploy-env"):
            self.f.build("--mode", "private")
        with self.assertRaisesRegex(release.ReleaseError, "public builds do not accept"):
            self.f.build("--deploy-env", str(self.f.deploy))

    def test_no_bypass_or_wrong_key(self):
        for args in [("--skip-build",), ("--allow-existing-out",), ("--compat", "different.json")]:
            with self.subTest(args=args), self.assertRaises(release.ReleaseError):
                self.f.build(*args)
        with mock.patch.object(release, "load_key", return_value={"public_key_b64": "different"}), \
                self.assertRaisesRegex(release.ReleaseError, "signing.go"):
            self.f.build()
        self.assertFalse(self.f.out.exists())

    def test_checkout_contamination_aborts_before_signing_and_cleans_up(self):
        roots = set()

        def contaminate(root, *args):
            roots.add(root)
            release.write_lf(root / "ignored.go", "package main\n")

        with mock.patch.object(release, "go_build", side_effect=contaminate), \
                mock.patch.object(release, "sign_file", side_effect=AssertionError), \
                self.assertRaisesRegex(release.ReleaseError, "clean Git"):
            self.f.build()
        self.assertEqual(len(roots), 1)
        self.assertFalse(roots.pop().exists())
        self.assertFalse(self.f.out.exists())


class PackageModeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bin = self.root / "bin"
        self.out = self.root / "packages"
        self.deploy = self.root / "packaging/deploy.local.env"
        self.deploy.parent.mkdir()
        self.deploy.write_text("CCD_DEPLOY_SSH_HOST=fixture.invalid\n")

    def run_package(self, *extra):
        args = ["build_packages.py", "--launcher-version", VERSION, "--bin-dir", str(self.bin),
                "--out-dir", str(self.out), *extra]
        with mock.patch.object(sys, "argv", args), \
             mock.patch.object(build_packages, "LAUNCHER", str(self.root)), \
             mock.patch.object(build_packages, "PROTECTED_DIRS", [str(self.root / "protected")]), \
             mock.patch.object(build_packages, "read_source_constant",
                               side_effect=lambda name: VERSION if name == "appVersion" else "0.3.25"), \
             mock.patch.object(build_packages, "assert_wrapper_targets_launcher"), \
             mock.patch.object(build_packages, "build_binaries", side_effect=RuntimeError("reached build")):
            build_packages.main()

    def test_default_public_never_reads_deployment_even_when_present(self):
        with mock.patch.object(release, "parse_deploy_env", side_effect=AssertionError("read deployment")), \
             self.assertRaisesRegex(RuntimeError, "reached build"):
            self.run_package()

    def test_private_requires_explicit_complete_deployment_and_public_refuses_file(self):
        for options in (("--mode", "private"),
                        ("--deploy-env", str(self.deploy))):
            with self.subTest(options=options), self.assertRaises(build_packages.BuildError):
                self.run_package(*options)
        with self.assertRaisesRegex(release.ReleaseError, "requires SSH host"):
            self.run_package("--mode", "private", "--deploy-env", str(self.deploy))

    def test_opposite_mode_directory_and_unmarked_history_are_rejected(self):
        self.bin.mkdir()
        marker = self.bin / "BUILD_MODE"
        marker.write_text("private\n")
        with self.assertRaisesRegex(build_packages.BuildError, "mix"):
            self.run_package()
        marker.unlink()
        (self.bin / "old").write_text("history")
        with self.assertRaisesRegex(build_packages.BuildError, "no build-mode marker"):
            self.run_package()

    def test_protected_descendant_directory_is_rejected(self):
        self.bin = self.root / "protected" / "nested"
        with self.assertRaises(build_packages.BuildError):
            self.run_package()


class BuildGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.f = Fixture(tmp.name)
        with mock.patch.dict(os.environ, GOFLAGS="-overlay=missing.json", GOWORK="missing.work"):
            cls.f.build()

    def setUp(self):
        patch = self.f.patch()
        patch.start()
        self.addCleanup(patch.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.stage = shutil.copytree(self.f.out, Path(tmp.name) / "stage")
        self.private_out = Path(tmp.name) / "private-release"
        self.private_bin = Path(tmp.name) / "private-bin"
        self.sums = self.stage / "SHA256SUMS"

    def resign(self, text):
        release.write_lf(self.sums, text)
        self.f.sign(self.stage)

    def reject(self, message):
        with self.assertRaisesRegex(release.ReleaseError, message):
            release.verify_for_publish(self.stage, VERSION)

    def test_end_to_end(self):
        f = self.f
        self.assertEqual(len(list(f.out.iterdir())), 12)
        self.assertEqual((f.out / "BUILD_MODE").read_bytes(), b"public\n")
        self.assertEqual((f.out / "BUILD_COMMIT").read_bytes(), (f.sha + "\n").encode())
        digest = release.sha256_file(f.out / "BUILD_COMMIT")
        self.assertIn(digest + "  BUILD_COMMIT\n", (f.out / "SHA256SUMS").read_text())
        self.assertEqual(release.verify_for_publish(f.out, VERSION), f.sha)
        self.assertEqual(release.cmd_verify(release.parse_args(["verify", "--dir", str(f.out)])), 0)
        for _, name, gui in release.binaries(VERSION):
            self.assertNotIn(b"fixture.invalid", (f.out / name).read_bytes())
            self.assertEqual((f.out / name).read_bytes(),
                             (f.root / f"dist-public-{VERSION}" / ("CCD-GUI.exe" if gui else name)).read_bytes())

    def test_public_gate_checks_actual_final_binary_profile(self):
        private = self.f.root / f"release-private-{VERSION}"
        self.f.build("--mode", "private", "--deploy-env", str(self.f.deploy),
                    "--bin-dir", str(self.private_bin), "--out-dir", str(self.private_out))
        private_binary = self.private_out / release.ARTIFACTS[0][1].format(ver=VERSION)
        public_binary = self.stage / release.ARTIFACTS[0][1].format(ver=VERSION)
        public_digest = release.sha256_file(public_binary)
        shutil.copy2(private_binary, public_binary)
        sums = self.sums.read_text().replace(public_digest, release.sha256_file(public_binary))
        self.resign(sums)
        with self.assertRaisesRegex(release.ReleaseError, "main.buildMode"):
            release.verify_for_publish(self.stage, VERSION)

    def test_final_package_attachment_is_checked_for_private_marker(self):
        self.f.build("--mode", "private", "--deploy-env", str(self.f.deploy),
                    "--bin-dir", str(self.private_bin), "--out-dir", str(self.private_out))
        archive_path = self.stage / "package.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.write(self.private_out / release.ARTIFACTS[0][1].format(ver=VERSION),
                          "CCD-Client/bin/CCD.exe")
            archive.write(self.private_out / release.GUI_ARTIFACT.format(ver=VERSION),
                          "CCD-Client/bin/CCD-GUI.exe")
        with self.assertRaisesRegex(build_packages.BuildError, "public build profile"):
            build_packages.verify_package_attachment(str(archive_path), "public")

    def test_actual_upload_set_includes_and_rechecks_entire_package(self):
        f = self.f
        root = f"CCD-Client-{VERSION}-windows-x64"
        name = root + ".zip"
        path = self.stage / name
        official = {"windows_cli": ("cli.zip", release.hashlib.sha256(b"official cli").hexdigest()),
                    "windows_gui": ("setup.exe", release.hashlib.sha256(b"official gui").hexdigest())}
        contents = {
            "bin/CCD.exe": (f.out / release.ARTIFACTS[0][1].format(ver=VERSION)).read_bytes(),
            "bin/CCD-GUI.exe": (f.out / release.GUI_ARTIFACT.format(ver=VERSION)).read_bytes(),
            "official/cli.zip": b"official cli", "official/setup.exe": b"official gui",
            "README.txt": b"Public client\n",
            "package.env": (f"LAUNCHER_VERSION={VERSION}\nOFFICIAL_VERSION=0.0.1\n"
                            f"CCDT_ARCHIVE=cli.zip\nCCDT_SHA256={official['windows_cli'][1]}\n"
                            f"GUI_SETUP=setup.exe\nGUI_SETUP_SHA256={official['windows_gui'][1]}\n").encode(),
            "docs/安装与使用说明.html": (f.root / "docs/安装与使用说明.html").read_bytes(),
            "assets/ccd.ico": (f.root / "assets/ccd.ico").read_bytes(),
        }
        for item in ("install.ps1", "install.cmd", "uninstall.ps1", "uninstall.cmd"):
            contents[item] = (f.root / "packaging/windows" / item).read_bytes()
        original_sums = self.sums.read_text()

        def package(extra=None):
            data = dict(contents)
            data.update(extra or {})
            inventory = "".join(release.hashlib.sha256(value).hexdigest() + "  " + key + "\n"
                                for key, value in data.items()).encode()
            with zipfile.ZipFile(path, "w") as archive:
                for item, value in {**data, "SHA256SUMS": inventory}.items():
                    archive.writestr(root + "/" + item, value)
            self.resign(original_sums + release.sha256_file(path) + "  " + name + "\n")

        with mock.patch.object(build_packages, "LAUNCHER", str(f.root)), \
                mock.patch.dict(build_packages.PINNED_OFFICIAL, {"0.0.1": official}):
            package()
            signed = publish_gate.verify_local(self.stage, VERSION)
            self.assertIn(name, signed.hashes)
            upload = self.stage.parent / "actual-upload"
            signed.stage(self.stage, upload)
            with zipfile.ZipFile(upload / name, "a") as archive:
                archive.writestr(root + "/deploy.local.env", "CCD_DEPLOY_SSH_HOST=fixture.invalid")
            with self.assertRaises(publish_gate.PublishError):
                signed.check_copy(upload)
            for extra in ({"README.txt": b"ssh_host=fixture.invalid"},
                          {"deploy.local.env": b"CCD_DEPLOY_SSH_HOST=fixture.invalid"},
                          {"install.ps1": b"# changed installer"},
                          {"official/setup.exe": b"changed official file"},
                          {"package.env": contents["package.env"] + b"DEPLOYMENT=fixture.invalid\n"},
                          {"BUILD_MODE": b"private\n"}):
                with self.subTest(extra=list(extra)):
                    package(extra)
                    with self.assertRaises(publish_gate.PublishError):
                        publish_gate.verify_local(self.stage, VERSION)

    def test_public_marked_binary_with_deployment_link_input_is_refused(self):
        path = self.stage / release.ARTIFACTS[0][1].format(ver=VERSION)
        old = release.sha256_file(path)
        checkout = self.stage.parent / "public-checkout"
        release.detached_checkout(checkout, VERSION, self.f.sha)
        release.go_build(checkout, path, "windows/amd64", False, VERSION, self.f.sha,
                         "public", '-X main.deploySSHHost=fixture.invalid')
        self.resign(self.sums.read_text().replace(old, release.sha256_file(path)))
        self.reject("deployment linker input|main.deploySSHHost")

    def test_signatures_checked_before_binaries(self):
        with mock.patch.object(release, "verify_binaries", side_effect=AssertionError):
            for file in ["compat.json.ed25519", "SHA256SUMS.ed25519"]:
                with self.subTest(file=file):
                    release.write_lf(self.stage / file, "AAAA\n")
                    self.reject("签名")
                    shutil.copy2(self.f.out / file, self.stage / file)
            (self.stage / f"ccd-{VERSION}-linux-arm64").write_bytes(b"truncated")
            self.reject("SHA256 mismatch")

    def test_signed_commit_missing_wrong_short_duplicate(self):
        path = self.stage / "BUILD_COMMIT"
        old = release.sha256_file(path)
        sums = self.sums.read_text()
        for value in ["", self.f.sha[:-1], "0" * 40, self.f.sha + "\n" + self.f.sha]:
            with self.subTest(value=value):
                release.write_lf(path, value + "\n")
                self.resign(sums.replace(old, release.sha256_file(path)))
                self.reject("BUILD_COMMIT")
        path.unlink()
        self.resign("".join(line for line in sums.splitlines(True) if "BUILD_COMMIT" not in line))
        self.reject("BUILD_COMMIT")

    def test_signed_inventory_incomplete_extra_duplicate_or_path(self):
        sums = self.sums.read_text()
        self.resign(sums + sums.splitlines()[1] + "\n")
        self.reject("duplicate")
        self.resign(sums.replace("compat.json", "../compat.json"))
        self.reject("Malformed")
        extra = self.stage / "extra"
        extra.write_bytes(b"unexpected")
        self.resign(sums + release.sha256_file(extra) + "  extra\n")
        self.reject("asset set")
        extra.unlink()
        for name in [release.GUI_ARTIFACT.format(ver=VERSION), f"ccd-first-upgrade-{VERSION}.sh",
                     f"ccd-{VERSION}-linux-amd64"]:
            with self.subTest(missing=name):
                (self.stage / name).unlink()
                self.resign("".join(line for line in sums.splitlines(True) if name not in line))
                self.reject("asset set")
                shutil.copy2(self.f.out / name, self.stage / name)

    def test_resigned_binary_must_have_live_stamps_and_clean_metadata(self):
        # Keep the metadata SHA when corrupting -X, and vice versa. A plain
        # byte search would incorrectly accept both of these binaries.
        sha = self.f.sha.encode()
        sums = self.sums.read_text()
        for name, old, new, message in [
            (release.GUI_ARTIFACT, sha + b"\0", b"0" * 40 + b"\0", "main.buildCommit"),
            (release.GUI_ARTIFACT, b"1.6.3\0", b"1.6.4\0", "main.buildVersion"),
            (release.ARTIFACTS[2][1], sha + b"\0", b"1" * 40 + b"\0", "main.buildCommit"),
            (release.ARTIFACTS[1][1], b"1.6.3\0", b"9.9.9\0", "main.appVersion"),
            (release.ARTIFACTS[0][1], b"vcs.modified=false", b"vcs.modified=true\n", "metadata"),
            (release.ARTIFACTS[0][1], b"vcs.revision=" + sha, b"vcs.revision=" + b"2" * 40, "metadata"),
        ]:
            with self.subTest(binary=name, field=message):
                path = self.stage / name.format(ver=VERSION)
                original = path.read_bytes()
                digest = release.sha256_file(path)
                self.assertIn(old, original)
                path.write_bytes(original.replace(old, new))
                self.resign(sums.replace(digest, release.sha256_file(path)))
                self.reject(message)
                path.write_bytes(original)

    def test_wrong_native_version_line(self):
        real_run = subprocess.run

        def wrong_version(cmd, **kwargs):
            if cmd[-1] == "-version":
                text = f"ccd-launcher {VERSION} (windows/amd64) commit={self.f.sha}0\n"
                return subprocess.CompletedProcess(cmd, 0, text, "")
            return real_run(cmd, **kwargs)

        with mock.patch.object(release.platform, "system", return_value="Windows"), \
                mock.patch.object(release.platform, "machine", return_value="AMD64"), \
                mock.patch.object(release.subprocess, "run", side_effect=wrong_version):
            self.reject("-version output")

    def test_legacy_verify_does_not_authorize_publication(self):
        for path in self.stage.iterdir():
            if path.name.endswith(".sh") or path.name in ("BUILD_COMMIT", "BUILD_MODE"):
                path.unlink()
            elif VERSION in path.name:
                path.rename(path.with_name(path.name.replace(VERSION, "1.6.0")))
        self.resign("".join(line.replace(VERSION, "1.6.0") for line in self.sums.read_text().splitlines(True)
                            if "BUILD_COMMIT" not in line and "BUILD_MODE" not in line and ".sh" not in line))
        args = release.parse_args(["verify", "--dir", str(self.stage), "--public-key", self.f.pub])
        with mock.patch.object(release, "verify_binaries", side_effect=AssertionError):
            self.assertEqual(release.cmd_verify(args), 0)
            self.reject("BUILD_COMMIT")


if __name__ == "__main__":
    unittest.main()
