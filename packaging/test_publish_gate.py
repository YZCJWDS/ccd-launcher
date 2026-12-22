"""Publication tests use synthetic metadata and in-memory HTTP responses."""
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import publish_gate as gate
import publish_release as publish


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.signed = MagicMock(version="1.6.3", commit="f" * 40, hashes={"BUILD_COMMIT": "x"})
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.release_dir = Path(self.temp.name)
        (self.release_dir / "BUILD_COMMIT").write_bytes(b"x")
        self.args = ["--version", "1.6.3", "--dir", str(self.release_dir)]
        for name in ("verify_local", "verify_sources", "attach", "readback"):
            p = patch.object(publish, name)
            setattr(self, name, p.start())
            self.addCleanup(p.stop)
        self.verify_local.return_value = self.signed
        self.quota = patch.object(publish.g, "verify_release_quota", return_value=(0, 0))
        self.resolve_token = patch.object(publish.g, "resolve_token", return_value="test-token")
        self.quota.start()
        self.resolve_token.start()
        self.addCleanup(self.quota.stop)
        self.addCleanup(self.resolve_token.stop)

    def test_offline_is_default(self):
        for options in ([], ["--preflight-only"]):
            self.assertEqual(0, publish.main(self.args + options))
        self.verify_sources.assert_not_called()
        self.attach.assert_not_called()
        self.readback.assert_not_called()

    def test_release_notes_include_verification_statuses(self):
        notes = publish.changelog_notes("1.6.6")
        self.assertIn("Windows", notes)
        self.assertIn("NOT_RUN", notes)
        self.assertIn("v0.3.33", notes)

    def test_release_attachment_size_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oversize.bin"
            with path.open("wb") as f:
                f.truncate(100_000_001)
            with self.assertRaisesRegex(publish.PublishError, "100 MB"):
                publish.check_gitee_local_sizes(Path(tmp), [path.name])

    def test_reject_source_before_upload(self):
        self.verify_sources.side_effect = gate.PublishError("wrong tag")
        with self.assertRaises(gate.PublishError):
            publish.main(self.args + ["--publish"])
        self.attach.assert_not_called()

    def test_uses_one_stage_and_both_mirrors(self):
        publish.main(self.args + ["--publish"])
        self.assertEqual(2, self.verify_sources.call_count)
        self.signed.stage.assert_called_once()
        self.assertEqual(["gitee", "github"], [c.args[0] for c in self.attach.call_args_list])
        self.assertEqual(self.attach.call_args_list[0].args[3], self.attach.call_args_list[1].args[3])
        self.assertEqual(2, self.readback.call_count)

    def test_partial_mirror_fails_without_upload(self):
        self.readback.side_effect = [None, gate.PublishError("missing signature")]
        with self.assertRaises(gate.PublishError):
            publish.main(self.args + ["--verify-only"])
        self.attach.assert_not_called()

    def test_compat_also_requires_local_provenance(self):
        self.verify_local.side_effect = gate.PublishError("mismatch")
        with self.assertRaises(gate.PublishError):
            publish.main(self.args + ["--tag", "compat-2026.12.15", "--publish"], compat=True)
        self.attach.assert_not_called()

    def test_wrong_peeled_tag_and_diverged_main(self):
        with patch.object(gate, "_public_git", return_value="a" * 40):
            with self.assertRaisesRegex(gate.PublishError, "does not point"):
                gate.verify_sources(self.signed, "v1.6.3")
        with patch.object(gate, "_public_git", side_effect=["", "", "f" * 40,
                         subprocess.CalledProcessError(1, "git")]):
            with self.assertRaisesRegex(gate.PublishError, "cannot prove"):
                gate.verify_sources(self.signed, "v1.6.3")


class DownloadTests(unittest.TestCase):
    def test_corrupt_attachment(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "BUILD_COMMIT").write_bytes(b"abc")
            response = io.BytesIO(b"abcx")
            response.geturl = lambda: "https://example.invalid/attachment"
            with patch.object(publish.urllib.request, "urlopen", return_value=response):
                with self.assertRaisesRegex(gate.PublishError, "differing attachment"):
                    publish.readback("github", MagicMock(), "v1.6.3", root,
                                     ["BUILD_COMMIT"], root / "copy")


class GiteeQuotaTests(unittest.TestCase):
    def test_counts_streamed_asset_when_content_length_is_missing(self):
        import json

        with tempfile.TemporaryDirectory() as tmp:
            pending = Path(tmp) / "new.bin"
            pending.write_bytes(b"new")
            releases = [{
                "tag_name": "v1.0.0",
                "assets": [{
                    "name": "old.tar.gz",
                    "browser_download_url": "https://gitee.com/o/r/releases/old.tar.gz",
                }],
            }]
            response = io.BytesIO(b"archive")
            response.headers = {}
            response.geturl = lambda: "https://gitee.com/o/r/releases/old.tar.gz"
            with patch.object(publish.g, "api", return_value=(200, json.dumps(releases).encode())):
                with patch.object(publish.urllib.request, "urlopen", return_value=response):
                    total, added = publish.g.verify_release_quota(
                        "o/r", "v1.6.6", [pending], "synthetic-token"
                    )
            self.assertEqual((7, 3), (total, added))
