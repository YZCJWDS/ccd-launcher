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
        self.args = ["--version", "1.6.3"]
        for name in ("verify_local", "verify_sources", "attach", "readback"):
            p = patch.object(publish, name)
            setattr(self, name, p.start())
            self.addCleanup(p.stop)
        self.verify_local.return_value = self.signed

    def test_offline_is_default(self):
        for options in ([], ["--preflight-only"]):
            self.assertEqual(0, publish.main(self.args + options))
        self.verify_sources.assert_not_called()
        self.attach.assert_not_called()
        self.readback.assert_not_called()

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
