"""Inert negative controls for setup pins, network choice and removal boundaries."""

from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import json

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import setup


class SetupTests(unittest.TestCase):
    def test_missing_python_and_cpu(self):
        for version, cpu in [((3, 11), "arm64"), ((3, 12), "unrecognized")]:
            with (
                patch.object(sys, "version_info", version),
                patch.object(setup.platform, "machine", return_value=cpu),
            ):
                with self.assertRaises(RuntimeError):
                    setup.preflight()

    def test_offline_never_downloads(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(setup, "download") as fetch,
        ):
            folder = Path(d)
            source = folder / "source"
            source.mkdir()
            args = SimpleNamespace(wheelhouse=[source], offline=True)
            profile = setup.LOCKS[sys.platform]
            with self.assertRaisesRegex(RuntimeError, "Offline wheel missing"):
                setup.collect(profile, args, folder)
            first = next(setup.pins(profile))[0]
            (source / first).write_bytes(b"synthetic mismatched dependency")
            with self.assertRaisesRegex(RuntimeError, "Integrity failure"):
                setup.collect(profile, args, folder)
            fetch.assert_not_called()

    def test_refuse_redirect(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(setup.http.client, "HTTPSConnection") as https,
        ):
            response = https.return_value.getresponse.return_value
            response.status = 302
            dest = Path(d) / "fixture.whl"
            with self.assertRaises(RuntimeError):
                setup.download(
                    "https://files.pythonhosted.org/packages/example.whl", dest
                )
            self.assertFalse(dest.exists())
            https.assert_called_once_with("files.pythonhosted.org", timeout=30)
            response.read.assert_not_called()

    def test_remove_owned_only(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d).resolve()
            state = base / "state"
            state.mkdir()
            current = base / "current"
            user_file = base / "example.gguf"
            user_file.write_bytes(b"GGUF")
            for n in (1, 2):
                release = base / f"release-{n}"
                release.mkdir(mode=0o700)
                current.symlink_to(release.name)
                (release / ".mavris-state").write_text(str(state))
                owned = release / "bin"
                owned.mkdir()
                (owned / "tool").write_text("installed")
                (owned / "link").symlink_to(user_file)
                modified = release / "config"
                modified.write_text("default")
                entries = setup.contents(release)
                entries["../example.gguf"] = ["file", setup.digest(user_file)]
                (release / ".mavris-files.json").write_text(json.dumps(entries))
                modified.write_text("keep")
                (release / "extra").mkdir()
                setup.remove(base, current, {}, state)
                self.assertEqual(user_file.read_bytes(), b"GGUF")
                self.assertFalse(owned.exists())
                self.assertEqual(modified.read_text(), "keep")
                self.assertTrue((release / "extra").is_dir())


if __name__ == "__main__":
    unittest.main()
