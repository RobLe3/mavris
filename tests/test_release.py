"""Offline release evidence controls. Run with the locked development venv."""

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import release_evidence as release


class EvidenceTests(unittest.TestCase):
    def test_hash_before_archive(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "toy-1-py3-none-any.whl"
            path.write_bytes(b"not an archive")
            with self.assertRaisesRegex(RuntimeError, "unapproved wheel"):
                release.wheel(path, "0" * 64, "test", Path(temp))

    def test_missing_and_wrong_version(self):
        rows = {"one": dict(requires=["two>=2"])}
        for two in (None, "1"):
            if two:
                rows["two"] = dict(version=two, requires=[])
            with self.assertRaisesRegex(RuntimeError, "inconsistent requirement"):
                release.edges(rows, "linux")

    def test_markers_and_extras(self):
        rows = {
            "one": dict(requires=['two[example]; sys_platform == "linux"']),
            "two": dict(version="1", requires=['three; extra == "example"']),
            "three": dict(version="1", requires=[]),
        }
        self.assertEqual(
            release.edges(rows, "linux"),
            {"one": {"two"}, "two": {"three"}, "three": set()},
        )
        self.assertFalse(any(release.edges(rows, "darwin").values()))

    def test_no_license_inference_from_classifiers(self):
        self.assertIsNone(
            release.declaration(
                {"Classifier": "License :: OSI Approved :: BSD License"}
            )
        )
        self.assertIsNone(release.declaration({"License": "Dual License"}))
        self.assertEqual(
            release.declaration({"License-Expression": "MIT OR Apache-2.0"}),
            "MIT OR Apache-2.0",
        )


if __name__ == "__main__":
    unittest.main()
