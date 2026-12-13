"""Small inert OSV controls. No service or model access."""

import hashlib
import io
import json
from pathlib import Path
import sys
import unittest
import zipfile

from packaging.version import Version

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import advisories as A
import crypto_markers


class AdvisoryControls(unittest.TestCase):
    def test_cross_chunk_library_marker(self):
        marker = b"OpenSSL 1.1.1w  11 Sep 2023"
        data = b"0" * ((1 << 20) - 6) + marker + b" " + marker
        checksum, found = crypto_markers.read_markers(io.BytesIO(data))
        self.assertEqual(found, [marker.decode()])
        self.assertEqual(checksum, hashlib.sha256(data).hexdigest())
        self.assertEqual(crypto_markers.read_markers(io.BytesIO(b"OpenSSL"))[1], [])

    def test_out_of_order_branches(self):
        events = [
            {"introduced": "2.0.0"},
            {"fixed": "2.0.6"},
            {"introduced": "0"},
            {"fixed": "1.26.17"},
        ]
        for v, expected in [
            ("1.26.16", True),
            ("1.26.17", False),
            ("2.0.0", True),
            ("2.0.6", False),
            ("2.8.0", False),
        ]:
            with self.subTest(v=v):
                self.assertEqual(A.interval(events, Version(v)), expected)

    def test_explicit_or_range(self):
        item = dict(
            versions=["2"],
            ranges=[
                dict(
                    type="ECOSYSTEM",
                    events=[{"introduced": "1.1"}, {"last_affected": "1.3"}],
                )
            ],
        )
        for v in ("1.1", "1.3", "2.0"):
            self.assertEqual(A.status(item, Version(v)), "matches")
        self.assertEqual(A.status(item, Version("1.4")), "outside")

    def test_unknown_not_cleared(self):
        for events in [
            [],
            [{"introduced": "1"}, {"limit": "3"}],
            [{"fixed": "2"}],
            [{"introduced": "1"}, {"fixed": "1.0"}],
        ]:
            self.assertEqual(
                A.status(
                    dict(ranges=[dict(type="ECOSYSTEM", events=events)]), Version("2")
                ),
                "unresolved",
            )
        self.assertEqual(
            A.status(dict(ranges=[dict(type="GIT")]), Version("2")), "unresolved"
        )

    def test_join_withdrawal_and_integrity(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            for n in range(3):
                doc = dict(
                    id=f"TEST-{n}",
                    affected=[
                        dict(
                            package=dict(name="Example_Input", ecosystem="PyPI"),
                            versions=["1"],
                        )
                    ],
                )
                if n == 1:
                    doc["withdrawn"] = "2026-01-01T00:00:00Z"
                if n == 2:
                    doc["affected"][0]["package"]["ecosystem"] = "other"
                z.writestr(str(n) + ".json", json.dumps(doc))
        packages = {("example-input", Version("1.0")): ["test"]}
        archive.seek(0)
        with self.assertRaises(ValueError):
            A.compare(archive, "f" * 64, packages)
        archive.seek(0)
        result = A.compare(
            archive, hashlib.sha256(archive.getvalue()).hexdigest(), packages
        )
        self.assertEqual(result["packages"][0]["matches"], ["TEST-0"])
        self.assertEqual(result["withdrawn"], 1)


if __name__ == "__main__":
    unittest.main()
