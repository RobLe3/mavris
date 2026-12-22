"""Small inert OSV controls. No service or model access."""

import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch
import unittest
import zipfile

from packaging.version import Version

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import advisories as A
import crypto_markers


class AdvisoryControls(unittest.TestCase):
    def test_manifest_binds_inventory_and_lock(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            lock, inv = {"lock": "a" * 64}, {"target": "b" * 64}
            line = "a" * 64 + "  lock\n"
            valid = line + "b" * 64 + "  target/inventory.json\n"
            for data in (valid, line, valid + line, valid.replace("a" * 64, "c" * 64)):
                (root / "SHA256SUMS").write_text(data)
                sha = hashlib.sha256(data.encode()).hexdigest()
                if data == valid:
                    A.bind_manifest(root, sha, lock, inv)
                else:
                    with self.assertRaises(ValueError):
                        A.bind_manifest(root, sha, lock, inv)
                with self.assertRaises(ValueError):
                    A.bind_manifest(root, "0" * 64, lock, inv)

    def test_release_inventory_binding(self):
        pins = {"sample": (Version("1"), "a" * 64)}
        row = dict(
            name="sample",
            version="1",
            wheel="sample-1-py3-none-any.whl",
            sha256="a" * 64,
        )
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "inventory.json"
            path.write_text(json.dumps({"sample": row}))
            self.assertEqual(
                A.compare_inventory(path, pins),
                hashlib.sha256(path.read_bytes()).hexdigest(),
            )
            for data in (
                {},
                {"sample": row, "extra": row},
                {"sample": row, "mavris": row},
                {"sample": dict(row, sha256="b" * 64)},
                {"sample": dict(row, version="2")},
                {"sample": dict(row, wheel="sample-2-py3-none-any.whl")},
                {"sample": dict(row, wheel="other-1-py3-none-any.whl")},
            ):
                path.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    A.compare_inventory(path, pins)

    def test_lock_rejects_multiple_versions_under_aliases(self):
        with tempfile.TemporaryDirectory() as d, patch.object(A, "ROOT", Path(d)):
            (Path(d) / "requirements.lock").write_text(
                "".join(
                    name + " --hash=sha256:" + "a" * 64 + "\n"
                    for name in ("Ex_ample==1", "ex-ample==2")
                )
            )
            with self.assertRaisesRegex(ValueError, "Duplicate package pin"):
                A.pinned()

    def test_malformed_snapshot_cannot_suppress_a_match(self):
        for content in (
            '{"id":"T","affected":[{"versions":["1"],"versions":[]}]}',
            '{"id":"T","withdrawn":"false","affected":[]}',
            '{"id":"T","affected":{}}',
        ):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w") as archive:
                archive.writestr("T.json", content)
            stream.seek(0)
            with self.assertRaises(ValueError):
                A.compare(stream, hashlib.sha256(stream.getvalue()).hexdigest(), {})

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
