"""Inert local markers only. No external YARA rule or model required."""

from pathlib import Path
import hashlib
import unittest
from unittest.mock import patch
import sys
import json

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "signatures"))
import yara_review as Y

RULE = b"""rule MAVRIS_Fixture
{
    strings:
        $s1 = "violet-fixture" ascii
        $s2 = "copper-fixture" ascii
    condition:
        all of them
}
"""


def sha(src):
    return hashlib.sha256(src).hexdigest()


YES = b"violet-fixture and copper-fixture"
NO = b"violet-fixture"


def run(data=YES, negative=NO, timeout=10, scope="source", size=None):
    return Y.review(
        RULE,
        sha(RULE),
        YES,
        negative,
        region=scope,
        data=data,
        size=len(data) if size is None else size,
        timeout=timeout,
    )


class RuleTests(unittest.TestCase):
    def test_signed_review_only(self):
        import tempfile

        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import test_signature_pack as fixtures

        f = fixtures.PackTests()
        f.setUp()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()

            def write(src=RULE, **fields):
                m = json.loads(f.pack()["manifest.json"])
                m.update(
                    schema=2,
                    region="source",
                    author="Fixture",
                    modified=False,
                    source="https://example.invalid/rule.yar",
                    revision="a" * 40,
                    contents={"rule.yar": dict(size=len(src), sha256=sha(src))},
                )
                m.update(fields)
                raw = json.dumps(m).encode()
                (root / "manifest.json").write_bytes(raw)
                (root / "manifest.sig").write_bytes(f.signer.sign(raw))
                (root / "rule.yar").write_bytes(src)
                return sha(raw)

            def check(pin):
                return Y.review_directory(
                    root,
                    publisher="lab",
                    pack="test",
                    public_key=f.key,
                    previous=None,
                    now=f.now,
                    reviewed_manifest=pin,
                    region="source",
                    positive=YES,
                    negative=NO,
                    data=NO,
                    size=len(NO),
                )

            pin = write()
            r = check(pin)
            self.assertEqual(r["receipt"]["status"], "PENDING_REVIEW")
            self.assertEqual(r["receipt"]["license"], "LicenseRef-Fixture")
            self.assertEqual(r["receipt"]["author"], "Fixture")
            self.assertEqual(r["coverage"], "FULL_MEMBER")
            with self.assertRaises(ValueError):
                fixtures.V.read_pack(root)
            with patch.object(Y.A.isolation, "command") as launch:
                with self.assertRaises(ValueError):
                    check("0" * 64)
                (root / "rule.yar").write_bytes(RULE.replace(b"violet", b"purple"))
                with self.assertRaises(ValueError):
                    check(pin)
                pin = write()
                (root / "manifest.sig").write_bytes(bytes(64))
                with self.assertRaises(ValueError):
                    check(pin)
                for bad in (
                    dict(region="configuration"),
                    dict(source="file:local"),
                    dict(license=""),
                    dict(revision="latest"),
                    dict(schema=1),
                    dict(src=b'import "pe"\n' + RULE),
                ):
                    with self.assertRaises(ValueError):
                        check(write(**bad))
                launch.assert_not_called()

    def test_strict_profile(self):
        self.assertEqual(Y.profile(RULE, sha(RULE))[1], "MAVRIS_Fixture")
        with self.assertRaises(ValueError):
            Y.profile(RULE, "0" * 64)
        for src in (
            b'include "unused"\n' + RULE,
            b'import "pe"\n' + RULE,
            RULE + RULE,
            RULE.replace(b"all of them", b"external_flag"),
            RULE.replace(b"all of them", b"other_rule"),
            RULE.replace(b'"violet-fixture"', b"/violet-fixture/"),
            RULE.replace(b"copper-fixture", b"violet-fixture"),
            RULE.replace(b"copper-fixture", b'x" ascii // remaining'),
            RULE + b" " * 8192,
        ):
            with self.assertRaises(ValueError):
                Y.profile(src, sha(src))

    def test_member_controls(self):
        r = run(YES.ljust(Y.LIMIT))
        self.assertEqual(
            (r["coverage"], r["disposition"], r["bytes_inspected"]),
            ("FULL_MEMBER", "REVIEW", Y.LIMIT),
            r.get("supervision"),
        )
        self.assertEqual(r["supervision"]["termination"], "completed")
        print(json.dumps(r["metrics"], sort_keys=True))
        absent = run(NO, scope="configuration")
        self.assertEqual(absent["coverage"], "FULL_MEMBER")
        self.assertIsNone(absent["disposition"])
        failed = run(negative=YES + b" more")
        self.assertEqual(failed["reason"], "fixture mismatch")
        self.assertIsNone(failed["metrics"]["sample"])
        self.assertEqual(failed["bytes_inspected"], 0)

    def test_unavailable_or_outside_scope(self):
        with patch.object(Y.A.isolation, "command") as command:
            with self.assertRaises(ValueError):
                run(scope="weights")
            for r in (
                run(size=200),
                run(data=b"a" * (Y.LIMIT + 1)),
                run(data=b"\0"),
                run(data=b"\xff"),
            ):
                self.assertEqual(r["coverage"], "INCOMPLETE")
                self.assertEqual(r["bytes_inspected"], 0)
            with patch.object(
                Y.A.isolation, "capabilities", return_value={"state": "unavailable"}
            ):
                self.assertEqual(run()["reason"], "isolation unavailable")
            with patch.object(
                Y.A, "dependency_status", return_value={"state": "drift"}
            ):
                self.assertEqual(run()["reason"], "dependency mismatch")
            command.assert_not_called()

    def test_supervisor_deadline_and_bad_output(self):
        with patch.object(Y, "WORKER", "import time; time.sleep(20)"):
            r = run(timeout=1)
            self.assertEqual(r["coverage"], "INCOMPLETE")
            self.assertEqual(r["supervision"]["termination"], "timeout")
            self.assertNotEqual(r["supervision"]["returncode"], 0)
        with patch.object(Y, "WORKER", "print('{}')"):
            r = run()
            self.assertEqual(r["coverage"], "INCOMPLETE")
            self.assertIsNone(r["disposition"])


if __name__ == "__main__":
    unittest.main()
