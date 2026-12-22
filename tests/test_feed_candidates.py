"""Offline-only inert controls for the two research projections."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import feed_candidates as feed

SCRIPT = Path(feed.__file__)
HASH = sha256(b"inert reference").hexdigest()


def uid(i):
    return f"12345678-1234-4123-a000-{i:012d}"


def event(*rows):
    return {"Event": {"uuid": uid(0), "published": True, "Attribute": list(rows)}}


def attribute(i, **fields):
    return {"uuid": uid(i), "type": "sha256", "value": HASH, "to_ids": True, **fields}


def bundle(*rows):
    return {"type": "bundle", "id": "bundle--" + uid(0), "objects": list(rows)}


def obj(i, kind="file", **fields):
    return {
        "id": kind + "--" + uid(i),
        "type": kind,
        "spec_version": "2.1",
        "hashes": {"SHA-256": HASH},
        **fields,
    }


def read(doc):
    data = json.dumps(doc).encode()
    return feed.project(
        data,
        "misp-event" if "Event" in doc else "stix-2.1",
        "fixture",
        sha256(data).hexdigest(),
    )


class Projection(unittest.TestCase):
    def test_misp(self):
        r = read(
            event(
                attribute(1),
                attribute(2, value=HASH.upper()),
                attribute(3, to_ids=False),
                attribute(4, deleted=True),
                attribute(5, type="filename|sha256"),
            )
        )
        self.assertEqual(
            r["file_observations"],
            {HASH: [{"index": 0, "id": uid(1)}, {"index": 1, "id": uid(2)}]},
        )
        self.assertEqual(
            r["skipped"], {"withdrawn_or_not_for_detection": 2, "other_attribute": 1}
        )
        self.assertEqual(r["records"], 5)

    def test_stix(self):
        r = read(
            bundle(
                obj(1),
                obj(2, defanged=True),
                obj(3, revoked=True),
                obj(4, hashes={}),
                obj(5, "indicator", pattern="ignored"),
            )
        )
        self.assertEqual(
            r["file_observations"], {HASH: [{"index": 0, "id": "file--" + uid(1)}]}
        )
        self.assertEqual(
            r["skipped"],
            {"other_object": 1, "withdrawn_or_defanged": 2, "missing_sha256": 1},
        )
        self.assertEqual(r["confidence"], "UNKNOWN")
        self.assertNotIn("indicators", r)

    def test_no_partial_results(self):
        for doc in (
            event(attribute(1), attribute(1, deleted=True)),
            bundle(obj(2), obj(2)),
            bundle(obj(1, spec_version="2.0")),
            event(attribute(1), attribute(2, value="a" * 40)),
            event(attribute(1, uuid="bad")),
            bundle(obj(1, hashes=[])),
            event(*[attribute(i) for i in range(2049)]),
            {"Event": {**event(attribute(1))["Event"], "published": False}},
            {"Event": {**event(attribute(1))["Event"], "Object": [{}]}},
        ):
            with self.subTest(), self.assertRaises(ValueError):
                read(doc)

    def test_not_a_rule_update(self):
        for doc in (event(attribute(1)), bundle(obj(1))):
            data = json.dumps(read(doc)).encode()
            with self.assertRaises(feed.rules.RuleError):
                feed.rules.validate(data, sha256(data).hexdigest())

    def test_only_unsupported(self):
        result = read(bundle(obj(1, "indicator", pattern="ignored")))
        self.assertEqual(result["skipped"], {"other_object": 1})
        self.assertEqual(result["file_observations"], {})

    def test_cli(self):
        raw = json.dumps(event(attribute(1, comment="private marker"))).encode()
        with tempfile.TemporaryDirectory() as tmp:
            for data, pin, code in [
                (raw, None, 0),
                (raw, "0" * 64, 40),
                (
                    raw.replace(b'"published":', b'"published":false,"published":'),
                    None,
                    40,
                ),
                (raw + b" " * feed.rules.LIMIT, None, 40),
                (b"\xff", None, 40),
                (b"[" * 2000 + b"]" * 2000, None, 40),
            ]:
                result = subprocess.run(
                    [
                        sys.executable,
                        "-IB",
                        str(SCRIPT),
                        "misp-event",
                        "--provider",
                        "fixture",
                        "--sha256",
                        pin or sha256(data).hexdigest(),
                    ],
                    input=data,
                    capture_output=True,
                    timeout=5,
                    cwd=tmp,
                )
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertNotIn(b"private marker", result.stdout + result.stderr)
                if code:
                    self.assertFalse(result.stdout)
                else:
                    self.assertEqual(json.loads(result.stdout)["state"], "DISCOVERED")
            self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
