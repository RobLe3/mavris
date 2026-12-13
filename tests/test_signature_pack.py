"""Ephemeral keys, synthetic indicators and disposable local state only."""

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
WHEEL = os.environ.get("MAVRIS_TEST_WHEEL") == "1"
if WHEEL:
    from mavris import verify as V
else:
    sys.path.insert(0, str(ROOT / "signatures"))
    import verify as V


def sha(data):
    return hashlib.sha256(data).hexdigest()


class PackTests(unittest.TestCase):
    def setUp(self):
        self.signer = Ed25519PrivateKey.generate()
        self.key = self.signer.public_key().public_bytes_raw()
        self.now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
        self.rule = dict(
            id="fixture",
            type="artifact_sha256",
            value=sha(b"inert"),
            format="any",
            source="https://example.invalid/research",
            date=None,
            confidence="LOW",
            applies="synthetic control",
        )

    def pack(self, *, data=None, signer=None, **change):
        if data is None:
            data = json.dumps(
                dict(version=change.get("version", 1), indicators=[self.rule])
            ).encode()
        manifest = dict(
            schema=1,
            publisher="lab",
            pack="test",
            version=1,
            minimum_mavris="1.0.0",
            created="2025-01-01T00:00:00Z",
            expires="2099-01-01T00:00:00Z",
            previous=None,
            key_sha256=sha(self.key),
            license="LicenseRef-Fixture",
            contents={"indicators.json": dict(sha256=sha(data), size=len(data))},
        )
        manifest.update(change)
        raw = json.dumps(manifest).encode()
        return {
            "manifest.json": raw,
            "manifest.sig": (signer or self.signer).sign(raw),
            "indicators.json": data,
        }

    def check(self, files, previous=None):
        return V.verify(
            files,
            publisher="lab",
            pack="test",
            public_key=self.key,
            current_version="1.1.0.dev7",
            now=self.now,
            previous=previous,
        )

    def test_pinned_key_not_approval(self):
        result = self.check(self.pack())
        self.assertEqual(result["status"], "PENDING_REVIEW")
        self.assertEqual(result["indicators"], 1)
        for kw in (
            dict(signer=Ed25519PrivateKey.generate()),
            dict(key_sha256="b" * 64),
            dict(publisher="foreign"),
            dict(pack="other"),
            dict(public_key=self.key.hex()),
        ):
            with self.assertRaises(V.RuleError):
                self.check(self.pack(**kw))

    def test_history(self):
        first = self.pack()
        digest = sha(first["manifest.json"])
        second = self.pack(version=2, previous=digest)
        self.assertEqual(self.check(second, (1, digest))["version"], 2)
        for files, prior in [
            (second, None),
            (first, (1, digest)),
            (second, (1, "a" * 64)),
            (self.pack(version=3, previous=digest), (1, digest)),
        ]:
            with self.assertRaises(V.RuleError):
                self.check(files, prior)

    def test_scoped_publisher_keys(self):
        other = Ed25519PrivateKey.generate()
        key = other.public_key().public_bytes_raw()
        files = self.pack(publisher="another", signer=other, key_sha256=sha(key))
        signed = V.verify(
            files,
            publisher="another",
            pack="test",
            public_key=key,
            current_version="1.1.0.dev7",
            now=self.now,
        )
        self.assertNotEqual(
            signed["manifest_sha256"], self.check(self.pack())["manifest_sha256"]
        )
        with self.assertRaises(V.RuleError):
            self.check(self.pack(signer=other, key_sha256=sha(key)))
        with self.assertRaises(V.RuleError):
            self.check(
                self.pack(version=2, previous=signed["manifest_sha256"]),
                (1, self.check(self.pack())["manifest_sha256"]),
            )

    def test_manifest(self):
        for kw in (
            dict(schema=True),
            dict(version=True),
            dict(version=0),
            dict(schema=2),
            dict(minimum_mavris="1.1.0"),
            dict(license=""),
            dict(created="2026-01-01T00:00:01Z"),
            dict(created="2026-02-31T00:00:00Z"),
            dict(expires="2026-01-01T00:00:00Z"),
            dict(contents={"../file": {}}),
            dict(contents={"indicators.json": {"size": 1, "sha256": "0" * 64}}),
        ):
            with self.subTest(fields=kw), self.assertRaises(V.RuleError):
                self.check(self.pack(**kw))
        files = self.pack()
        for raw in (
            b'{"schema":1,' + files["manifest.json"][1:],
            b"{",
            b"[" * 2000,
            b" " * 16385,
        ):
            with self.assertRaises(V.RuleError):
                self.check(
                    {
                        **files,
                        "manifest.json": raw,
                        "manifest.sig": self.signer.sign(raw),
                    }
                )

    def test_bound_content(self):
        data = self.pack()["indicators.json"]
        with self.assertRaises(V.RuleError):
            self.check(self.pack(data=b'{"version":1,' + data[1:]))
        with self.assertRaises(V.RuleError):
            self.check(self.pack(data=data.ljust(V.indicators.LIMIT + 1)))
        for name in V.LIMITS:
            files = self.pack()
            files[name] = files[name][:-1] + bytes([files[name][-1] ^ 1])
            with self.assertRaises(V.RuleError):
                self.check(files)
        for items in ([], [self.rule] * 2, [dict(self.rule, type="python")]):
            with self.assertRaises(V.RuleError):
                self.check(
                    self.pack(
                        data=json.dumps(dict(version=1, indicators=items)).encode()
                    )
                )
        with self.assertRaises(V.RuleError):
            self.check(self.pack(data=self.pack(version=2)["indicators.json"]))
        with self.assertRaises(V.RuleError):
            self.check({**self.pack(), "rules.yar": b"unused"})

    def test_directory_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            folder = base / "offline pack Ω"
            folder.mkdir()
            files = self.pack()
            for name, data in files.items():
                (folder / name).write_bytes(data)
            self.assertEqual(files, V.read_pack(folder))
            cmd = [
                sys.executable,
                "-IB",
                *(["-m", "mavris.verify"] if WHEEL else [str(ROOT / "signatures/verify.py")]),
                str(folder),
                "--publisher",
                "lab",
                "--pack",
                "test",
                "--first",
                "--public-key",
            ]

            def invoke(key, status):
                result = subprocess.run(
                    [*cmd, key],
                    cwd=base,
                    env={"HOME": str(base), "PATH": "/usr/bin:/bin"},
                    capture_output=True,
                    timeout=15,
                )
                self.assertEqual(result.returncode, status, result.stderr)
                return result.stdout

            self.assertEqual(
                json.loads(invoke(self.key.hex(), 0))["status"], "PENDING_REVIEW"
            )
            self.assertEqual(
                invoke(
                    Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
                    40,
                ),
                b"",
            )
            self.assertEqual(list(base.iterdir()), [folder])
            self.assertEqual(files, V.read_pack(folder))
            extra = folder / "extra"
            extra.touch()
            with self.assertRaises(V.RuleError):
                V.read_pack(folder)
            extra.unlink()
            member = folder / "manifest.sig"
            saved = base / "copy"
            member.rename(saved)
            with self.assertRaises(V.RuleError):
                V.read_pack(folder)
            for link in (os.link, os.symlink):
                link(saved, member)
                with self.assertRaises((OSError, V.RuleError)):
                    V.read_pack(folder)
                member.unlink()
            member.write_bytes(b"a" * 65)
            with self.assertRaises(V.RuleError):
                V.read_pack(folder)


if __name__ == "__main__":
    unittest.main()
