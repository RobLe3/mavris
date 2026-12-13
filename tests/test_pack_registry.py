"""Inert signed release lifecycle in disposable, restartable SQLite registries."""

import datetime as dt
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_signature_pack as fixtures
if fixtures.WHEEL:
    from mavris import registry as R
else:
    import registry as R

scope = ("lab", "test")
sha = fixtures.sha
Error = R.V.RuleError


class RegistryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "synthetic.sqlite3"
        self.a = fixtures.PackTests()
        self.b = fixtures.PackTests()
        self.a.setUp()
        self.b.setUp()
        self.now = self.a.now
        self.open()
        self.addCleanup(lambda: self.db.close())
        self.store.pin(*scope, self.a.key)
        self.first = self.a.pack()
        self.one = sha(self.first["manifest.json"])
        self.second = self.a.pack(version=2, previous=self.one)
        self.two = sha(self.second["manifest.json"])

    def open(self):
        if hasattr(self, "db"):
            self.db.close()
        self.db = sqlite3.connect(self.path)
        self.store = R.PackRegistry(self.db, "1.1.0.dev7", lambda: self.now)

    def advance(self, files, who=scope, activate=True):
        result = self.store.stage(*who, files)
        for step in ["VALIDATED", "APPROVED"] + (["ACTIVE"] if activate else []):
            self.store.transition(
                *who,
                result["version"],
                result["manifest_sha256"],
                step,
                "fixture review",
            )

    def hits(self):
        snap = self.store.snapshot()
        return [
            (h["publisher"], h["version"], h["rule"], h["level"])
            for h in R.observations(
                snap, {"sha256": sha(b"inert"), "format": "gguf"}, {}, {}
            )
        ]

    def test_disconnected_directory_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            for name, data in self.first.items():
                (folder / name).write_bytes(data)
            self.store.stage(*scope, R.V.read_pack(folder))
        self.open()
        self.assertEqual(self.hits(), [])
        for state in ("VALIDATED", "APPROVED", "ACTIVE"):
            self.store.transition(*scope, 1, self.one, state, "offline control")
        self.open()
        self.assertEqual(self.hits(), [("lab", 1, "fixture", "REVIEW")])

    def test_scoped_keys_same_rule_id_and_independent_updates(self):
        self.advance(self.first)
        other = ("other", "test")
        files = self.b.pack(publisher=other[0])
        with self.assertRaises(Error):
            self.store.stage(*other, files)
        self.store.pin(*other, self.b.key)
        self.advance(files, other)
        self.advance(self.second)
        self.open()
        self.assertEqual(
            self.hits(),
            [("lab", 2, "fixture", "REVIEW"), ("other", 1, "fixture", "REVIEW")],
        )
        self.assertEqual(
            self.db.execute(
                "SELECT state FROM pack_releases WHERE digest=?", (self.one,)
            ).fetchone(),
            ("RETIRED",),
        )
        self.assertIsNone(R.V.indicators.current(self.db))

    def test_scoped_withdrawal_and_signed_correction(self):
        other = ("other", "test")
        self.store.pin(*other, self.b.key)
        self.advance(self.b.pack(publisher=other[0]), other)
        sibling = dict(self.a.rule, id="same", format="gguf")
        keep = dict(self.a.rule, id="keep", value=sha(b"independent"))

        def pack(v, previous, rules):
            return self.a.pack(
                version=v,
                previous=previous,
                data=json.dumps(dict(version=v, indicators=rules)).encode(),
            )

        first = pack(1, None, [self.a.rule, sibling, keep])
        digest = sha(first["manifest.json"])
        self.advance(first)
        self.assertEqual(len(self.hits()), 3)
        renamed = pack(
            2, digest, [dict(self.a.rule, id="renamed", confidence="HIGH"), keep]
        )
        self.advance(renamed, activate=False)
        with self.assertRaises(Error):
            self.store.revoke_indicator(*scope, 1, self.one, "fixture", "wrong bytes")
        impact = self.store.revoke_indicator(
            *scope, 1, digest, "fixture", "owner withdrawal"
        )
        self.assertEqual(impact["removed"], ["fixture", "same"])
        self.assertEqual(self.impact(), impact)
        self.open()
        self.assertEqual(self.hits(), [("other", 1, "fixture", "REVIEW")])
        snap = self.store.snapshot()
        self.assertEqual(snap["gaps"][0]["removed"], ["fixture", "same"])
        self.assertEqual(snap["releases"][0]["effective_indicators"], 1)
        hits = list(
            R.observations(snap, {"sha256": keep["value"], "format": "gguf"}, {}, {})
        )
        self.assertEqual([x["rule"] for x in hits], ["keep"])
        history = self.store.history_report(*scope, 1)
        self.assertEqual(history["withdrawals"][0]["removed"], impact["removed"])
        self.assertEqual(history["rules"], [self.a.rule, sibling, keep])
        with self.assertRaises(Error):
            self.store.revoke_indicator(*scope, 1, digest, "same", "duplicate")
        previous = sha(renamed["manifest.json"])
        with self.assertRaises(Error):
            self.store.transition(
                *scope, 2, previous, "ACTIVE", "approved before withdrawal"
            )
        corrected = pack(
            3, previous, [dict(self.a.rule, value=sha(b"corrected")), keep]
        )
        self.advance(corrected)
        self.open()
        self.assertFalse(self.store.snapshot()["gaps"])
        self.assertEqual(self.impact()["added"], ["fixture"])
        self.assertEqual(self.impact()["removed"], [])
        self.assertEqual(
            self.store.history_report(*scope, 1)["withdrawals"], history["withdrawals"]
        )
        self.assertEqual(
            [
                h["rule"]
                for h in R.observations(
                    self.store.snapshot(),
                    {"sha256": sha(b"corrected"), "format": "gguf"},
                    {},
                    {},
                )
            ],
            ["fixture"],
        )
        with self.assertRaises(Error):
            self.store.stage(*scope, first)

    def test_withdrawal_atomicity_and_rotation(self):
        self.advance(self.first)
        self.db.execute("""CREATE TEMP TRIGGER fail_removal BEFORE INSERT ON pack_impacts
                        BEGIN SELECT RAISE(ABORT,'inert failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.revoke_indicator(*scope, 1, self.one, "fixture", "test abort")
        self.open()
        self.assertEqual(len(self.hits()), 1)
        self.assertFalse(self.store.history_report(*scope, 1)["withdrawals"])
        self.store.revoke_indicator(*scope, 1, self.one, "fixture", "withdraw")
        self.assertFalse(self.store.snapshot()["releases"])
        self.assertTrue(self.store.snapshot()["gaps"])
        self.store.pin(*scope, self.b.key, expected_old=sha(self.a.key))
        self.open()
        second = self.b.pack(version=2, previous=self.one)
        self.store.stage(*scope, second)
        with self.assertRaises(Error):
            self.store.transition(
                *scope, 2, sha(second["manifest.json"]), "VALIDATED", "replay"
            )
        self.assertFalse(self.hits())

    def test_no_automatic_activation(self):
        self.store.stage(*scope, self.first)
        self.assertEqual(self.hits(), [])
        self.assertTrue(self.store.snapshot()["gaps"])
        for digest, state in (
            (self.two, "VALIDATED"),
            (self.one, "ACTIVE"),
            (self.one, "APPROVED"),
        ):
            with self.assertRaises(Error):
                self.store.transition(*scope, 1, digest, state, "not approved")
        for state in ("VALIDATED", "APPROVED"):
            self.store.transition(*scope, 1, self.one, state, "fixture")
            self.open()
            self.assertEqual(self.hits(), [])
        self.store.transition(*scope, 1, self.one, "ACTIVE", "fixture")
        self.assertEqual(len(self.hits()), 1)

    def test_foreign_update_and_explicit_key_rotation(self):
        self.advance(self.first)
        self.open()
        foreign = self.b.pack(version=2, previous=self.one)
        with self.assertRaises(Error):
            self.store.stage(*scope, foreign)
        for old in (None, sha(self.b.key)):
            with self.assertRaises(Error):
                self.store.pin(*scope, self.b.key, expected_old=old)
        self.assertEqual(len(self.hits()), 1)
        self.store.pin(*scope, self.b.key, expected_old=sha(self.a.key))
        self.open()
        self.assertTrue(self.store.snapshot()["gaps"])
        for files in (self.first, self.second, self.b.pack()):
            with self.assertRaises(Error):
                self.store.stage(*scope, files)
        self.advance(foreign)
        self.assertEqual(self.hits()[0][1], 2)

    def test_expiry_and_backwards_clock(self):
        files = self.a.pack(expires="2026-01-02T00:00:00Z")
        self.advance(files)
        self.now += dt.timedelta(days=1)
        self.assertTrue(self.store.snapshot()["gaps"])
        self.open()
        self.now -= dt.timedelta(days=1)
        with self.assertRaises(Error):
            self.store.snapshot()
        self.now += dt.timedelta(days=2)
        self.assertFalse(self.hits())
        self.assertEqual(
            self.db.execute("SELECT state FROM pack_releases").fetchone(), ("EXPIRED",)
        )

    def test_commit_failure_and_withdrawal(self):
        self.advance(self.first)
        with self.assertRaises(Error):
            self.store.stage(*scope, dict(self.second, extra=b"unreviewed"))
        self.advance(self.second, activate=False)
        # Reject the actual SQLite COMMIT, after changes to both releases.
        self.db.set_authorizer(
            lambda code, arg, *_: (
                sqlite3.SQLITE_DENY
                if code == sqlite3.SQLITE_TRANSACTION and arg == "COMMIT"
                else sqlite3.SQLITE_OK
            )
        )
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                self.store.transition(*scope, 2, self.two, "ACTIVE", "fail commit")
        finally:
            self.db.set_authorizer(None)
        self.open()
        self.assertEqual(self.hits()[0][1], 1)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM pack_events WHERE note='fail commit'"
            ).fetchone()[0],
            0,
        )
        self.store.transition(*scope, 2, self.two, "ACTIVE", "retry")
        self.store.transition(*scope, 2, self.two, "REVOKED", "withdraw")
        self.open()
        self.assertEqual(self.hits(), [])
        self.assertTrue(self.store.snapshot()["gaps"])
        for files in (
            self.first,
            self.second,
            self.a.pack(version=3, previous=self.one),
        ):
            with self.assertRaises(Error):
                self.store.stage(*scope, files)
        self.assertFalse(self.hits())

    def test_historical_receipts(self):
        self.advance(self.first)
        self.advance(self.second)
        self.store.transition(*scope, 1, self.one, "REVOKED", "withdraw retired")
        self.store.pin(*scope, self.b.key, expected_old=sha(self.a.key))
        self.now += dt.timedelta(days=28000)
        self.open()
        changes = self.db.total_changes
        report = json.loads(json.dumps(self.store.history_report(*scope, 1)))
        self.assertEqual(self.db.total_changes, changes)
        self.assertEqual(report["scope"], "HISTORICAL_ONLY")
        self.assertEqual(report["rules"], [self.a.rule])
        self.assertEqual(report["at_intake"]["key_sha256"], sha(self.a.key))
        self.assertEqual(report["at_intake"]["license"], "LicenseRef-Fixture")
        self.assertEqual(report["last_recorded_state"], "REVOKED")
        self.assertEqual(
            [x["state"] for x in report["events"]],
            ["PENDING_REVIEW", "VALIDATED", "APPROVED", "ACTIVE", "RETIRED", "REVOKED"],
        )
        self.assertFalse(self.hits())
        with self.db:
            self.db.execute("UPDATE pack_receipts SET public_key=?", (self.b.key,))
        with self.assertRaises(Error):
            self.store.history_report(*scope, 1)

    def test_missing_receipt_and_event_gap(self):
        self.advance(self.first)
        self.advance(self.second)
        with self.db:
            self.db.execute(
                "DELETE FROM pack_events WHERE version=1 AND event='APPROVED'"
            )
            self.db.execute(
                "DELETE FROM pack_receipts WHERE event_id=(SELECT max(event_id) FROM pack_receipts)"
            )
        for version in (1, 2):
            with self.assertRaises(Error):
                self.store.history_report(*scope, version)

    def test_missing_approval_fails_closed(self):
        self.advance(self.first)
        with self.db:
            self.db.execute("DELETE FROM pack_events WHERE event='APPROVED'")
        self.open()
        with self.assertRaises(Error):
            self.store.snapshot()
        self.store.transition(*scope, 1, self.one, "REVOKED", "broken review chain")
        self.assertTrue(self.store.snapshot()["gaps"])

    def test_storage_drift(self):
        self.advance(self.first)
        with self.db:
            self.db.execute("UPDATE pack_releases SET content=?", (b"{}",))
        self.open()
        with self.assertRaises(Error):
            self.store.snapshot()
        self.store.transition(*scope, 1, self.one, "REVOKED", "storage mismatch")
        self.assertTrue(self.store.snapshot()["gaps"])
        self.assertTrue(self.impact()["prior_unverified"])

    def impact(self):
        return json.loads(
            self.db.execute(
                "SELECT changes FROM pack_impacts ORDER BY event_id DESC LIMIT 1"
            ).fetchone()[0]
        )

    def test_change_membership_and_atomic_impact(self):
        self.advance(self.first)
        self.assertEqual(self.impact()["added"], ["fixture"])
        rules = [
            dict(self.a.rule, confidence="HIGH"),
            dict(self.a.rule, id="repo", type="repository", value="lab/repo"),
        ]
        successor = self.a.pack(
            version=2,
            previous=self.one,
            data=json.dumps(dict(version=2, indicators=rules)).encode(),
        )
        self.advance(successor, activate=False)
        self.assertEqual(self.hits()[0][-1], "REVIEW")
        digest = sha(successor["manifest.json"])
        self.db.execute("""CREATE TEMP TRIGGER fail_impact BEFORE INSERT ON pack_impacts
                           BEGIN SELECT RAISE(ABORT,'inert failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.transition(*scope, 2, digest, "ACTIVE", "injection")
        self.open()
        self.assertEqual(self.hits()[0][-1], "REVIEW")
        self.assertEqual(self.impact()["added"], ["fixture"])
        self.store.transition(*scope, 2, digest, "ACTIVE", "explicit approval")
        self.assertEqual(self.hits()[0][-1], "BLOCK")
        self.assertEqual(
            self.impact(),
            dict(
                added=["repo"],
                changed=["fixture"],
                removed=[],
                types=["artifact_sha256", "repository"],
                prior_unverified=False,
            ),
        )
        self.store.transition(*scope, 2, digest, "REVOKED", "withdraw")
        self.assertEqual(self.impact()["removed"], ["fixture", "repo"])


if __name__ == "__main__":
    unittest.main()
