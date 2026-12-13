"""Only inert sqlite records. Never reads the workstation registry."""

import json
from pathlib import Path
import sqlite3
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from candidate_history import compare


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE runs(id, mode, status);
            CREATE TABLE audits(run, result);
        """)
        self.indicators = [
            ("artifact_sha256", "a" * 64),
            ("artifact_sha256", "b" * 64),
            ("artifact_sha1", "a" * 40),
            ("repository", "publisher/repo"),
        ]

    def add(self, data, mode="full", status="finished"):
        run = self.db.execute(
            "INSERT INTO runs VALUES(NULL,?,?)", (mode, status)
        ).lastrowid
        self.db.execute("UPDATE runs SET id=rowid WHERE rowid=?", (run,))
        self.db.execute(
            "INSERT INTO audits VALUES(?,?)", (run, json.dumps({"artifacts": [data]}))
        )

    def test_digest_claim_and_ref(self):
        for key in ["cache_claim", "provenance"]:
            self.add(
                {"sha256": "a" * 64, key: {"repository": "publisher/repo"}},
                "incremental",
            )
        result = compare(self.db, self.indicators)
        for key in ("artifact_sha256", "repository"):
            self.assertEqual(result[key]["HISTORICAL_MATCH"], 1)
            self.assertEqual(result[key]["CURRENT_VERIFICATION_REQUIRED"], 1)
            self.assertEqual(result[key]["records_compared"], 2)
        self.assertEqual(result["artifact_sha256"]["NO_MATCH_IN_RECORDED_EVIDENCE"], 1)
        self.assertEqual(result["artifact_sha1"]["INSUFFICIENT_EVIDENCE"], 1)
        self.assertNotIn("publisher/repo", json.dumps(result))

    def test_invalid_quick_partial_and_expected_digests_excluded(self):
        item = {"sha256": "a" * 64}
        self.add(item, "quick")
        self.add(item, status="started")
        self.add(dict(item, invalid=True))
        self.add({"provenance": {"expected": "a" * 64}})
        result = compare(self.db, self.indicators)["artifact_sha256"]
        self.assertEqual(result["INSUFFICIENT_EVIDENCE"], 2)
        self.assertEqual(result["records_without_usable_evidence"], 2)
        self.assertEqual(result["HISTORICAL_MATCH"], 0)
        self.assertEqual(result["NO_MATCH_IN_RECORDED_EVIDENCE"], 0)

    def test_duplicate_rejected(self):
        with self.assertRaises(ValueError):
            compare(self.db, self.indicators * 2)


if __name__ == "__main__":
    unittest.main()
