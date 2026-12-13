"""Inert ADR-016 impact controls. Never open a model or deployed registry."""

import json
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_pack_registry import fixtures, R, scope, sha

if fixtures.WHEEL:
    from mavris import reassess as review
else:
    import reassess as review

EMPTY = dict(releases=[], gaps=[])
CONFIG = b'[runtime_versions]\nrunner="1.2.0"\n'


class ImpactTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
        CREATE TABLE runs(id,started,mode,status,context);
        CREATE TABLE audits(run,model,result);
        """)
        self.fixture = fixtures.PackTests()
        self.fixture.setUp()
        self.store = R.PackRegistry(self.db, "1.1.0.dev7", lambda: self.fixture.now)
        self.store.pin(*scope, self.fixture.key)
        self.rules = [
            dict(
                self.fixture.rule,
                id=kind,
                type=kind,
                value=value,
                format="gguf" if kind == "payload_sha256" else "any",
            )
            for kind, value in dict(
                artifact_sha256=sha(b"file"),
                template_sha256=sha(b"template"),
                payload_sha256=sha(b"payload"),
                repository="lab/repo",
                publisher="lab",
                revision="lab/repo@" + "a" * 40,
                runtime="runner@1.2.0",
            ).items()
        ]
        self.item = dict(
            format="gguf",
            identity=[1, 2, 80],
            bytes=80,
            sha256=sha(b"file"),
            templates={"embedded": sha(b"template")},
            path="/never-open",
            provenance=dict(repository="lab/repo", revision="a" * 40),
            checks=dict(
                trailing_regions=[dict(offset=70, length=10, sha256=sha(b"payload"))]
            ),
        )
        self.current = self.activate(self.rules)

    def activate(self, rules, version=1, previous=None):
        data = json.dumps(dict(version=version, indicators=rules)).encode()
        files = self.fixture.pack(version=version, previous=previous, data=data)
        self.store.stage(*scope, files)
        for state in ("VALIDATED", "APPROVED", "ACTIVE"):
            self.store.transition(
                *scope, version, sha(files["manifest.json"]), state, "inert"
            )
        return self.store.snapshot()

    def add(self, *items, mode="full", status="finished", **kw):
        with self.db:
            key = self.db.execute(
                "INSERT INTO runs VALUES(NULL,?,?,?,?)",
                ("fixture UTC", mode, status, json.dumps(dict(policy=sha(CONFIG)))),
            ).lastrowid
            self.db.execute("UPDATE runs SET id=rowid WHERE rowid=?", (key,))
            self.db.execute(
                "INSERT INTO audits VALUES(?,?,?)",
                (key, "package", json.dumps(dict(artifacts=items, **kw))),
            )

    def read(self, before=EMPTY, after=None, configs=(CONFIG,)):
        self.db.execute("PRAGMA query_only=ON")
        try:
            with (
                patch("builtins.open", side_effect=AssertionError),
                patch("io.open", side_effect=AssertionError),
                patch("os.open", side_effect=AssertionError),
            ):
                return list(
                    review.reassess(self.db, before, after or self.current, configs)
                )
        finally:
            self.db.execute("PRAGMA query_only=OFF")

    def test_incremental_replay(self):
        old = dict(artifacts=[self.item], findings=[])
        replay = review.incremental
        unrelated = [
            dict(
                rule,
                value=(
                    "c" * 64
                    if rule["type"].endswith("_sha256")
                    else {
                        "publisher": "other",
                        "repository": "other/repo",
                        "revision": "lab/repo@" + "b" * 40,
                        "runtime": "runner@2.0",
                    }[rule["type"]]
                ),
            )
            for rule in self.rules
        ]
        current = self.activate(
            unrelated, 2, self.current["releases"][0]["manifest_sha256"]
        )
        runtime = {"runner": "1.2.0"}
        with (
            patch("builtins.open", side_effect=AssertionError),
            patch("os.open", side_effect=AssertionError),
            patch("io.open", side_effect=AssertionError),
        ):
            clean = replay(old, current, runtime)
            self.assertEqual(clean["status"], "NO_MATCH_IN_RECORDED_EVIDENCE")
            self.assertEqual(
                clean["comparisons"], dict.fromkeys(R.V.indicators.TYPES, 1)
            )
            self.assertEqual(
                replay(old, self.current, runtime)["status"], "HISTORICAL_MATCH"
            )
            self.assertEqual(
                replay(old, current, {})["status"], "INSUFFICIENT_EVIDENCE"
            )
            for missing in ("templates", "sha256", "checks", "provenance"):
                partial = dict(self.item)
                del partial[missing]
                self.assertEqual(
                    replay(dict(old, artifacts=[partial]), current, runtime)["status"],
                    "INSUFFICIENT_EVIDENCE",
                )
            self.assertEqual(
                replay(old, dict(current, gaps=[{}]), runtime)["status"], "COVERAGE_GAP"
            )
            self.assertEqual(
                replay(old, dict(current, yara=[{}]), runtime)["status"],
                "MEMBER_CHECK_REQUIRED",
            )

    def test_signed_current_dispositions(self):
        from types import SimpleNamespace

        if fixtures.WHEEL:
            from mavris import audit
        else:
            import audit

        def check(item, repo, revision, version, snapshot):
            ref = dict(
                sha256=item["sha256"], source="fixture", repo=repo, revision=revision
            )
            config = dict(
                references={item["path"]: ref},
                runtime_versions={"runner": version},
                _signed=R.applicable(snapshot, {item["format"]}),
            )
            model = dict(model="fixture", findings=[])
            audit.provenance(
                model,
                dict(item, manifest_digest=None),
                config,
                SimpleNamespace(online=False),
                {"hashes": []},
            )
            return audit.decide(model)

        positive = check(self.item, "lab/repo", "a" * 40, "1.2.0", self.current)
        self.assertEqual(positive["decision"], "REVIEW")
        self.assertEqual(
            {x["indicator_id"] for x in positive["findings"]}, set(R.V.indicators.TYPES)
        )
        self.assertEqual(len(positive["findings"]), 7)
        self.assertTrue(
            all(x["signature"]["version"] == 1 for x in positive["findings"])
        )

        high = self.activate(
            [dict(r, confidence="HIGH") for r in self.rules],
            2,
            self.current["releases"][0]["manifest_sha256"],
        )
        strict = check(self.item, "lab/repo", "a" * 40, "1.2.0", high)
        self.assertEqual(strict["decision"], "BLOCK")
        self.assertEqual(
            {x["indicator_id"] for x in strict["findings"] if x["level"] == "BLOCK"},
            {"artifact_sha256", "template_sha256", "payload_sha256"},
        )
        unrelated = dict(
            self.item,
            sha256=sha(b"other"),
            templates={"embedded": sha(b"different")},
            checks=dict(
                trailing_regions=[dict(offset=70, length=10, sha256=sha(b"unknown"))]
            ),
        )
        contextual = check(unrelated, "lab/repo", "a" * 40, "1.2.0", high)
        self.assertEqual(contextual["decision"], "REVIEW")
        self.assertEqual(len(contextual["findings"]), 4)
        negative = check(unrelated, "other/repo", "b" * 40, "1.2.1", high)
        self.assertEqual(negative["findings"], [])
        outside = check(
            dict(self.item, format="source"), "other/repo", "b" * 40, "1.2.1", high
        )
        self.assertEqual(
            {x["indicator_id"] for x in outside["findings"]},
            {"artifact_sha256", "template_sha256"},
        )

    def test_all_properties_and_original_scope(self):
        self.add(self.item)
        self.add(self.item, mode="quick")
        self.add(self.item, status="started")
        self.add(self.item, mode="incremental", original_run=1)
        rows = self.read()
        self.assertEqual(len(rows), 7)
        for row in rows:
            self.assertEqual(row["run"], 1)
            self.assertEqual(row["status"], "HISTORICAL_MATCH")
            self.assertEqual(row["verification"], "CURRENT_VERIFICATION_REQUIRED")
        self.assertEqual(self.read(self.current), [])

    def test_partial_or_ambiguous_evidence(self):
        self.add(
            dict(
                self.item,
                bytes=70,
                provenance=dict(repository="lab/repo", expected=self.item["sha256"]),
                cache_claim=dict(repository="second/repo", revision="a" * 40),
            )
        )
        rows = {r["property"]: r for r in self.read(configs=(CONFIG + b"# changed",))}
        for kind in ("artifact_sha256", "template_sha256", "payload_sha256", "runtime"):
            self.assertEqual(rows[kind]["status"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(rows["runtime"]["recheck"], "CONFIRM_RUNTIME")
        self.assertEqual(rows["revision"]["status"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(rows["repository"]["status"], "HISTORICAL_MATCH")
        self.add(dict(self.item, invalid=True))
        self.assertTrue(
            all(
                r["status"] == "INSUFFICIENT_EVIDENCE"
                for r in self.read()
                if r["run"] == 2
            )
        )

    def test_region_scope_and_sidecars(self):
        self.add(
            dict(
                self.item,
                checks={
                    "trailing_regions": [
                        dict(offset=70, length=9, sha256=sha(b"payload"))
                    ]
                },
            ),
            dict(self.item, format="text", sha256=sha(b"different")),
        )
        rows = self.read()
        payload = [r for r in rows if r["property"] == "payload_sha256"]
        self.assertEqual(len(payload), 1)
        self.assertEqual(payload[0]["status"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(payload[0]["recheck"], "FULL")
        refs = {r["property"]: r for r in rows if r["artifact_index"] == 1}
        self.assertEqual(refs["template_sha256"]["recheck"], "TARGETED")
        self.assertIsNone(refs["artifact_sha256"]["recheck"])

    def test_only_changed_properties_and_withdrawals(self):
        self.add(self.item)
        digest = self.current["releases"][0]["manifest_sha256"]
        newer = self.activate(
            [
                dict(r, value=sha(b"new")) if r["type"] == "template_sha256" else r
                for r in self.rules
            ],
            2,
            digest,
        )
        rows = self.read(self.current, newer)
        self.assertEqual(
            [(r["action"], r["property"], r["status"]) for r in rows],
            [
                ("withdraw", "template_sha256", "HISTORICAL_MATCH"),
                ("evaluate", "template_sha256", "NO_MATCH_IN_RECORDED_EVIDENCE"),
            ],
        )
        self.assertEqual(rows[0]["recheck"], "RECONCILE_PRIOR_FINDINGS")
        self.store.revoke_indicator(
            *scope, 2, newer["releases"][0]["manifest_sha256"], "runtime", "test"
        )
        gap, removed = self.read(newer, self.store.snapshot())
        self.assertTrue(gap["gap"])
        self.assertEqual(removed["property"], "runtime")
        self.assertEqual(removed["action"], "withdraw")

    def test_missing_records_and_invalid_config(self):
        self.assertEqual(self.read()[0]["status"], "INSUFFICIENT_EVIDENCE")
        with self.assertRaises(R.V.RuleError):
            self.read(configs=(b"[runtime_versions]\nrunner=12",))
        with self.assertRaises(R.V.RuleError):
            self.read(configs=[CONFIG] * 33)


if __name__ == "__main__":
    unittest.main()
