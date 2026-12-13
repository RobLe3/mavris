"""Reconcile a finished FULL report with the local registry, without opening models.
Usage: python -IB tests/evidence_check.py RUN_NUMBER [STATE_DIRECTORY]
Print only aggregate counts or fixed error labels. This checks internal consistency,
not authenticity of the registry, detector accuracy or completeness of discovery.
"""

import html
import json
import os
import re
import sqlite3
import stat
import sys
from pathlib import Path


class Discrepancy(Exception):
    pass


def check(ok, label):
    if not ok:
        raise Discrepancy(label)


def private_file(path):
    s = path.lstat()
    check(
        stat.S_ISREG(s.st_mode) and not s.st_mode & 0o077 and s.st_uid == os.getuid(),
        "nonprivate file",
    )
    check(s.st_size <= 128 << 20, "reconciliation size limit")
    return path


def model_checks(m):
    levels = {x["level"] for x in m["findings"]}
    check(levels <= {"REVIEW", "INCOMPLETE", "BLOCK"}, "unknown finding level")
    expected = "PASS"
    for level in ("REVIEW", "INCOMPLETE", "BLOCK"):
        if level in levels:
            expected = level
    check(m["decision"] == expected, "model precedence")
    check(m["incomplete"] is ("INCOMPLETE" in levels), "hidden coverage gap")
    check(m["artifacts"] and m["reuse"] == "fresh attempt", "not a fresh attempt")
    for a in m["artifacts"]:
        digest = a.get("sha256")
        if not digest or a.get("invalid"):
            check(m["incomplete"], "unreported invalid artifact")
            continue
        check(
            re.fullmatch("[0-9a-f]{64}", digest) and a["bytes"] == a["identity"][2],
            "fingerprint extent",
        )
        provenance = a.get("provenance")
        if not provenance:
            check(m["incomplete"], "missing provenance")
            continue
        reference = provenance["expected"]
        check(
            provenance["actual"] == digest
            and provenance["verified"]
            is (reference == digest and not provenance.get("conflicting_lfs_sha256")),
            "provenance consistency",
        )
        if (
            reference
            and reference != digest
            or a.get("manifest_digest") not in (None, digest)
        ):
            check(expected == "BLOCK", "unblocked digest mismatch")
        if expected == "PASS":
            check(
                reference and provenance["source"] and provenance["verified"],
                "pass without reference",
            )
            check("YARA_prefix_bytes" in a["checks"], "pass without YARA coverage")
            if a["format"] in ("gguf", "safetensors", "numpy"):
                check(
                    a["checks"].get("structure")
                    and a["checks"].get("ModelAudit", {}).get("success") is True,
                    "pass without structural scanner",
                )
                check(
                    a["numeric"]["mode"] in ("FULL", "SAMPLED"),
                    "pass without numeric coverage",
                )
            if a["format"] == "gguf":
                check(
                    a["checks"].get("Radar") == "CLEAN", "pass without Radar clearance"
                )


def signed_checks(m, snapshot):
    """Check receipt consistency, not authenticity or the rule's correctness."""
    selected = m.get("signed_packs")
    if snapshot is None:
        check(
            selected is None
            and not any("signature" in f for f in m["findings"])
            and not any("signed_yara" in a for a in m["artifacts"]),
            "signed evidence without snapshot",
        )
        return
    check(selected is not None, "missing signed scope")
    check(
        selected["gaps"] == snapshot["gaps"]
        and (not selected["gaps"] or m["incomplete"]),
        "hidden signed gap",
    )
    check(
        all(r in snapshot["releases"] for r in selected["releases"]),
        "unknown signed release",
    )
    regions = {
        "source": "source",
        "text": "configuration",
        "index": "configuration",
        "manifest": "configuration",
    }
    present = {regions.get(a["format"]) for a in m["artifacts"]}
    active = [r for r in snapshot["yara"] if r["region"] in present]
    check(active == selected["yara"], "missing signed scope")
    receipts = selected["releases"] + active
    check(all(r["status"] == "ACTIVE" for r in receipts), "unapproved release")
    for f in m["findings"]:
        if "signature" in f:
            check(f["signature"] in receipts, "unknown finding receipt")
    for a in m["artifacts"]:
        required = [r for r in active if r["region"] == regions.get(a["format"])]
        results = a.get("signed_yara", [])
        # A scanner failure can leave a partial result list, never a clean verdict.
        check(
            [r["receipt"] for r in results] == required[: len(results)]
            and (len(results) == len(required) or m["incomplete"]),
            "missing member receipt",
        )
        for r in results:
            if r["coverage"] != "FULL_MEMBER":
                check(m["incomplete"], "hidden member gap")
                continue
            check(
                r["bytes_inspected"] == a["bytes"]
                and r["sha256"] == r["receipt"]["rule_sha256"],
                "member extent or rule mismatch",
            )
            if r["disposition"] == "REVIEW":
                check(
                    any(
                        f.get("signature") == r["receipt"]
                        and f["artifact"] == a["path"]
                        and f["level"] == "REVIEW"
                        for f in m["findings"]
                    )
                    or any(f["id"] == "LMSCA-COV-010" for f in m["findings"]),
                    "lost signed member finding",
                )


def reconcile(base, run):
    check(type(run) == int and run > 0, "invalid run number")
    file = base / "reports" / str(run)
    dbpath = private_file(base / "registry.sqlite3")
    with sqlite3.connect(dbpath.as_uri() + "?mode=ro", uri=True, timeout=1) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        row = db.execute(
            "SELECT started,mode,status,context,summary FROM runs WHERE id=?", (run,)
        ).fetchone()
        check(row and row[1:3] == ("full", "finished"), "not a finished full run")
        r = json.loads(private_file(file.with_suffix(".json")).read_bytes())
        page = private_file(file.with_suffix(".html")).read_text(encoding="utf-8")
        check(
            r["run"] == run and r["started"] == row[0] and r["mode"] == "full",
            "run identity",
        )
        context = json.loads(row[3])
        check(all(r[k] == v for k, v in context.items()), "run context")
        s = r["summary"]
        check(s == json.loads(row[4]), "summary mismatch")
        check(html.escape(json.dumps(s, indent=2)) in page, "HTML summary mismatch")
        check(
            "default-src 'none'" in page
            and not re.search(
                r"<(?:script|iframe|img|object|embed|link|base)\b", page, re.I
            ),
            "unexpected active HTML",
        )
        models = r["models"]
        check(
            len(models) == s["discovered"] == s["inspected"] and not s["unchanged"],
            "inspection count",
        )
        indexed = {m["model"]: m for m in models}
        check(len(indexed) == len(models), "duplicate package")
        for key, data in db.execute(
            "SELECT model,result FROM audits WHERE run=?", (run,)
        ):
            check(
                key in indexed and indexed.pop(key) == json.loads(data),
                "registry package mismatch",
            )
        check(not indexed, "missing registry package")
    sections = page.split("</summary><pre>")[1:]
    check(len(sections) == len(models) + 1, "HTML sections")
    for m, part in zip(models, sections):
        check(
            html.escape(json.dumps(m, indent=2)) == part.partition("</pre>")[0],
            "HTML package mismatch",
        )
        model_checks(m)
        signed_checks(m, context.get("signed_packs"))
    check(
        html.escape(json.dumps({k: v for k, v in r.items() if k != "models"}, indent=2))
        == sections[-1].partition("</pre>")[0],
        "HTML scope mismatch",
    )
    for verdict in ("PASS", "REVIEW", "BLOCK", "INCOMPLETE"):
        check(
            sum(
                m["incomplete"] if verdict == "INCOMPLETE" else m["decision"] == verdict
                for m in models
            )
            == s[verdict],
            "verdict count",
        )
    check(s["coverage_errors"] == len(r["scope"]["errors"]), "scope errors")
    expected = (
        20
        if s["BLOCK"]
        else 30
        if not models or s["INCOMPLETE"] or s["coverage_errors"]
        else 10
        if s["REVIEW"]
        else 0
    )
    check(s["exit"] == expected, "run exit precedence")
    return len(models), sum(len(m["artifacts"]) for m in models), expected


if __name__ == "__main__":
    try:
        root = (
            Path(sys.argv[2]).resolve()
            if len(sys.argv) == 3
            else Path.home() / ".local/share/model-audit"
            if (Path.home() / ".local/share/model-audit").exists()
            else Path.home() / "Library/Application Support/mavris"
        )
        groups, artifacts, code = reconcile(root, int(sys.argv[1]))
    except Exception as e:
        print(
            "Reconciliation failed:",
            str(e) if isinstance(e, Discrepancy) else type(e).__name__,
        )
        sys.exit(1)
    print(
        f"Consistent: {groups} packages, {artifacts} artifact associations, reported exit {code}. Not a model approval."
    )
