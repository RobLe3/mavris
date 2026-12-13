"""Private, read-only comparison of the pending v1 register. No rule activation."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sqlite3

BASE = Path(__file__).resolve().parents[1] / "signatures/candidates"


def compare(db, indicators):
    wanted = {"artifact_sha256": set(), "repository": set(), "artifact_sha1": set()}
    for kind, value in indicators:
        if not value or value in wanted[kind]:
            raise ValueError("missing or duplicate candidate")
        wanted[kind].add(value)
    observed = Counter()
    hits = {kind: set() for kind in wanted}
    missing = Counter()
    rows = db.execute("""
        SELECT json_extract(j.value,'$.sha256'),
               json_extract(j.value,'$.provenance.repository'),
               json_extract(j.value,'$.cache_claim.repository'),
               json_extract(j.value,'$.invalid')
        FROM runs r JOIN audits a ON a.run=r.id, json_each(a.result,'$.artifacts') j
        WHERE r.status='finished' AND r.mode IN ('full','incremental')
    """)
    for sha, ref, claim, invalid in rows:
        digest = isinstance(sha, str) and re.fullmatch("[0-9a-f]{64}", sha)
        for kind, values in (
            ("artifact_sha256", [sha] if digest else []),
            ("repository", [v for v in (ref, claim) if isinstance(v, str) and v]),
        ):
            if invalid or not values:
                missing[kind] += 1
                continue
            observed[kind] += 1
            hits[kind].update(wanted[kind].intersection(values))
    result = {}
    for kind, values in wanted.items():
        matched = len(hits[kind])
        result[kind] = {
            "HISTORICAL_MATCH": matched,
            "NO_MATCH_IN_RECORDED_EVIDENCE": len(values) - matched
            if observed[kind]
            else 0,
            "INSUFFICIENT_EVIDENCE": 0 if observed[kind] else len(values),
            "CURRENT_VERIFICATION_REQUIRED": matched,
            "records_compared": observed[kind],
            "records_without_usable_evidence": (
                sum((observed["artifact_sha256"], missing["artifact_sha256"]))
                if kind == "artifact_sha1"
                else missing[kind]
            ),
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    path = parser.parse_args().registry
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        parser.error("provide the absolute path of a local regular registry")
    pack = json.loads((BASE / "supplement-v1.pending.json").read_bytes())
    review = json.loads((BASE / "review.json").read_bytes())
    candidates = [(i["type"], i["value"]) for i in pack["indicators"]]
    candidates.extend(("artifact_sha1", i["sha1"]) for i in review["unsupported_sha1"])
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)
    try:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 32 << 20)
        print(json.dumps(compare(db, candidates), indent=2))
    finally:
        db.close()


if __name__ == "__main__":
    main()
