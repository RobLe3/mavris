"""Project selected offline feed records into private research leads, never rules."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
import indicators as rules

UUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
PROFILES = ("misp-event", "stix-2.1")


def check(ok):
    rules.require(ok, "unsupported or malformed feed")


def identity(value, prefix=""):
    check(isinstance(value, str) and re.fullmatch(prefix + UUID, value))
    return value


def reject_number(_):
    raise ValueError("unexpected number")


def project(data, profile, provider, expected):
    check(len(data) <= rules.LIMIT and profile in PROFILES)
    check(
        re.fullmatch(rules.NAME, provider)
        and hashlib.sha256(data).hexdigest() == expected
    )
    doc = json.loads(
        data.decode("utf8"),
        object_pairs_hook=rules.pairs,
        parse_constant=reject_number,
        parse_float=reject_number,
    )
    check(isinstance(doc, dict))
    misp = profile == "misp-event"
    if misp:
        event = doc.get("Event")
        check(set(doc) == {"Event"} and isinstance(event, dict))
        check(event.get("published") is True and event.get("deleted", False) is False)
        origin = identity(event.get("uuid"))
        rows = event.get("Attribute")
        # Nested objects and proposals are outside this review profile.
        check(not event.get("Object") and not event.get("ShadowAttribute"))
    else:
        check(doc.get("type") == "bundle")
        origin = identity(doc.get("id"), "bundle--")
        rows = doc.get("objects")
    check(isinstance(rows, list) and 1 <= len(rows) <= 2048)
    leads = {}
    seen = set()
    skipped = Counter()
    for index, row in enumerate(rows):
        check(isinstance(row, dict) and isinstance(row.get("type"), str))
        if misp:
            ref = identity(row.get("uuid"))
        else:
            check(re.fullmatch("[a-z][a-z0-9-]{0,62}", row["type"]))
            ref = identity(row.get("id"), row["type"] + "--")
        check(ref not in seen)
        seen.add(ref)
        if misp:
            if row["type"] != "sha256":
                skipped["other_attribute"] += 1
                continue
            if row.get("deleted", False) is not False or row.get("to_ids") is not True:
                skipped["withdrawn_or_not_for_detection"] += 1
                continue
            digest = row.get("value")
        else:
            if row["type"] != "file":
                skipped["other_object"] += 1
                continue
            check(row.get("spec_version") == "2.1")
            if (
                row.get("revoked", False) is not False
                or row.get("defanged", False) is not False
            ):
                skipped["withdrawn_or_defanged"] += 1
                continue
            hashes = row.get("hashes", {})
            check(isinstance(hashes, dict))
            if "SHA-256" not in hashes:
                skipped["missing_sha256"] += 1
                continue
            digest = hashes["SHA-256"]
        check(isinstance(digest, str) and re.fullmatch("[a-fA-F0-9]{64}", digest))
        leads.setdefault(digest.lower(), []).append({"index": index, "id": ref})
    return dict(
        state="DISCOVERED",
        profile=profile,
        provider_label=provider,
        source_sha256=expected,
        container_id=origin,
        records=len(rows),
        skipped=dict(skipped),
        file_observations=leads,
        confidence="UNKNOWN",
        redistribution="UNREVIEWED",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=PROFILES)
    parser.add_argument("--provider", required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    try:
        report = project(
            sys.stdin.buffer.read(rules.LIMIT + 1),
            args.profile,
            args.provider,
            args.sha256,
        )
    except (ValueError, RecursionError, OSError):
        print("Rejected feed: verify digest, size and input profile.", file=sys.stderr)
        return 40
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
