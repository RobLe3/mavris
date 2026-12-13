"""Offline OSV snapshot comparison for pinned Python releases, not model input."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import zipfile

from packaging.utils import canonicalize_name
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]
LOCKS = [
    "requirements.lock",
    "requirements/build-cp312-macos-arm64.lock",
    "requirements/build-cp312-windows-x86_64.lock",
    "requirements/cp312-linux-arm64.lock",
    "requirements/cp312-linux-x86_64.lock",
    "requirements/cp312-windows-x86_64.lock",
]
SOURCE = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def pinned():
    packages = {}
    for lock in LOCKS:
        lines = (ROOT / lock).read_text().splitlines()
        check(lines, "Empty lock")
        for line in lines:
            m = re.fullmatch(
                r"([A-Za-z0-9._-]+)==(\S+) --hash=sha256:[a-f0-9]{64}", line
            )
            check(m, "Expected a pinned wheel")
            identity = (canonicalize_name(m[1], validate=True), Version(m[2]))
            profiles = packages.setdefault(identity, [])
            check(lock not in profiles, "Duplicate package pin")
            profiles.append(lock)
    return packages


def interval(events, version):
    """Only credit unambiguous ascending ECOSYSTEM intervals."""
    check(isinstance(events, list) and events, "Missing range events")
    inside = matched = False
    boundaries = []
    for event in events:
        check(isinstance(event, dict) and len(event) == 1, "Ambiguous boundary")
        key, value = next(iter(event.items()))
        check(isinstance(value, str), "Missing version")
        sentinel = key == "introduced" and value == "0"
        boundaries.append((not sentinel, Version(value), key))
    # OSV mandates version order, not document order. Reject ties because
    # their interpretation could depend on an unspecified ordering.
    check(len({pair[:2] for pair in boundaries}) == len(boundaries), "Tied boundaries")
    for ordinary, boundary, key in sorted(boundaries):
        if key == "introduced" and not inside:
            inside = True
            started = not ordinary or version >= boundary
        elif key in ("fixed", "last_affected") and inside:
            matched |= started and (
                version < boundary or (key == "last_affected" and version == boundary)
            )
            inside = False
        else:
            raise ValueError("Unsupported or ambiguous boundary")
    return matched or (inside and started)


def status(item, version):
    matched = unknown = assessed = False
    listed = item.get("versions", [])
    check(isinstance(listed, list), "Invalid affected versions")
    for value in listed:
        try:
            matched |= Version(value) == version
            assessed = True
        except (ValueError, TypeError):
            unknown = True
    for rule in item.get("ranges", []):
        if rule["type"] == "GIT":
            continue  # Source commit IDs are not PyPI versions.
        if rule["type"] != "ECOSYSTEM":
            unknown = True
            continue
        try:
            matched |= interval(rule.get("events"), version)
            assessed = True
        except ValueError:
            unknown = True
    if matched:
        return "matches"
    if unknown or not assessed:
        return "unresolved"
    return "outside"


def compare(stream, expected, packages):
    check(
        hashlib.file_digest(stream, "sha256").hexdigest() == expected,
        "Snapshot hash mismatch",
    )
    stream.seek(0)
    by_name = {}
    for (name, version), locks in packages.items():
        by_name.setdefault(name, []).append(
            dict(
                version=str(version), locks=locks, matches=[], unresolved=[], outside=[]
            )
        )
    with zipfile.ZipFile(stream) as archive:
        infos = archive.infolist()
        check(
            0 < len(infos) <= 100000 and sum(i.file_size for i in infos) <= 512 << 20,
            "Invalid archive size",
        )
        ids = set()
        withdrawn = 0
        for i in infos:
            check(
                i.filename.endswith(".json") and i.file_size <= 2 << 20,
                "Unexpected snapshot member",
            )
            doc = json.loads(archive.read(i))
            ref = doc["id"]
            check(
                re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", ref) and ref not in ids,
                "Invalid advisory identifier",
            )
            ids.add(ref)
            if doc.get("withdrawn"):
                withdrawn += 1
                continue
            for item in doc.get("affected", []):
                pkg = item.get("package", {})
                if pkg.get("ecosystem") != "PyPI":
                    continue
                name = canonicalize_name(pkg["name"])
                for row in by_name.get(name, []):
                    row[status(item, Version(row["version"]))].append(ref)
    rows = [dict(name=k, **row) for k, v in sorted(by_name.items()) for row in v]
    return dict(
        source=SOURCE,
        sha256=expected,
        records=len(ids),
        withdrawn=withdrawn,
        lock_sha256={
            k: hashlib.sha256((ROOT / k).read_bytes()).hexdigest() for k in LOCKS
        },
        releases=len(rows),
        with_records=sum(
            any(r[k] for k in ("outside", "matches", "unresolved")) for r in rows
        ),
        matches=sum(len(r["matches"]) for r in rows),
        unresolved=sum(len(r["unresolved"]) for r in rows),
        outside=sum(len(r["outside"]) for r in rows),
        packages=rows,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    with args.snapshot.open("rb") as stream:
        check(0 < stream.seek(0, 2) <= 128 << 20, "Snapshot size limit exceeded")
        stream.seek(0)
        report = compare(stream, args.sha256, pinned())
    print(json.dumps(report, indent=2, sort_keys=True))
    return 20 if report["matches"] else 30 if report["unresolved"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        zipfile.BadZipFile,
    ) as exc:
        sys.exit("Snapshot check failed: " + type(exc).__name__)
