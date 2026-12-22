"""Offline OSV snapshot comparison for pinned Python releases, not model input."""

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import sys
import zipfile

from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]
LOCKS = {
    "requirements.lock": "macos-arm64",
    "requirements/build-cp312-macos-arm64.lock": "build",
    "requirements/build-cp312-windows-x86_64.lock": "candidate-build-windows-x86_64",
    "requirements/cp312-linux-arm64.lock": "linux-arm64",
    "requirements/cp312-linux-x86_64.lock": "candidate-linux-x86_64",
    "requirements/cp312-windows-x86_64.lock": "candidate-windows-x86_64",
}
SOURCE = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def unique_keys(items):
    result = dict(items)
    check(len(result) == len(items), "Duplicate JSON key")
    return result


def compare_inventory(path, pins, *, with_application=False):
    check(
        not path.is_symlink() and path.is_file() and path.stat().st_size <= 16 << 20,
        "Invalid inventory",
    )
    raw = path.read_bytes()
    inventory = json.loads(raw, object_pairs_hook=unique_keys)
    # MAVRIS and its own rules are not dependencies in a PyPI lock.
    extras = {"mavris", "radar.yar", "seed.json"} if with_application else set()
    check(
        set(inventory) == set(pins) | extras, "Inventory package set differs from lock"
    )
    for key in extras:
        check(
            inventory[key]["name"] == key
            and ("wheel" in inventory[key]) == (key == "mavris"),
            "Unexpected application or asset entry",
        )
    for name, (version, digest) in pins.items():
        row = inventory[name]
        wheel_name, wheel_version, _, _ = parse_wheel_filename(row["wheel"])
        check(
            name == row["name"] == wheel_name
            and version == Version(row["version"]) == wheel_version
            and digest == row["sha256"],
            "Inventory wheel differs from lock",
        )
    return hashlib.sha256(raw).hexdigest()


def pinned(inventory_root=None):
    packages, manifests, hashes = {}, {}, {}
    for lock, profile in LOCKS.items():
        raw = (ROOT / lock).read_bytes()
        hashes[lock] = hashlib.sha256(raw).hexdigest()
        lines = raw.decode().splitlines()
        check(lines, "Empty lock")
        pins = {}
        for line in lines:
            m = re.fullmatch(
                r"([A-Za-z0-9._-]+)==(\S+) --hash=sha256:([a-f0-9]{64})", line
            )
            check(m, "Expected a pinned wheel")
            name = canonicalize_name(m[1], validate=True)
            version = Version(m[2])
            check(name not in pins, "Duplicate package pin")
            pins[name] = version, m[3]
            packages.setdefault((name, version), []).append(lock)
        if inventory_root:
            manifests[profile] = compare_inventory(
                inventory_root / profile / "inventory.json",
                pins,
                with_application=profile in ("macos-arm64", "linux-arm64"),
            )
    return packages, hashes, manifests


def bind_manifest(root, expected, locks, inventories):
    path = root / "SHA256SUMS"
    check(
        not path.is_symlink() and path.is_file() and path.stat().st_size <= 1 << 20,
        "Invalid release manifest",
    )
    raw = path.read_bytes()
    check(hashlib.sha256(raw).hexdigest() == expected, "Manifest digest mismatch")
    entries = {}
    for line in raw.decode().splitlines():
        checksum, separator, name = line.partition("  ")
        check(
            separator
            and re.fullmatch("[a-f0-9]{64}", checksum)
            and name
            and name not in entries,
            "Ambiguous manifest",
        )
        entries[name] = checksum
    required = {**locks, **{k + "/inventory.json": v for k, v in inventories.items()}}
    check(
        all(entries.get(k) == v for k, v in required.items()),
        "Manifest binding mismatch",
    )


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
        names = set()
        withdrawn = 0
        for i in infos:
            check(
                i.filename.endswith(".json") and i.file_size <= 2 << 20,
                "Unexpected snapshot member",
            )
            check(
                i.filename not in names and i.orig_filename == i.filename,
                "Ambiguous snapshot member",
            )
            names.add(i.filename)
            doc = json.loads(archive.read(i), object_pairs_hook=unique_keys)
            ref = doc["id"]
            check(
                re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", ref) and ref not in ids,
                "Invalid advisory identifier",
            )
            ids.add(ref)
            if "withdrawn" in doc:
                check(
                    datetime.fromisoformat(doc["withdrawn"]).tzinfo is not None,
                    "Invalid withdrawal time",
                )
                withdrawn += 1
                continue
            check(isinstance(doc["affected"], list), "Invalid affected entries")
            for item in doc["affected"]:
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
    parser.add_argument(
        "--inventory-root",
        type=Path,
        help="Require all six release inventories to match the compared dependency pins",
    )
    parser.add_argument(
        "--manifest-sha256", help="Previously approved digest of the release SHA256SUMS"
    )
    args = parser.parse_args()
    if bool(args.inventory_root) != bool(args.manifest_sha256):
        parser.error("--inventory-root and --manifest-sha256 must be supplied together")
    packages, locks, inventories = pinned(args.inventory_root)
    if args.inventory_root:
        bind_manifest(args.inventory_root, args.manifest_sha256, locks, inventories)
    with args.snapshot.open("rb") as stream:
        check(0 < stream.seek(0, 2) <= 128 << 20, "Snapshot size limit exceeded")
        stream.seek(0)
        report = compare(stream, args.sha256, packages)
    report["lock_sha256"] = locks
    report["inventory_sha256"] = inventories
    report["manifest_sha256"] = args.manifest_sha256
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
        RecursionError,
        zipfile.BadZipFile,
    ) as exc:
        sys.exit("Snapshot check failed: " + type(exc).__name__)
