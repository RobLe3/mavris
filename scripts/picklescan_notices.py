"""Offline source-notice evidence for the pinned PickleScan companion, not a linker."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile
import tomllib
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from advisories import unique_keys
from setup import LOCKS, pins, require
from release_evidence import CANDIDATES

PUBLISHER = "https://github.com/promptfoo/modelaudit/tree/aaad67c694abd203dc678f7b84212634da48d345/packages/modelaudit-picklescan"
RUST = "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf"
INPUTS = {
    "Cargo.lock": "be027d1b2023ba62a3aa1baf3219878967334beff8d6776dc29a9b3ddbc7d22a",
    "Cargo.toml": "7bfbc77e6ebdf31fbd3454ae59f817d58ba186157042c3e64e1c6097f4bd901f",
    "rust-Cargo.lock": "45e36114b9fbeb1a778c470ea4e3a6e31b9ac2029de0d9a7077abac757ec0b29",
    "rust-version": "ee8d5625cb2fd65cfef88aeb7517aa1516ded98516c5cec616f7bb85b23e36ec",
    "rust-LICENSE-APACHE": "62c7a1e35f56406896d7aa7ca52d0cc0d272ac022b5d2796e7d6905db8a3636a",
    "rust-LICENSE-MIT": "b71bd43a069ca0641a9ecfe585ca7b3c53b5cc1608f8b68321168698e28b5ea1",
}
TARGETS = {
    "macos-arm64": LOCKS["darwin"],
    "linux-arm64": LOCKS["linux"],
    "linux-x86_64": CANDIDATES["linux-x86_64"],
    "windows-x86_64": CANDIDATES["windows-x86_64"],
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def verified(path, digest):
    require(not path.is_symlink() and path.is_file(), "Missing or linked review input")
    with path.open("rb") as f:
        raw = f.read((4 << 20) + 1)
    require(len(raw) <= 4 << 20 and sha(raw) == digest, "Review input drift")
    return raw


def markers(data):
    revisions = set(re.findall(rb"rustc[/\\]([a-f0-9]{40})[/\\]", data))
    require(revisions == {RUST.encode()}, "Review compiler reference")
    return sorted(
        {
            v.decode()
            for v in re.findall(rb"([a-z0-9_-]+-[0-9]+\.[0-9]+\.[0-9]+)[/\\]", data)
        }
    )


def wheel(profile, folder):
    (pin,) = [p for p in pins(profile) if p[0].startswith("modelaudit_picklescan-")]
    filename, digest, url = pin
    require(
        filename.startswith("modelaudit_picklescan-0.2.0-"), "Review companion release"
    )
    with zipfile.ZipFile(io.BytesIO(verified(folder / filename, digest))) as archive:
        (member,) = [
            m for m in archive.infolist() if m.filename.endswith((".so", ".pyd"))
        ]
        require(0 < member.file_size <= 4 << 20, "Unexpected extension size")
        data = archive.read(member)
    return dict(
        wheel=filename,
        sha256=digest,
        source=url,
        member=member.filename,
        member_sha256=sha(data),
        version_markers=markers(data),
    )


def crate(folder, row, notices):
    name, version = row["name"], row["version"]
    require(
        row["source"] == "registry+https://github.com/rust-lang/crates.io-index",
        "Review non-registry package",
    )
    stem = f"{name}-{version}"
    require(re.fullmatch(r"[a-z0-9_-]+-\d+\.\d+\.\d+", stem), "Unexpected crate name")
    raw = verified(folder / (stem + ".crate"), row["checksum"])
    seen, files = set(), {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r|gz") as archive:
        for item in archive:
            root, sep, path = item.name.partition("/")
            total += item.size
            require(
                item.isfile()
                and root == stem
                and sep
                and path not in seen
                and not set(path.split("/")) & {"", ".", ".."}
                and "\\" not in path
                and len(seen) < 512
                and total <= 8 << 20,
                "Unexpected archive member",
            )
            seen.add(path)
            if path == "Cargo.toml" or re.search(
                r"(?:^|/)(license|licence|notice|copyright|copying|unlicense)",
                path,
                re.I,
            ):
                require(0 < item.size <= 256 << 10, "Invalid review member size")
                files[path] = archive.extractfile(item).read()
    package = tomllib.loads(files.pop("Cargo.toml").decode())["package"]
    require(
        (package["name"], package["version"]) == (name, version) and files,
        "Missing notice or mismatched crate",
    )
    notices.update({sha(raw): raw for raw in files.values()})
    return dict(
        name=name,
        version=version,
        declared=package["license"],
        source=f"https://static.crates.io/crates/{name}/{stem}.crate",
        sha256=row["checksum"],
        notices={k: sha(v) for k, v in files.items()},
    )


def registry_entry(folder, row):
    name = row["name"]
    require(re.fullmatch(r"[a-z0-9_-]{3,64}", name), "Review index name")
    prefix = "3/" + name[0] if len(name) == 3 else name[:2] + "/" + name[2:4]
    path = folder / name
    require(path.is_file() and not path.is_symlink(), "Missing index file")
    with path.open("rb") as f:
        raw = f.read((4 << 20) + 1)
    require(len(raw) <= 4 << 20, "Oversized index")
    matches = []
    for line in raw.splitlines():
        item = json.loads(line, object_pairs_hook=unique_keys)
        require(item["name"] == name, "Inconsistent index name")
        if item["vers"] == row["version"]:
            matches.append((item, line))
    require(len(matches) == 1, "Missing or ambiguous index version")
    entry, line = matches[0]
    require(entry["cksum"] == row["sha256"], "Index checksum mismatch")
    require(type(entry["yanked"]) is bool, "Unknown yank status")
    return dict(
        source=f"https://index.crates.io/{prefix}/{name}",
        entry_sha256=sha(line),
        yanked=entry["yanked"],
    )


def review(source, folders):
    data = {k: verified(source / k, v) for k, v in INPUTS.items()}
    manifest = tomllib.loads(data["Cargo.toml"].decode())
    project = manifest["package"]["name"]
    lock = tomllib.loads(data["Cargo.lock"].decode())["package"]
    rust = tomllib.loads(data["rust-Cargo.lock"].decode())["package"]
    names = {r["name"]: r for r in lock}
    require(
        len(names) == len(lock) and names[project]["version"] == "0.2.0",
        "Review dependency graph",
    )
    wheels = {k: wheel(profile, folders[k]) for k, profile in TARGETS.items()}
    observed = {m for w in wheels.values() for m in w["version_markers"]}
    selected = {}
    pending = [project]
    while pending:
        key = pending.pop()
        if key not in selected:
            selected[key] = names[key]
            pending.extend(names[key].get("dependencies", []))
    require(selected.keys() == names.keys(), "Unaccounted companion lock entry")
    notices = {sha(v): v for k, v in data.items() if k.startswith("rust-LICENSE")}
    rows = {}
    for kind, entries in (("companion_lock", lock), ("rust_library_reference", rust)):
        for entry in entries:
            stem = entry["name"] + "-" + entry["version"]
            if entry["name"] == project or (
                kind == "rust_library_reference"
                and (stem not in observed or stem in rows)
            ):
                continue
            row = crate(source, entry, notices)
            row["basis"] = kind
            if kind == "companion_lock":
                row["lock_dependencies"] = entry.get("dependencies", [])
            rows[stem] = row
    require(observed <= rows.keys(), "Unreviewed version marker")
    return dict(
        companion_source=PUBLISHER,
        rust_reference="https://github.com/rust-lang/rust/tree/" + RUST,
        rust_reference_version=data["rust-version"].decode().strip(),
        inputs=INPUTS,
        status="SOURCE_EVIDENCE_ONLY",
        wheels=wheels,
        crates=rows,
    ), notices


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument(
        "wheels",
        type=Path,
        nargs=len(TARGETS),
        help="Mac ARM64, Linux ARM64, Linux x86-64, Windows x86-64",
    )
    parser.add_argument(
        "--notices",
        type=Path,
        help="New private directory for unmodified texts by digest",
    )
    parser.add_argument(
        "--index", type=Path, help="Local sparse index files by crate name"
    )
    args = parser.parse_args()
    report, notices = review(args.source, dict(zip(TARGETS, args.wheels, strict=True)))
    if args.index:
        for row in report["crates"].values():
            row["registry"] = registry_entry(args.index, row)
    if args.notices:
        args.notices.mkdir(mode=0o700)
        for digest, raw in notices.items():
            with (args.notices / (digest + ".txt")).open("xb") as f:
                f.write(raw)
    print(json.dumps(report, indent=2, sort_keys=True))
