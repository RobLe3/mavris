"""Offline release review of OpenSSL markers, not runtime vulnerability detection."""

import argparse
import io
from collections import Counter
import json
from pathlib import Path
import re
import sys

from packaging.version import Version

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_evidence as release
from setup import require, pins as locked, LOCKS
import hashlib

# Exact reviewed vendor pages. Recheck format, completeness and ranges on refresh.
SNAPSHOTS = {
    "3.5": (76, "afd1b36bee0752b2f6d8dbf79a58f3a8e154088bb96aab6919d9e56990f981b1"),
    "4.1": (19, "2c222b399422868271b639a13a47a2ab945dc51de047fa467e4e16afe1a27d11"),
    "1.1.1": (68, "b49e31da72430e456041b6a9136177ec519e13cb2b355da4773f09a0acefcc88"),
}
TARGETS = {
    "macos-arm64": LOCKS["darwin"],
    "linux-arm64": LOCKS["linux"],
    "candidate-linux-x86_64": release.CANDIDATES["linux-x86_64"],
    "candidate-windows-x86_64": release.CANDIDATES["windows-x86_64"],
}


def bounded(path, limit):
    require(not path.is_symlink() and path.is_file(), "Expected a regular file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "Input exceeds review limit")
    return data


def order(series, value):
    if series == "1.1.1":
        # OpenSSL's legacy suffix is a patch level, not a PEP 440 prerelease.
        match = re.fullmatch(r"1\.1\.1([a-z]|z[a-z])?", value)
        require(match, "Unknown legacy release")
        suffix = match[1] or ""
        return len(suffix), suffix
    require(
        re.fullmatch(re.escape(series) + r"\.(0|[1-9][0-9]*)", value),
        "Wrong release series",
    )
    return Version(value)


def compare(series, version, page, expected):
    value = order(series, version)
    rows = {}
    blocks = page.split('<h2 id="CVE-')[1:]
    require(len(blocks) == expected > 0, "Incomplete advisory list")
    for block in blocks:
        heading = re.match(r'(\d{4}-\d{4,})">CVE-\1</h2>', block)
        require(heading, "Invalid advisory ID")
        ident = "CVE-" + heading[1]
        severity = re.findall(
            r'>Severity</span></div>\s*<div class="col-span-5">([A-Za-z]+)\s*</div>',
            block,
        )
        require(
            len(severity) == 1
            and severity[0].lower() in {"low", "moderate", "high", "critical"},
            "Unknown severity",
        )
        sections = block.split(">Affected</span>")
        require(len(sections) == 2, "Unclear affected section")
        table, end, _ = sections[1].partition("</ul>")
        require(end and table.count("<ul>") == 1, "Missing affected ranges")
        ranges = re.findall(r"<li>from ([\d.a-z]+) before ([\d.a-z]+)\s*</li>", table)
        require(len(ranges) == table.count("<li"), "Unexpected range syntax")
        prefix = series if series == "1.1.1" else series + "."
        relevant = [(a, b) for a, b in ranges if a.startswith(prefix)]
        require(
            len(relevant) == 1 and ident not in rows,
            "Duplicate or missing advisory range",
        )
        start, stop = relevant[0]
        lo, hi = order(series, start), order(series, stop)
        require(lo < hi, "Invalid range")
        rows[ident] = dict(
            start=start,
            before=stop,
            severity=severity[0].lower(),
            in_range=lo <= value < hi,
        )
    return rows


def vendor_page(pages, series):
    count, checksum = SNAPSHOTS[series]
    raw = bounded(pages / (series + ".html"), 2 << 20)
    require(hashlib.sha256(raw).hexdigest() == checksum, "Unreviewed OpenSSL page")
    return raw.decode("utf-8"), count, checksum


def host_comparison(pages, library, expected):
    """Compare one independently pinned host file, never label it a wheel member."""
    data = bounded(library, 16 << 20)
    digest, markers = release.read_markers(io.BytesIO(data))
    require(digest == expected and len(markers) == 1, "Unexpected host library")
    version = markers[0].split()[1]
    require(version.startswith("3.5."), "Unreviewed host series")
    page, count, checksum = vendor_page(pages, "3.5")
    rows = compare("3.5", version, page, count)
    matches = {key: row for key, row in rows.items() if row["in_range"]}
    return dict(
        scope="HOST_MARKER_ONLY",
        marker=markers[0],
        sha256=digest,
        source="https://openssl-library.org/news/vulnerabilities-3.5/",
        source_sha256=checksum,
        checked=len(rows),
        matches=matches,
    )


def review(directory, pages):
    report = {}
    for series in SNAPSHOTS:
        page, count, checksum = vendor_page(pages, series)
        version = {"3.5": "3.5.0", "1.1.1": "1.1.1w", "4.1": "4.1.1"}[series]
        rows = compare(series, version, page, count)
        report[version] = dict(
            source=f"https://openssl-library.org/news/vulnerabilities-{series}/",
            sha256=checksum,
            advisories=rows,
            matches=Counter(
                row["severity"] for row in rows.values() if row["in_range"]
            ),
            members={},
        )
    for target in TARGETS:
        path = directory / target / "inventory.json"
        inventory = json.loads(bounded(path, 8 << 20))
        allowed = {name: checksum for name, checksum, _ in locked(TARGETS[target])}
        for package, pins in (
            ("yara-python", release.YARA_CRYPTO),
            ("cryptography", release.PYCA_CRYPTO),
        ):
            item = inventory[package]
            require(
                allowed.get(item["wheel"]) == item["sha256"],
                "Wheel outside target lock",
            )
            pin = pins[item["sha256"]]
            if not pin:
                require(
                    package == "yara-python"
                    and target == "candidate-windows-x86_64"
                    and not item["native_notices"],
                    "Missing native evidence",
                )
                continue
            member, checksum, version = pin
            require(
                item["native"][member] == checksum
                and item["native_notices"][member]["marker"]
                == release.CRYPTO_NOTICES[version][0],
                "Changed marker evidence",
            )
            report[version]["members"][target] = dict(
                package=package,
                wheel_sha256=item["sha256"],
                member=member,
                sha256=checksum,
            )
    require(
        sum(len(x["members"]) for x in report.values()) == 7,
        "Missing inventory records",
    )
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("review_directory", type=Path)
    parser.add_argument("vendor_pages", type=Path)
    parser.add_argument(
        "--host-libcrypto",
        nargs=2,
        metavar=("PATH", "SHA256"),
        help="Also compare a separately pinned host OpenSSL 3.5 library marker",
    )
    args = parser.parse_args()
    try:
        result = review(args.review_directory, args.vendor_pages)
        if args.host_libcrypto:
            path, digest = args.host_libcrypto
            result["host_libcrypto"] = host_comparison(
                args.vendor_pages, Path(path), digest
            )
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, RecursionError):
        print(
            "Incomplete comparison: check vendor snapshot, inventory, target locks and optional host library.",
            file=sys.stderr,
        )
        sys.exit(30)
    print(json.dumps(result, indent=2, sort_keys=True))
    sys.exit(20 if any(row["matches"] for row in result.values()) else 0)
