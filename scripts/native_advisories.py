"""Offline release review of OpenSSL markers, not runtime vulnerability detection."""

import argparse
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
    "3.5": (74, "13321dbbfcc1e52b3ae805a2925d66c7ab8bef051d686eb5e6f42e3a2433439e"),
    "4.1": (16, "2d4a154ab6c976c18cb8047d2c4d40669d33ad03a5e86482933cf55b73a682c2"),
    "1.1.1": (66, "65c9f51761174adfe4e526928d233507dd7346ee101bb5158b856705c958ec35"),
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


def review(directory, pages):
    report = {}
    for series, (count, checksum) in SNAPSHOTS.items():
        page = pages / (series + ".html")
        raw = bounded(page, 2 << 20)
        require(
            hashlib.sha256(raw).hexdigest() == checksum,
            "Unreviewed OpenSSL page",
        )
        version = {"3.5": "3.5.0", "1.1.1": "1.1.1w", "4.1": "4.1.1"}[series]
        rows = compare(series, version, raw.decode("utf-8"), count)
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
    args = parser.parse_args()
    try:
        result = review(args.review_directory, args.vendor_pages)
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, RecursionError):
        print(
            "Incomplete comparison: check vendor snapshot, inventory and target locks.",
            file=sys.stderr,
        )
        sys.exit(30)
    print(json.dumps(result, indent=2, sort_keys=True))
    sys.exit(20 if any(row["matches"] for row in result.values()) else 0)
