"""Show mandatory criteria closed in the MAVRIS acceptance ledger."""

import argparse
from datetime import datetime
from pathlib import Path
import re
import time

LEDGER = (
    Path(__file__).resolve().parents[1] / "docs/qualification/definition-of-done.md"
)
LABELS = dict(
    A="macOS baseline",
    B="Platform independence",
    C="Distribution & installation",
    D="Comparative benchmarking",
    E="Public release readiness",
    S="Signature packs",
)
STATES = {"SATISFIED", "IN_PROGRESS", "NOT_STARTED", "BLOCKED", "NOT_APPLICABLE"}


def progress(done, total):
    if not total:
        return "N/A"
    # Round independently from the verified counts, including half cells.
    filled = (20 * done + total) // (2 * total)
    percent = (200 * done + total) // (2 * total)
    return "🟩" * filled + "⬜" * (10 - filled) + f" {percent}%"


def dashboard():
    groups = {key: {} for key in LABELS}
    for line in LEDGER.read_text(encoding="utf-8").splitlines():
        if not re.match(r"^\|\s*[A-Z]\d", line):
            continue
        row = [cell.strip() for cell in line.strip("|").split("|")]
        key = row[0]
        if (
            len(row) != 5
            or not re.fullmatch("[A-Z][0-9]{2}", key)
            or key[0] not in groups
            or key in groups[key[0]]
            or row[3] not in STATES
            or (row[3] == "NOT_APPLICABLE" and not row[4])
        ):
            raise ValueError(f"Check ledger row {key}")
        groups[key[0]][key] = row[3]
    metadata = (LEDGER.parents[2] / "pyproject.toml").read_text(encoding="utf-8")
    (version,) = re.findall(r'^version = "([a-zA-Z0-9.+-]+)"$', metadata, re.M)
    lines = [
        datetime.now().astimezone().strftime("%H:%M %Z") + " · " + version,
        "",
        "| Definition of Done | Progress | Verified |",
        "|---|---|---:|",
    ]
    verified = applicable = 0
    for key, rows in groups.items():
        if not rows or set(rows) != {f"{key}{n:02}" for n in range(1, len(rows) + 1)}:
            raise ValueError(f"Missing criteria in milestone {key}")
        states = list(rows.values())
        done = states.count("SATISFIED")
        total = len(rows) - states.count("NOT_APPLICABLE")
        bar = progress(done, total)
        if key == "S":
            lines.extend(
                [
                    "",
                    f"Overall · A–E: {progress(verified, applicable)} ({verified}/{applicable})",
                    "",
                    f"Successor · {LABELS[key]}: {bar} ({done}/{total})",
                ]
            )
        else:
            verified += done
            applicable += total
            lines.append(f"| {key} · {LABELS[key]} | {bar} | {done}/{total} |")
    lines.extend(
        [
            "",
            "Percentages measure satisfied acceptance criteria, not estimated engineering effort.",
        ]
    )
    print("\n".join(lines), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--watch", action="store_true", help="Refresh every ten minutes until Ctrl-C"
    )
    args = parser.parse_args()
    try:
        deadline = time.monotonic()
        dashboard()
        while args.watch:
            deadline += 600
            time.sleep(max(0, deadline - time.monotonic()))
            # After a long suspension show one update, not every missed tick.
            now = time.monotonic()
            if now - deadline >= 600:
                deadline = now
            dashboard()
    except KeyboardInterrupt:
        pass
