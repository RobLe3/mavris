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
    B="Portable application",
    C="Distribution",
    D="Benchmark",
    E="Release readiness",
    S="Signature packs",
)
STATES = {"SATISFIED", "IN_PROGRESS", "NOT_STARTED", "BLOCKED", "NOT_APPLICABLE"}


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
    lines = [datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z") + " · MAVRIS"]
    for key, rows in groups.items():
        if not rows or set(rows) != {f"{key}{n:02}" for n in range(1, len(rows) + 1)}:
            raise ValueError(f"Missing criteria in milestone {key}")
        states = list(rows.values())
        done = states.count("SATISFIED")
        total = len(rows) - states.count("NOT_APPLICABLE")
        pct = f"{100 * done / total:.0f}%" if total else "N/A"
        if key == "S":
            lines.append("Successor · separate from A–E")
        lines.append(f"{key}  {LABELS[key]:21} {pct:>4}  {done}/{total}")
    print("\n".join(lines), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--watch", action="store_true", help="Refresh every ten minutes until Ctrl-C"
    )
    args = parser.parse_args()
    try:
        dashboard()
        while args.watch:
            time.sleep(600)
            dashboard()
    except KeyboardInterrupt:
        pass
