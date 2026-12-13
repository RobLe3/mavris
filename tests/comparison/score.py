"""Normalize the frozen D panel. Emit only known labels and numeric counters."""

from collections import Counter
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run import CONDITIONS, F, PIN, combine, require

LABELS = "TP FP TN FN U I F".split()


def score(case, row):
    state = row["state"]
    if state == "hit":
        return "TP" if case["positive"] else "FP"
    if state == "negative":
        require(not row["gap"])
        return "FN" if case["positive"] else "TN"
    return {"unsupported": "U", "inconclusive": "I", "failed": "F"}[state]


def process(stream):
    header, *rows = map(json.loads, stream)
    require(header["manifest"] == PIN == F.sha(F.manifest().encode()))
    require(
        header["versions"]["gguf-radar"] == "0.2.0"
        and header["versions"]["modelaudit"] == "0.3.0"
    )
    cases = list(F.cases())
    require(len(rows) == 8 * len(cases))
    data = {}
    for repeat in (False, True):
        for i, (case, files) in enumerate(cases):
            j = i % 4
            order = CONDITIONS[j:] + CONDITIONS[:j]
            name = case["case"]
            for tool in order[::-1] if repeat else order:
                row = rows[len(data)]
                require(
                    row["case"] == name
                    and row["condition"] == tool
                    and row["repeat"] is repeat
                )
                require(row["input_bytes"] == sum(map(len, files.values())))
                if tool == "Union" and row["state"] != "failed":
                    members = row["members"]
                    require(set(members) == set(CONDITIONS[:2]))
                    result = combine(members)
                    require(all(row[k] == v for k, v in result.items()))
                    for t, m in members.items():
                        require(
                            (m["state"] == "unsupported")
                            == (t not in case["applicable"])
                        )
                        score(case, m)
                elif tool != "Union":
                    require(
                        (row["state"] == "unsupported")
                        == (tool not in case["applicable"])
                    )
                if tool == "MAVRIS" and row["state"] != "failed":
                    require(
                        {"PASS": 0, "REVIEW": 10, "BLOCK": 20, "INCOMPLETE": 30}[
                            row["decision"]
                        ]
                        == row["exit"]
                    )
                    require(row["decision"] != "PASS" or not row["gap"])
                require((row["elapsed_us"] is None) == (row["state"] == "unsupported"))
                for item in [row, *row.get("members", {}).values()]:
                    for key in (
                        "peak_kib",
                        "elapsed_us",
                        "reported_bytes",
                        "ast_bytes",
                        "fingerprint_bytes",
                    ):
                        value = item.get(key)
                        require(value is None or (type(value) is int and value >= 0))
                row["label"] = score(case, row)
                data[repeat, name, tool] = row
    return data


def render(data):
    for repeat in (False, True):
        print("### Repeat" if repeat else "### First pass")
        print(
            "\nCase | Package B | Radar | ModelAudit | Union | MAVRIS | Decision\n---|---:|---|---|---|---|---"
        )
        for c, _ in F.cases():
            name = c["case"]
            rows = [data[repeat, name, t] for t in CONDITIONS]
            m = rows[-1]
            print(
                name,
                m["input_bytes"],
                *(
                    r["label"] + ("*" if r.get("gap") and r["state"] == "hit" else "")
                    for r in rows
                ),
                m["decision"] if m["state"] != "failed" else "—",
                sep=" | ",
            )
        print(
            "\nCondition | TP | FP | TN | FN | U | I | F | Scored / 12 | Elapsed ms | Reported B | AST B | Hashed B | Peak KiB\n---"
            + "|---:" * 13
        )
        for t in CONDITIONS:
            rows = [data[repeat, c["case"], t] for c, _ in F.cases()]
            counts = Counter(r["label"] for r in rows)
            active = [r for r in rows if r["label"] != "U"]
            parts = [m for r in active for m in r.get("members", {t: r}).values()]

            def total(k):
                nums = [m[k] for m in parts if k in m]
                return sum(nums) if nums else "—"

            print(
                t,
                *(counts[label] for label in LABELS),
                sum(counts[label] for label in LABELS[:4]),
                round(sum(r["elapsed_us"] for r in active) / 1000, 1),
                total("reported_bytes"),
                total("ast_bytes"),
                total("fingerprint_bytes"),
                max((r.get("peak_kib") or 0 for r in active), default=0) or "—",
                sep=" | ",
            )
        print()


if __name__ == "__main__":
    render(process(sys.stdin))
