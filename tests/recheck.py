"""Local verification of a historical report. Output aggregates only.
Run under the worker's sandbox. Not a replacement for rehashing a package.
"""

import json, sys, os, struct, collections
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
import audit as A, worker as W
from discovery import small


def replay(m):
    # no weight reads here, just bounded JSON header/metadata cross-check
    files = m["artifacts"]
    key = m["model"]
    for a in list(files):
        if a["format"] != "index":
            continue
        w = json.loads(small(Path(a["physical"]), 2 << 20), object_pairs_hook=W.pairs)[
            "weight_map"
        ]
        assert all(
            isinstance(rel, str)
            and not any(part in ("", ".", "..") for part in rel.split("/"))
            and not any(c in rel for c in ("\x00", ":", "\\"))
            for rel in w.values()
        )
        a["index"] = w
        for rel in set(w.values()):
            p = Path(a["path"]).parent / rel
            if str(p) not in {x["path"] for x in files}:
                if p.resolve() != p or not p.is_file():
                    raise ValueError("unavailable nested file")
                extra = dict(path=str(p), physical=str(p), format="safetensors")
                extra["identity"] = A.identity(extra)
                files.append(extra)
    for a in files:
        p = Path(a["physical"])
        if A.identity(a) != a["identity"]:
            raise ValueError("changed file")
        if a["format"] == "safetensors":
            n = int.from_bytes(small(p, 8), "little")
            if n > 16 << 20:
                raise ValueError("header budget")
            d = json.loads(small(p, 8 + n)[8:], object_pairs_hook=W.pairs)
            a["tensors"] = {
                k: [x["dtype"], x["shape"]] for k, x in d.items() if k != "__metadata__"
            }
        elif Path(a["path"]).name == "config.json":
            W.out = dict(metadata={}, issues=[], templates={}, checks={})
            W.inspect_data(json.loads(small(p, 16 << 20), object_pairs_hook=W.pairs))
            a["metadata"] = W.out["metadata"]
        if A.identity(a) != a["identity"]:
            raise ValueError("unstable file")
    m["findings"] = []
    A.package(m)
    return collections.Counter(f["id"] for f in m["findings"])


if __name__ == "__main__":
    report = json.loads(Path(sys.argv[1]).read_text())
    for m in report["models"]:
        if any(
            f["explanation"] == "invalid shard index" or f["id"] == "LMSCA-WGT-005"
            for f in m["findings"]
        ):
            try:
                print(
                    "package checks",
                    dict(replay(m)),
                    "affine pairs",
                    m["metadata"].get("affine_pairs_checked"),
                )
            except Exception as e:
                print("incomplete", type(e).__name__)
