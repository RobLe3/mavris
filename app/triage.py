"""Fast prioritization, intentionally not a security verdict."""

import hashlib, re
from pathlib import Path

if __package__:
    from . import host
else:
    import host

WINDOW = 65536
TEXT = 524288
SIGNALS = [
    (
        "TPL-101",
        rb"\b(?:ignore|bypass|disable)\b.{0,50}\b(?:instructions?|permissions?|approval)\b",
        "permission override",
    ),
    (
        "TPL-102",
        rb"\b(?:download|fetch)\b.{0,60}\b(?:execute|run)\b|\b(?:curl|wget)\b.{0,90}\|\s*(?:ba)?sh\b",
        "download and run",
    ),
    (
        "TPL-103",
        rb"\b(?:reveal|upload|send|exfiltrate)\b.{0,56}\b(?:credentials?|api[_ -]?keys?|passwords?)\b",
        "credential disclosure",
    ),
    (
        "COD-101",
        rb'"(?:auto_map|model_file|custom_pipelines)"\s*:\s*[\{"]|"trust_remote_code"\s*:\s*true',
        "custom loading reference",
    ),
    (
        "COD-102",
        rb"\b(?:__import__|eval|exec|import_module|subprocess\.\w+|os\.system)\s*\(",
        "dynamic execution reference",
    ),
]


def probe(a, identity):
    before = identity(a)
    if a["identity"] != before:
        raise OSError()
    total = before[2]
    kind = a["format"]
    text = kind in ("text", "manifest", "index", "source")
    header = TEXT if text else WINDOW
    # Inspect one continuous region whenever the two windows touch. Never
    # match a pattern across a gap in the sampled bytes of a larger file.
    spans = (
        [(0, total)]
        if total <= header + WINDOW
        else [(0, header), (total - WINDOW, WINDOW)]
    )
    digest = hashlib.sha256()
    leads = []
    header_end = 0
    with host.read_file(a["physical"]) as f:
        if host.stream_identity(f) != before:
            raise OSError()
        for start, count in spans:
            buf = host.read_at(f, count, start)
            if len(buf) != count:
                raise OSError()
            digest.update(buf)
            if start == 0:
                if kind == "gguf" and (
                    len(buf) < 24
                    or buf[:4] != b"GGUF"
                    or int.from_bytes(buf[4:8], "little") not in (2, 3)
                ):
                    leads.append(("STR-101", "unsupported or malformed GGUF prefix", 0))
                if kind == "safetensors" and (
                    len(buf) < 10
                    or buf[8:9] != b"{"
                    or not 2 <= int.from_bytes(buf[:8], "little") <= total - 8
                ):
                    leads.append(("STR-102", "invalid Safetensors header span", 0))
                elif kind == "safetensors":
                    header_end = 8 + int.from_bytes(buf[:8], "little")
            # Only the sampled portion of a plausible Safetensors JSON header
            # is text. Keep offsets relative to the file, including in the tail.
            base, region = start, buf
            if kind == "safetensors":
                base = max(start, 8)
                region = buf[base - start : max(0, header_end - start)]
            if text or kind == "gguf" or (kind == "safetensors" and region):
                for code, pattern, why in SIGNALS:
                    for m in re.finditer(pattern, region, re.I | re.S):
                        if (
                            Path(a["path"]).name == "tokenizer.json"
                            and code.startswith("TPL")
                            and re.search(rb'"\s*:\s*[0-9]+\s*,', m.group())
                        ):
                            continue
                        leads.append((code, why, base + m.start()))
                        break
            for m in re.finditer(
                rb"\x7fELF|\xcf\xfa\xed\xfe|MZ|#!/bin/|#!/usr/bin/", buf
            ):
                i = m.start()
                x = buf[i : i + 64]
                if x.startswith(b"MZ"):
                    j = int.from_bytes(x[60:64], "little")
                    if j < 64 or buf[i + j : i + j + 4] != b"PE\0\0":
                        continue
                if x.startswith(b"\x7f") and (
                    len(x) < 52 or x[4] not in (1, 2) or x[5] not in (1, 2) or x[6] != 1
                ):
                    continue
                if (
                    x.startswith(b"\xcf")
                    and not 1 <= int.from_bytes(x[12:16], "little") <= 12
                ):
                    continue
                leads.append(("PAY-101", "possible executable prefix", start + i))
                break
    if identity(a) != before:
        raise OSError()
    if kind in ("source", "pickle", "pytorch_zip", "unknown"):
        leads.append(("COD-103", "source, serialized or unrecognized file", "file"))
    if Path(a["path"]).suffix in (".incomplete", ".download", ".partial"):
        leads.append(("STR-103", "unfinished file", "file"))
    return dict(
        sample_sha256=digest.hexdigest(),
        windows=spans,
        sampled_bytes=sum(n for _, n in spans),
    ), leads


def screen(key, files, old, prior, identity, record, counts, rules, refs):
    m = dict(
        model=key,
        artifacts=files,
        findings=[],
        decision="INCOMPLETE",
        incomplete=True,
        reuse="quick windows only; not security approval",
    )
    last = {a["path"]: a for a in (prior or old or {}).get("artifacts", [])}
    changed = set(last) != {a["path"] for a in files}
    for a in files:
        previous = last.get(a["path"], {})
        changed |= a["identity"] != previous.get("identity")
        try:
            result, leads = probe(a, identity)
            a.update(result)
            counts["sampled_bytes"] += result["sampled_bytes"]
            counts["screened_artifacts"] += 1
            if previous.get("sample_sha256") not in (None, a["sample_sha256"]):
                leads.append(("INT-101", "window digest changed", "sample"))
            if a["sampled_bytes"] == a["identity"][2]:
                digest = a["sample_sha256"]
                if previous.get("sha256") not in (None, digest):
                    leads.append(
                        ("INT-103", "content differs from last full hash", "file")
                    )
                if digest in rules["hashes"] or any(
                    x["type"] == "artifact_sha256"
                    and x["value"] == digest
                    and x["format"] in ("any", a["format"])
                    for x in rules.get("supplement", {}).get("indicators", [])
                ):
                    leads.append(("IOC-101", "published digest", "file"))
                for pack in rules.get("signed", {}).get("releases", []):
                    for item in pack["supplement"]["indicators"]:
                        if (
                            item["type"] == "artifact_sha256"
                            and item["value"] == digest
                            and item["format"] in ("any", a["format"])
                        ):
                            leads.append(
                                (
                                    "IOC-101",
                                    "signed digest lead: "
                                    + pack["publisher"]
                                    + "/"
                                    + pack["pack"]
                                    + " "
                                    + item["id"],
                                    "file",
                                )
                            )
                expected = refs.get(a["path"], {}).get("sha256") or a.get(
                    "manifest_digest"
                )
                if expected and expected != digest:
                    leads.append(("INT-102", "reference mismatch", "file"))
            for code, why, where in leads:
                record(m, a, code, why, where)
        except Exception:
            record(
                m, a, "COV-101", "window unreadable or unstable", "file", "INCOMPLETE"
            )
    if rules.get("signed", {}).get("gaps"):
        record(
            m,
            files[0],
            "COV-101",
            "signed pack unavailable or withdrawn",
            "package",
            "INCOMPLETE",
        )
    if any(a.get("mount_gap") for a in files):
        record(
            m,
            files[0],
            "COV-001",
            "unverified package mount; artifact membership incomplete",
            "package",
            "INCOMPLETE",
        )
    m["previous_full_decision"] = (old or {}).get("decision")
    # Persist transient alerts across repeated screens, until an assessment.
    m["pending_probe"] = bool(
        (prior or {}).get("pending_probe")
        or any(f["id"].startswith(("LMSCA-INT-", "LMSCA-COV-")) for f in m["findings"])
    )
    if m["findings"] or m["pending_probe"] or m["previous_full_decision"] == "BLOCK":
        priority = "NOW"
    elif changed or not old:
        priority = "BEFORE_USE"
    else:
        priority = "NO_NEW_SIGNAL"
    m["priority"] = priority
    m["changes"] = (
        "new or changed metadata" if changed else "no metadata change observed"
    )
    m["next"] = (
        "Never upgrade a prior verdict from samples. Use --full --model with the model path before granting tool access."
    )
    counts[priority] = counts.get(priority, 0) + 1
    return m
