"""Explain recorded package evidence. Never resolve a model-supplied path or assign a verdict."""

from pathlib import Path


def describe(model, mode):
    items = model["artifacts"]
    findings = model["findings"]
    codes = {f["id"] for f in findings}
    sources = {a["path"]: a for a in items if a["format"] == "source"}
    groups = {}
    for f in findings:
        groups.setdefault(f["artifact"], set()).add(f["id"])
    direct = {}
    indirect = {}
    missing = []
    for a in items:
        if a.get("invalid"):
            continue
        for ref in a.get("checks", {}).get("loader_links", []):
            target = (
                str(Path(a["path"]).parent / ref["member"]) if ref["member"] else None
            )
            evidence = dict(
                config=a["path"], location=ref["location"], member=ref["member"]
            )
            if target in sources:
                direct.setdefault(target, []).append(evidence)
            else:
                missing.append(evidence)
    # Only literal same-directory relative imports, never a path lookup.
    for name in direct:
        if sources[name].get("invalid"):
            continue
        for member in sources[name].get("checks", {}).get("relative_imports", []):
            target = str(Path(name).parent / member)
            if target in sources:
                indirect.setdefault(target, []).append(name)
            else:
                missing.append(
                    dict(config=name, location="relative import", member=member)
                )
    rows = []
    for name, a in sources.items():
        status = (
            "DIRECT_MAPPING"
            if name in direct
            else "RELATIVE_IMPORT_MARKER"
            if name in indirect
            else "NO_LINK_OBSERVED"
        )
        if not a.get("sha256") or a.get("invalid"):
            status = "UNVERIFIED_SOURCE"
        rows.append(
            dict(
                path=name,
                role=status,
                declared_by=direct.get(name, []),
                imported_by=indirect.get(name, []),
                process_or_dynamic_marker="LMSCA-COD-004" in groups.get(name, set()),
                reference_match=bool(
                    not a.get("invalid") and a.get("provenance", {}).get("verified")
                ),
            )
        )
    trusted = sum(
        bool(not a.get("invalid") and a.get("provenance", {}).get("verified"))
        for a in items
    )
    traces = [a["incident"] for a in items if a.get("incident")]
    linked = any(t.get("execution_linked") for t in traces)
    history = (
        "An execution chain was correlated. Check authorization and attribution separately."
        if linked
        else "No execution chain established in the inspected records; missing logs cannot exclude execution."
        if any(t.get("checked_logs") for t in traces)
        else "Execution history unknown. Static findings do not show what ran."
    )
    lines = []
    if model["decision"] == "BLOCK" or model.get("previous_full_decision") == "BLOCK":
        lines.append("Do not load. Resolve the blocking evidence before use.")
    elif model["decision"] != "PASS":
        lines.append(
            "Withhold tool and shell access until unresolved findings and required checks are reviewed."
        )
    else:
        lines.append(
            "Checks passed only within the recorded scope. Behavior and trained backdoors are not assessed."
        )
    if model.get("original_run"):
        lines.append(
            "Earlier evidence retained; weights have not been freshly authenticated."
        )
    if codes & {"LMSCA-INT-001", "LMSCA-INT-002"}:
        lines.append(
            "Digest mismatch. Check the revision and exact distributed artifact; a mismatch does not establish intent."
        )
    if any(
        f["id"].startswith("LMSCA-IOC-") and f["level"] == "BLOCK" for f in findings
    ):
        lines.append(
            "Blocking indicator match. Confirm its source and investigate any prior use before loading."
        )
    if any(f["id"].startswith("LMSCA-TPL-") for f in findings):
        lines.append(
            "Template alert. Compare the effective instructions with a reviewed revision before enabling tools."
        )
    if mode == "targeted":
        lines.append(
            "Sidecars only. Weights and package completeness were not reverified."
        )
    if "LMSCA-COD-001" in codes or rows:
        lines.append(
            "Keep custom loading disabled. Compare referenced files with a reviewed immutable upstream revision."
        )
        for role, label in (
            ("DIRECT_MAPPING", "Mapped by configuration"),
            ("RELATIVE_IMPORT_MARKER", "Relative import marker in mapped code"),
            ("NO_LINK_OBSERVED", "No direct or one-hop link seen"),
            ("UNVERIFIED_SOURCE", "Source not verified"),
        ):
            names = [Path(r["path"]).name for r in rows if r["role"] == role]
            if names:
                lines.append(
                    label
                    + ": "
                    + ", ".join(names[:8])
                    + (" (more in report)" if len(names) > 8 else "")
                )
        if missing:
            lines.append(
                "Some references could not be linked to inspected local source. Review unresolved mappings."
            )
        for r in rows:
            if r["process_or_dynamic_marker"]:
                lines.append(
                    "Process or dynamic-code marker in "
                    + Path(r["path"]).name
                    + "; a static reference is not execution."
                )
        lines.append(
            "Mappings may be optional. Static links miss indirect or dynamic loading; no link is not clearance."
        )
    if any(f["explanation"] == "missing indexed shard" for f in findings):
        lines.append(
            "A required shard was not resolved. Verify the index and complete file set before loading."
        )
    if any("template override" in f["explanation"] for f in findings):
        lines.append("Confirm the effective runtime template before enabling tools.")
    if any(
        "packed layout" in f["explanation"] or "numerical tensor" in f["explanation"]
        for f in findings
    ):
        lines.append(
            "Numerical or packing checks are incomplete. This alone does not demonstrate tampering."
        )
    lines.append(
        f"Recorded reference matches: {trusted}/{len(items)} artifacts. Local hashes alone do not authenticate files."
    )
    lines.append(history)
    return dict(
        lines=lines,
        source_roles=rows,
        unresolved=missing,
        reference_matches=trusted,
        execution_chain_recorded=linked,
        scope=mode,
    )
