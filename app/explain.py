"""Explain recorded package evidence. Never resolve a model-supplied path or assign a verdict."""

from pathlib import Path


def component_evidence(items, groups, mode, historical):
    """Count recorded properties, not approvals. Never infer lineage from a name."""
    from collections import Counter

    if __package__:
        from .targeted import SIDECARS
    else:
        from targeted import SIDECARS

    components = {}
    numerical = Counter()
    for a in items:
        sidecar = a["format"] in SIDECARS
        role = (
            "source"
            if a["format"] == "source"
            else "configuration and other sidecars"
            if sidecar
            else "vocabulary or metadata"
            if a.get("checks", {}).get("GGUF_role")
            in ("VOCABULARY_ONLY", "METADATA_ONLY")
            else "unclassified files"
            if a["format"] == "unknown"
            else "model files"
        )
        counts = components.setdefault(role, Counter())
        codes = groups.get(a["path"], set())
        if a.get("invalid"):
            status = "INVALIDATED"
        elif not sidecar and mode == "targeted":
            status = "OUT_OF_SCOPE"
        elif not a.get("sha256"):
            status = "NOT_HASHED"
        elif "LMSCA-PRV-002" in codes:
            status = "CONFLICTING_REFERENCES"
        elif "LMSCA-INT-001" in codes:
            status = "MISMATCH"
        elif a.get("provenance", {}).get("verified"):
            status = "MATCH"
        else:
            status = "UNVERIFIED"
        counts[status] += 1
        if role == "model files" and status not in {
            "INVALIDATED",
            "OUT_OF_SCOPE",
            "NOT_HASHED",
        }:
            numerical[a.get("numeric", {}).get("mode", "NOT_PERFORMED")] += 1
    return dict(
        basis="HISTORICAL_OR_MIXED"
        if historical
        else "SIDECARS_ONLY"
        if mode == "targeted"
        else "CURRENT_ATTEMPT",
        references=components,
        numerical_modes=numerical,
        behavior="NOT_ASSESSED",
        base_model_equivalence="NOT_ESTABLISHED",
    )


def describe(model, mode, previous=None):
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
                source_markers=a.get("checks", {}).get("source_markers", []),
                process_or_dynamic_marker="LMSCA-COD-004" in groups.get(name, set()),
                reference_match=bool(
                    "LMSCA-PRV-002" not in groups.get(name, set())
                    and not a.get("invalid")
                    and a.get("provenance", {}).get("verified")
                ),
            )
        )
    evidence = component_evidence(items, groups, mode, bool(model.get("original_run")))
    trusted = sum(counts["MATCH"] for counts in evidence["references"].values())
    prior = {}
    if mode == "targeted" and previous:
        for finding in previous["findings"]:
            if finding["level"] in ("BLOCK", "REVIEW", "INCOMPLETE"):
                prior.setdefault(finding["level"], set()).add(finding["id"])
    prior = {level: sorted(ids) for level, ids in prior.items()}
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
        if prior:
            lines.append(
                f"Historical findings from run {model['previous_assessment_run']} (not current observations):"
            )
            for level in ("BLOCK", "INCOMPLETE", "REVIEW"):
                if level in prior:
                    lines.append(
                        level
                        + ": "
                        + ", ".join(prior[level][:8])
                        + (" (more in report)" if len(prior[level]) > 8 else "")
                    )
    if "LMSCA-PRV-002" in codes:
        lines.append(
            "Trusted sources disagree. Resolve the exact release and digest before relying on any matching reference."
        )
    if codes & {"LMSCA-PAY-001", "LMSCA-PAY-002", "LMSCA-PAY-003", "LMSCA-STR-002"}:
        lines.append(
            "Review reported regions or scanner alerts against the distributed file. Unexpected bytes or a header alone do not prove malware."
        )
    if "LMSCA-PAY-004" in codes:
        lines.append("Do not extract this archive. Review the flagged path or link.")
    if "LMSCA-COD-005" in codes:
        lines.append(
            "Do not deserialize untrusted objects. Check for an independently verified non-pickle release."
        )
    if any(code.startswith("LMSCA-WGT-") for code in codes):
        lines.append(
            "A numerical or quantization alert is not proof of manipulation. Compare only with the same representation and revision."
        )
    if "MAVRIS-IOC-201" in codes:
        lines.append(
            "A signed pattern matched a sidecar. Inspect the rule and matched context; this alone does not establish malicious behavior."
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
            if r["source_markers"]:
                details = "; ".join(
                    f"{m['kind']} at line {m['line']} ({m['syntax']})"
                    for m in r["source_markers"][:3]
                )
                if len(r["source_markers"]) > 3:
                    details += "; more in findings"
                lines.append(
                    Path(r["path"]).name
                    + ": "
                    + details
                    + ". This does not establish execution."
                )
            elif r["process_or_dynamic_marker"]:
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
    if any(f["explanation"] == "duplicate template name" for f in findings):
        lines.append(
            "The local package assigns one template name more than once. Compare the configuration with a trusted copy before use."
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
    for role, counts in sorted(evidence["references"].items()):
        lines.append(
            "Reference evidence for "
            + role
            + ": "
            + ", ".join(f"{key} {count}" for key, count in sorted(counts.items()))
        )
    if evidence["numerical_modes"]:
        lines.append(
            "Recorded numerical scope by model file: "
            + ", ".join(
                f"{key} {count}"
                for key, count in sorted(evidence["numerical_modes"].items())
            )
        )
    if "model files" in evidence["references"]:
        lines.append(
            "Verify the exact distributed variant, not a different base or quantization. Byte matches cannot establish base-model equivalence, refusal behavior or safe tool use."
        )
    lines.append(history)
    return dict(
        lines=lines,
        component_evidence=evidence,
        historical_finding_ids=prior,
        source_roles=rows,
        unresolved=missing,
        reference_matches=trusted,
        execution_chain_recorded=linked,
        scope=mode,
    )
