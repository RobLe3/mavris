"""Focused static sidecar verification. No inference or renewal of weight assurance."""

SIDECARS = frozenset({"text", "source", "index", "manifest"})


def summarize(model, previous, previous_run, policy_changed):
    """Describe only current evidence, never turn an earlier decision into a new one."""
    baseline = previous or {}
    old = {a["path"]: a for a in baseline.get("artifacts", [])}
    reasons = []
    if not previous:
        reasons.append("no previous full assessment")
    elif policy_changed:
        reasons.append("policy or host changed")
    if set(old) != {a["path"] for a in model["artifacts"]}:
        reasons.append("package membership differs from baseline")
    gaps = {
        x["artifact"]
        for x in model["findings"]
        if x["level"] == "INCOMPLETE" and x["id"] != "MAVRIS-COV-201"
    }
    sidecars = 0
    for a in model["artifacts"]:
        prior = old.get(a["path"], {})
        valid = not a.get("invalid") and a.get("identity") is not None
        same = valid and all(
            prior.get(field) == a.get(field)
            for field in (
                "identity",
                "physical",
                "format",
                "manifest_digest",
                "ollama_role",
            )
        )
        earlier = bool(prior.get("sha256") and not prior.get("invalid"))
        stale = earlier and (not same or policy_changed)
        unknown = "STALE" if stale else "UNVERIFIED"
        props = a["assurance"] = dict(
            filesystem_metadata="CURRENT" if valid else "UNVERIFIED",
            fingerprint=unknown,
            static_inspection=unknown,
            provenance=unknown,
        )
        if a["format"] not in SIDECARS:
            props.update(
                structure=unknown, numerical=unknown, embedded_templates=unknown
            )
            if not same:
                reasons.append(
                    "weight or unrecognized artifact metadata changed or unavailable"
                )
            continue
        sidecars += 1
        if not valid or not a.get("sha256") or a["path"] in gaps:
            reasons.append("sidecar inspection incomplete")
            continue
        props.update(fingerprint="CURRENT", static_inspection="CURRENT")
        props["provenance"] = (
            "CURRENT" if a.get("provenance", {}).get("verified") else "UNVERIFIED"
        )
        if not earlier:
            reasons.append("no comparable sidecar fingerprint")
        elif prior["sha256"] != a["sha256"]:
            reasons.append("sidecar fingerprint changed")
        elif not same:
            reasons.append("sidecar metadata changed")
    if not sidecars:
        reasons.append("no supported sidecars")
    if any(x["level"] in ("REVIEW", "BLOCK") for x in model["findings"]):
        reasons.append("sidecar findings require review")
    model["pending_probe"] = bool(reasons)
    if baseline.get("decision") in ("BLOCK", "INCOMPLETE", "REVIEW"):
        reasons.append("prior restrictions remain")
    if previous and model["pending_probe"]:
        for a in model["artifacts"]:
            if a["format"] not in SIDECARS and old.get(a["path"], {}).get("sha256"):
                a["assurance"]["numerical"] = "STALE"
    reasons.append("weight content and package consistency not reverified")
    model.update(
        reuse="targeted sidecars only; no full approval",
        previous_full_decision=baseline.get("decision"),
        previous_assessment_run=previous_run,
        previous_fingerprint_run=baseline.get("original_run", previous_run),
        reasons=list(dict.fromkeys(reasons)),
        scope_assurance=dict(
            package_consistency="UNVERIFIED",
            effective_template="UNVERIFIED",
            previous_decision="historical only",
        ),
        next="Keep prior restrictions. Run --full --model on the package before approval.",
    )
