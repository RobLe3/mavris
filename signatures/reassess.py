"""Private, read-only reassessment of signed JSON pack changes. No artifact reads."""

import json
import re
import tomllib

if __package__:
    from . import registry
    from .indicators import DIGEST, FORMAT, NAME, TYPES, matches, require
    from .targeted import SIDECARS
else:
    import registry
    from indicators import DIGEST, FORMAT, NAME, TYPES, matches, require
    from targeted import SIDECARS


def declarations(configs):
    """Only supplied config bytes whose SHA-256 matches a run can provide context."""
    result = {}
    for index, raw in enumerate(configs):
        require(
            type(raw) is bytes and len(raw) <= 1 << 20 and index < 32,
            "configuration evidence budget",
        )
        data = tomllib.loads(raw.decode("utf8")).get("runtime_versions", {})
        require(
            type(data) is dict
            and len(data) <= 64
            and all(
                isinstance(v, str) and re.fullmatch(NAME, k) and re.fullmatch(NAME, v)
                for k, v in data.items()
            ),
            "invalid declared runtimes",
        )
        result[registry.sha(raw)] = data
    return result


def delta(before, after):
    """Compare actual effective snapshots, including any intervening withdrawals."""

    def indexed(snapshot):
        items = {}
        for release in snapshot["releases"]:
            scope = release["publisher"], release["pack"]
            require(
                scope not in items and release["status"] == "ACTIVE", "invalid snapshot"
            )
            items[scope] = release
        return items

    old, new = indexed(before), indexed(after)
    for scope in sorted(old.keys() | new.keys()):
        left, right = old.get(scope, {}), new.get(scope, {})
        a, b = [r.get("supplement", {}).get("indicators", []) for r in (left, right)]
        diff = registry.changes(a, b)
        if not diff["types"]:
            continue
        for action, rules, ids, release in (
            ("withdraw", a, diff["removed"] + diff["changed"], left),
            ("evaluate", b, diff["added"] + diff["changed"], right),
        ):
            selected = set(ids)
            if selected:
                yield (
                    dict(
                        publisher=scope[0],
                        pack=scope[1],
                        action=action,
                        version=release["version"],
                        manifest=release["manifest_sha256"],
                    ),
                    [rule for rule in rules if rule["id"] in selected],
                )


def evidence(a, runtimes):
    """Only use complete recorded bytes. Ignore expected or upstream digests."""
    fmt = a.get("format")
    if not isinstance(fmt, str):
        fmt = "unknown"
    usable = {"format": fmt, "templates": {}, "checks": {"trailing_regions": []}}
    available = set()
    if a.get("invalid"):
        return usable, {}, {}, available

    def digest(value):
        return isinstance(value, str) and re.fullmatch(DIGEST, value)

    size = a.get("bytes")
    ident = a.get("identity")
    if (
        type(size) is int
        and size >= 0
        and isinstance(ident, list)
        and len(ident) >= 3
        and type(ident[2]) is int
        and ident[2] == size
        and digest(a.get("sha256"))
    ):
        usable["sha256"] = a["sha256"]
        available.add("artifact_sha256")
        templates = a.get("templates", {})
        if isinstance(templates, dict):
            for key, value in templates.items():
                if digest(value):
                    usable["templates"][key] = value
                    available.add("template_sha256")
        checks = a.get("checks", {})
        regions = checks.get("trailing_regions") if isinstance(checks, dict) else None
        if isinstance(regions, list) and fmt in ("gguf", "safetensors"):
            for r in regions:
                if not isinstance(r, dict):
                    continue
                off, length = r.get("offset"), r.get("length")
                if (
                    type(off) is int
                    and type(length) is int
                    and off >= 0
                    and 0 < length <= 64 << 20
                    and off + length == size
                    and digest(r.get("sha256"))
                ):
                    usable["checks"]["trailing_regions"].append(r)
                    available.add("payload_sha256")
    ref = {}
    for key in ("provenance", "cache_claim"):
        entry = a.get(key)
        if not isinstance(entry, dict):
            continue
        repo, rev = entry.get("repository"), entry.get("revision")
        if not isinstance(repo, str) or not re.fullmatch(TYPES["repository"][1], repo):
            continue
        available.update(("publisher", "repository"))
        if isinstance(rev, str) and re.fullmatch(
            TYPES["revision"][1], repo + "@" + rev
        ):
            available.add("revision")
        else:
            rev = None
        if key == "provenance":
            ref = dict(repo=repo, revision=rev)
        else:
            usable["cache_claim"] = dict(repository=repo, revision=rev)
    return usable, ref, runtimes, available


def compare(record, rules, runtimes):
    artifact, ref, versions, available = evidence(record, runtimes)
    fmt = artifact["format"]
    known = isinstance(fmt, str) and fmt in FORMAT and fmt not in ("any", "unknown")
    observed = {
        rule["id"]: where
        for _, rule, where, _ in matches(
            artifact, ref, versions, {"supplement": {"indicators": rules}}
        )
    }
    for rule in rules:
        kind, code = rule["type"], rule["id"]
        scoped = rule["format"] != "any"
        if scoped and known and fmt != rule["format"]:
            continue
        enough = (
            rule["value"].split("@")[0] in versions
            if kind == "runtime"
            else kind in available
        )
        if kind == "revision":
            # A different repository's commit cannot resolve a missing one.
            wanted = rule["value"].split("@")[0]
            claim = artifact.get("cache_claim", {})
            enough = any(
                repo == wanted and rev
                for repo, rev in (
                    (ref.get("repo"), ref.get("revision")),
                    (claim.get("repository"), claim.get("revision")),
                )
            )
        if scoped and not known:
            enough = False
        hit = observed.get(code) if enough else None
        state = (
            "HISTORICAL_MATCH"
            if hit is not None
            else "NO_MATCH_IN_RECORDED_EVIDENCE"
            if enough
            else "INSUFFICIENT_EVIDENCE"
        )
        depth = None
        if not enough or hit is not None:
            if scoped and not known:
                depth = "FULL"
            elif kind == "runtime":
                depth = "CONFIRM_RUNTIME"
            elif kind in ("revision", "publisher", "repository"):
                depth = "PROVENANCE_REVIEW"
            elif fmt in SIDECARS:
                depth = "TARGETED"
            else:
                depth = "FULL"
        yield dict(rule=code, property=kind, status=state, location=hit, recheck=depth)


def reassess(db, before, after, configs=()):
    """Yield a local impact stream. Caller supplies trusted snapshots and SQLite."""
    changes = list(delta(before, after))
    runtime = declarations(configs)
    # No historical JSON digest establishes whether a new literal rule hit.
    for source, other, action in (
        (before, after, "withdraw"),
        (after, before, "evaluate"),
    ):
        retained = {r["manifest_sha256"] for r in other.get("yara", [])}
        for rule in source.get("yara", []):
            if rule["manifest_sha256"] not in retained:
                yield dict(
                    status="INSUFFICIENT_EVIDENCE",
                    property="yara",
                    action=action,
                    publisher=rule["publisher"],
                    pack=rule["pack"],
                    version=rule["version"],
                    manifest=rule["manifest_sha256"],
                    region=rule["region"],
                    rule=rule["rule"],
                    recheck="TARGETED"
                    if action == "evaluate"
                    else "RECONCILE_PRIOR_FINDINGS",
                    verification="CURRENT_VERIFICATION_REQUIRED",
                )
    for gap in after["gaps"]:
        yield dict(status="INSUFFICIENT_EVIDENCE", gap=gap)
    if not changes:
        return
    seen = False
    for run, started, policy, model, result in db.execute("""
        SELECT r.id,r.started,json_extract(r.context,'$.policy'),a.model,a.result
        FROM runs r JOIN audits a ON r.id=a.run
        WHERE r.status='finished' AND r.mode IN ('full','incremental')
        ORDER BY r.id,a.model"""):
        package = json.loads(result)
        if package.get("original_run") or str(package.get("reuse", "")).startswith(
            "metadata"
        ):
            continue  # Do not date old observations to a later cache hit.
        for index, a in enumerate(package["artifacts"]):
            seen = True
            for source, rules in changes:
                for impact in compare(a, rules, runtime.get(policy, {})):
                    if source["action"] == "withdraw":
                        impact["recheck"] = "RECONCILE_PRIOR_FINDINGS"
                    yield dict(
                        **source,
                        **impact,
                        run=run,
                        started=started,
                        model=model,
                        artifact_index=index,
                        verification="CURRENT_VERIFICATION_REQUIRED"
                        if impact["recheck"]
                        else None,
                    )
    if not seen:
        yield dict(status="INSUFFICIENT_EVIDENCE", gap="no historical artifacts")


def incremental(old, selected, runtimes):
    """Check new JSON predicates against retained evidence, not current bytes.

    Caller must independently check policy, file identities and cache eligibility.
    Only a complete non-match can preserve (never improve) the previous verdict.
    """
    prior = old.get("signed_packs", {})
    if prior.get("gaps") or selected["gaps"]:
        return dict(status="COVERAGE_GAP")
    if prior.get("yara", []) != selected.get("yara", []):
        return dict(status="MEMBER_CHECK_REQUIRED")
    before = {r["manifest_sha256"] for r in prior.get("releases", [])}
    after = {r["manifest_sha256"] for r in selected["releases"]}
    if any(
        f.get("signature", {}).get("manifest_sha256") in before - after
        for f in old["findings"]
    ):
        return dict(status="PRIOR_FINDING_REQUIRES_VERIFICATION")
    counts = {}
    changed = []
    for release in selected["releases"]:
        digest = release["manifest_sha256"]
        if digest in before:
            continue
        changed.append(digest)
        rules = release["supplement"]["indicators"]
        for artifact in old["artifacts"]:
            for row in compare(artifact, rules, runtimes):
                if row["status"] != "NO_MATCH_IN_RECORDED_EVIDENCE":
                    return dict(row, manifest=digest, artifact=artifact["path"])
                kind = row["property"]
                counts[kind] = counts.get(kind, 0) + 1
    if not counts:
        return dict(status="NO_COMPARABLE_PREDICATES")
    return dict(
        status="NO_MATCH_IN_RECORDED_EVIDENCE",
        comparisons=counts,
        manifests=changed,
        retired=sorted(before - after),
    )
