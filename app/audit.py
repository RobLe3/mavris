import argparse, datetime, hashlib, html, http.client, json, os, re, sqlite3, sys, tempfile, time, tomllib
from pathlib import Path
from importlib.metadata import version

MODULE = Path(__file__).resolve().parent
if __package__:
    from . import host, indicators, incidents, isolation, targeted, explain
    from .discovery import discover, regular
    from .host import runtime_logs, state_dir
    from .triage import screen
else:
    sys.path.insert(0, str(MODULE))
    import host, indicators, incidents, isolation, targeted, explain
    from discovery import discover, regular
    from host import runtime_logs, state_dir
    from triage import screen

CODE = MODULE if __package__ else MODULE.parent
BASE = None if __package__ else state_dir(CODE)
APP = "1.1.0.dev40"
WORKER = MODULE / "worker.py"
EXIT = {"PASS": 0, "REVIEW": 10, "BLOCK": 20, "INCOMPLETE": 30, "INVENTORY": 0}


def exitcode(states):
    return next((x for x in (40, 20, 30, 10) if x in states), 0)


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def clean(s):
    s = re.sub(
        r"(?i)(?:hf_|gh[pousr]_|sk-|bearer\s+|(?:password|token|secret|api.key)\s*[:=]\s*)[^\s,;]+",
        "[redacted]",
        str(s),
    )
    return "".join(c if c.isprintable() else "?" for c in s)


def say(*s):
    print(*(clean(x)[:500] for x in s), flush=True)


def atomic(p, data):
    with tempfile.NamedTemporaryFile(dir=p.parent, delete=False) as f:
        f.write(data.encode())
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, p)


def summary_lines(report):
    """Describe the recorded result without deriving a second verdict."""
    c = report["summary"]
    mode = report["mode"]
    if "primary_decisions" not in c:
        yield "Earlier report format. See the recorded totals for coverage."
        return
    label = "candidate" if c["discovered"] == 1 else "candidates"
    yield f"{mode.upper()} · {c['discovered']} {label} · {c['elapsed_seconds']} s · exit {c['exit']}"
    if not c["discovered"]:
        yield "No candidates found. Check the path and discovery scope. No approval."
    if c["coverage_errors"]:
        yield f"Discovery errors: {c['coverage_errors']}. Check access and exclusions."
    if mode == "inventory":
        yield "Inventory only. Nothing was approved."
        return
    if mode == "quick":
        yield f"Inspect now: {c.get('NOW', 0)} · Before use: {c.get('BEFORE_USE', 0)} · No new signal: {c.get('NO_NEW_SIGNAL', 0)}"
        yield f"Screened artifacts: {c['screened_artifacts']} · Sampled bytes: {c['sampled_bytes']:,}"
        yield "Triage only. Keep prior restrictions. Run mavris --full --model PATH before use."
        return
    if mode == "targeted":
        yield "Companion files only. Keep prior restrictions. No full approval."
    else:
        yield f"Inspected: {c['inspected']} · Reused: {c['unchanged']} · New findings: {c.get('new_findings', 0)}"
    yield "Primary decisions: " + " · ".join(
        f"{key} {c['primary_decisions'].get(key, 0)}"
        for key in ("BLOCK", "INCOMPLETE", "REVIEW", "PASS")
    )
    yield f"Groups with gaps (may overlap): {c['groups_with_gaps']} · Incident findings: {c['incidents']}"
    yield f"Unique artifacts: {c['unique_artifacts']} · Fingerprint bytes: {c['hashed_bytes']:,}"
    if c["BLOCK"]:
        yield "Do not load blocked packages. Review their evidence first."


def reports(base, r):
    s = json.dumps(r, ensure_ascii=True, indent=2)
    dest = base / "reports" / str(r["run"])
    atomic(dest.with_suffix(".json"), s)
    body = (
        "<meta charset=utf-8><meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>MAVRIS</title><style>body{font:16px/1.5 system-ui;margin:4% auto;padding:0 4%;max-width:64rem;color:#163047;overflow-wrap:anywhere}section{background:#102438;color:#fff;padding:1rem 1.4rem;border-radius:1rem}section p:first-child{color:#62f4d0;font-weight:bold}pre{white-space:pre-wrap;overflow-wrap:anywhere}summary{cursor:pointer;padding:1em;background:#eef5fa}details{margin:.5em}</style><h1>MAVRIS</h1><p>Model Artifact Verification, Risk and Integrity Scanner · Verify before you infer.</p>"
        + html.escape(str(datetime.datetime.now().astimezone()))
        + "<section>"
        + "".join("<p>" + html.escape(line) + "</p>" for line in summary_lines(r))
        + "</section>"
    )
    models = r["models"]
    if "primary_decisions" in r["summary"]:
        body += "<p>Primary decisions count each candidate once. INCOMPLETE in the top-level totals includes blocked candidates with gaps. A candidate is not necessarily an installed model.</p>"
    if r.get("mode") == "targeted":
        body += "<h2>Targeted sidecars only. Keep prior restrictions; no full approval.</h2>"
    if r.get("mode") == "quick":
        body += "<h2>Triage only · no approvals</h2><p>NOW: inspect first. BEFORE_USE: inspect before use. NO_NEW_SIGNAL: keep previous restrictions. Use <code>mavris --full --model PATH</code> for a fresh assessment.</p>"
        order = {"NOW": 0, "BEFORE_USE": 1, "NO_NEW_SIGNAL": 2}
        models = sorted(models, key=lambda m: order[m["priority"]])
    for m in models:
        headline = m.get("priority", m["decision"]) + " · " + m["model"]
        if m.get("inventory_class") == "PARTIAL_DOWNLOAD":
            headline += " · partial download"
        if m["decision"] == "BLOCK" and m.get("incomplete"):
            headline += " · coverage gaps"
        if "reasons" in m:
            headline += " — " + "; ".join(m["reasons"])
        body += (
            (
                "<h2>" + html.escape(clean(headline)) + "</h2>"
                if "assessment" in m
                else ""
            )
            + "".join(
                "<p>" + html.escape(clean(line)) + "</p>"
                for line in m.get("assessment", {}).get("lines", [])
            )
            + "<details><summary>"
            + html.escape(clean(headline))
            + "</summary><pre>"
            + html.escape(json.dumps(m, indent=2))
            + "</pre></details>"
        )
    atomic(
        dest.with_suffix(".html"),
        body
        + "<details><summary>Recorded totals</summary><pre class=totals>"
        + html.escape(json.dumps(r["summary"], indent=2))
        + "</pre></details><details><summary>Scope and versions</summary><pre>"
        + html.escape(
            json.dumps({k: v for k, v in r.items() if k != "models"}, indent=2)
        )
        + "</pre></details>",
    )



def identity(a):
    p = Path(a["path"])
    q = Path(a["physical"])
    if p.resolve(strict=True) != q:
        raise OSError("link identity")
    s = regular(q)
    return host.artifact_identity(s)


def parse_result(raw):
    d = json.loads(raw)
    if (
        not isinstance(d, dict)
        or not isinstance(d.get("issues"), list)
        or not isinstance(d.get("checks"), dict)
        or not re.fullmatch("[a-f0-9]{64}", d.get("sha256", ""))
    ):
        raise ValueError()
    if set(d) - {
        "issues",
        "checks",
        "sha256",
        "templates",
        "metadata",
        "bytes",
        "numeric",
        "index",
        "tensors",
    } or not all(
        isinstance(d.get(k), dict) for k in ("numeric", "templates", "metadata")
    ):
        raise ValueError()
    markers = d["checks"].get("source_markers", [])
    if (
        not isinstance(markers, list)
        or len(markers) > 100
        or any(
            not isinstance(item, dict)
            or set(item) != {"kind", "line", "syntax"}
            or item["kind"]
            not in ("dynamic import", "dynamic evaluation", "process API")
            or item["syntax"]
            not in ("syntax unchecked", "call syntax", "no matching call syntax")
            or type(item["line"]) is not int
            or not 1 <= item["line"] <= 2**31
            for item in markers
        )
    ):
        raise ValueError("invalid source marker evidence")
    for code, why, where, level in d["issues"]:
        if not re.fullmatch("[A-Z]{3}-[0-9]{3}", code) or level not in (
            "BLOCK",
            "REVIEW",
            "INCOMPLETE",
        ):
            raise ValueError()
    return d


def worker(a, c):
    status = a["supervision"] = dict(
        termination="not launched", provider=isolation.NAME, applied=False
    )
    if c.get("_isolation", {}).get("state") != "ready":
        raise PermissionError("scanner isolation unavailable")
    env = isolation.environment()
    cmd = [
        *isolation.command(a["physical"]),
        str(WORKER),
        a["physical"],
        a["format"],
        a.get("ollama_role", ""),
        str(
            c.get("sidecar_mib", 32)
            if a["format"] in ("text", "manifest", "index", "source")
            else c["header_mib"]
        ),
        Path(a["path"]).suffix.lower(),
        json.dumps(a["identity"][:5]),
    ]
    with host.supervised_output(
        cmd, env, BASE, c.get("_packing"), c["timeout"], status
    ) as buf:
        d = parse_result(buf)
        if not any(item[3] == "INCOMPLETE" for item in d["issues"]):
            checks = d["checks"]
            missing = []
            prefix = checks.get("YARA_prefix_bytes")
            if type(prefix) != int or prefix != min(d["bytes"], int(cmd[-3]) << 20):
                missing.append("YARA prefix coverage")
            if a["format"] in ("gguf", "safetensors", "numpy"):
                if not checks.get("structure"):
                    missing.append("structural validation")
                scan = checks.get("ModelAudit")
                if (
                    not isinstance(scan, dict)
                    or scan.get("success") is not True
                    or type(scan.get("checks")) is not int
                    or scan["checks"] <= 0
                    or scan.get("skipped_checks") != 0
                ):
                    missing.append("successful ModelAudit checks")
                if d["numeric"].get("mode") not in ("FULL", "SAMPLED"):
                    missing.append("numerical coverage")
            elif a["format"] not in ("text", "source", "index", "manifest"):
                missing.append("supported comprehensive format coverage")
            if a["format"] == "gguf" and checks.get("Radar") != "CLEAN":
                if checks.get("Radar") not in (
                    "MALICIOUS",
                    "SUSPICIOUS",
                ) or not any(x[0] == "PAY-003" for x in d["issues"]):
                    missing.append("valid Radar verdict and findings")
            for check in missing:
                d["issues"].append(
                    ["COV-001", "missing " + check, "file", "INCOMPLETE"]
                )
        if d["bytes"] != a["identity"][2]:
            raise ValueError("short hash")
        d["supervision"] = status
        return d


def public_revision(ref):
    repo, rev = (ref.get(x, "") for x in ("repo", "revision"))
    if not (
        re.fullmatch(r"[\w-][\w.-]*/[\w-][\w.-]*", repo, re.ASCII)
        and re.fullmatch("[a-f0-9]{40}", rev)
    ):
        raise ValueError("public repository and immutable commit required")
    return repo, rev


def registry_get(route):
    conn = http.client.HTTPSConnection("huggingface.co", timeout=10)
    try:
        conn.request("GET", route)
        r = conn.getresponse()
        if r.status != 200:
            raise ValueError("registry unavailable")
        data = r.read((2 << 20) + 1)
        if len(data) > 2 << 20:
            raise ValueError("registry response size")
        return data
    finally:
        conn.close()


def online(ref):
    repo, rev = public_revision(ref)
    name = ref.get("filename")
    if not name:
        return None
    data = json.loads(registry_get(f"/api/models/{repo}/revision/{rev}?blobs=true"))
    if data["sha"] != rev or data["id"] != repo:
        return None
    for x in data["siblings"]:
        if x["rfilename"] == name:
            digest = x.get("lfs", {}).get("sha256")
            return (
                digest
                if isinstance(digest, str) and re.fullmatch("[a-f0-9]{64}", digest)
                else None
            )


def upstream_templates(ref):
    from gguf_radar.compare_template import templates_from_config_text

    repo, rev = public_revision(ref)
    name = ref["filename"]
    if name not in (
        "chat_template.jinja",
        "chat_template.json",
        "tokenizer_config.json",
    ):
        raise ValueError("unapproved upstream file")
    raw = registry_get(f"/{repo}/raw/{rev}/{name}")
    text = raw.decode("utf8")
    count = 1
    if name.endswith(".json"):
        config = json.loads(text, object_pairs_hook=indicators.pairs)
        raw_templates = config.get("chat_template")
        if isinstance(raw_templates, (dict, list)):
            count = len(raw_templates)
    if not 1 <= count <= 32:
        raise ValueError("invalid upstream template count")
    templates = templates_from_config_text(name, text)
    if len(templates) != count or any(not k.strip() or len(k) > 120 for k in templates):
        raise ValueError("ambiguous upstream templates")
    return {sha(k.encode()): sha(v.encode()) for k, v in templates.items()}


def investigate(a, files, codes, extra=()):
    return incidents.correlate(a, files, codes, runtime_logs(), extra)


def gap_class(why):
    if why.startswith("ModelAudit inconclusive: PyTorch ZIP Scan"):
        return "IMPLEMENTATION_DEFECT"
    if why.startswith(
        (
            "no independent trusted digest",
            "immutable upstream",
            "no authoritative LFS",
            "registry request",
        )
    ):
        return "EXTERNAL_PROVENANCE_DEPENDENCY"
    if why.startswith(
        (
            "duplicate template name",
            "invalid template assignment",
            "missing shard",
            "missing indexed",
            "unfinished download",
            "missing or inconsistent GGUF",
            "invalid shard",
            "conflicting shard",
            "validation stopped",
            "indexed shard",
            "sidecar or manifest only",
            "no nonempty",
        )
    ):
        return "INCOMPLETE_MODEL_PACKAGE"
    if why.startswith(
        ("ModelAudit", "Radar", "partial ModelAudit", "ONNX full protobuf")
    ):
        return "UPSTREAM_SCANNER_LIMITATION"
    if why.startswith(
        (
            "template assignment coverage incomplete",
            "unsupported",
            "no independent numerical",
            "metadata-only",
            "unknown or unfinished",
            "unknown GGML",
            "architecture-specific",
            "object array",
            "GGUF version",
        )
    ):
        return "UNSUPPORTED_FORMAT"
    if why.startswith(("sample budget", "template override", "targeted scope")):
        return "INTRINSIC_DETECTION_LIMITATION"
    if "budget" in why or why.startswith(
        (
            "unreadable, changed or scanner failure: OSError",
            "unreadable, changed or scanner failure: TimeoutError",
            "unreadable, changed or scanner failure: MemoryError",
            "changed or inaccessible",
            "incident evidence source",
            "mandatory scanner isolation",
            "mandatory scanner dependency",
            "window unreadable",
            "signed pack unavailable",
            "signed YARA:",
            "unverified package mount",
            "not regular",
            "short ",
            "quantization descriptor size",
        )
    ):
        return "ENVIRONMENT_LIMITATION"
    # Unknown internal errors need triage, never dismiss them as upstream.
    return "IMPLEMENTATION_DEFECT"


def record(m, a, code, why, where="file", level="REVIEW"):
    if len(m["findings"]) >= 500 and level == "REVIEW":
        if not any(x["id"] == "LMSCA-COV-010" for x in m["findings"]):
            record(
                m,
                a,
                "COV-010",
                "package finding budget reached",
                "package",
                "INCOMPLETE",
            )
        return
    # Confidence describes the observation, not the action or malicious intent.
    confidence = (
        "CONFIRMED"
        if code in {"INT-001", "INT-002", "STR-002", "STR-004", "STR-005", "PAY-004"}
        else "HIGH"
        if code.startswith(("STR-", "COV-", "PRV-"))
        else "MEDIUM"
    )
    m["findings"].append(
        dict(
            id=("MAVRIS-" if code in ("COV-201", "IOC-201") else "LMSCA-") + code,
            **(
                {"coverage_class": gap_class(why)}
                if level == "INCOMPLETE" or code == "PRV-001"
                else {}
            ),
            model=m["model"],
            artifact=a["path"],
            severity="HIGH"
            if level == "BLOCK" or code.startswith(("TPL", "PAY"))
            else "MEDIUM"
            if level == "REVIEW"
            else "LOW",
            confidence=confidence,
            mechanism=code[:3],
            location=clean(where),
            excerpt=clean(why),
            explanation=clean(why),
            behavior=clean(why)
            if code.startswith(("TPL", "COD", "PAY"))
            else "not inferred",
            history="see artifact incident record"
            if "incident" in a
            else "not investigated",
            action={
                "BLOCK": "Do not load; verify against independent release and investigate prior use.",
                "REVIEW": "Withhold agent access; compare with trusted revision and review evidence.",
                "INCOMPLETE": "Resolve coverage gap and rescan with --full.",
            }[level],
            source="run scanner versions and sources.tsv; rules.source for IOC",
            scanner=APP,
            time=now(),
            level=level,
        )
    )


def gap(m, a, why):
    record(m, a, "COV-001", why, "file", "INCOMPLETE")


def signed_store(db, dependencies):
    tables = {
        r[0]
        for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'pack_*'"
        )
    }
    if not tables:
        return None, None
    required = {
        "pack_keys",
        "pack_receipts",
        "pack_releases",
        "pack_events",
        "pack_impacts",
        "pack_yara",
    }
    indicators.require(required <= tables, "incomplete signed pack registry")
    indicators.require(
        not db.execute(
            """SELECT 1 FROM pack_releases r LEFT JOIN pack_keys k
           USING(publisher,pack) WHERE k.public_key IS NULL LIMIT 1"""
        ).fetchone(),
        "missing signed pack key",
    )
    if dependencies["state"] != "matched":
        return None, None
    if __package__:
        from . import registry
    else:
        directory = CODE / "signatures"
        indicators.require(
            (directory / "registry.py").is_file(), "missing pack adapter"
        )
        sys.path.insert(0, str(directory))
        import registry
    return registry, registry.PackRegistry(db, APP)


def signed_yara(m, a, store, releases, region, counts=None):
    selected = [r for r in releases if r["region"] == region]
    if not selected:
        return
    results = a["signed_yara"] = []
    data = None
    if 0 < a["bytes"] <= 512 << 10:
        with host.read_file(a["physical"]) as stream:
            data = stream.read(a["bytes"] + 1)
        if counts is not None:
            counts["signed_member_bytes"] = counts.get("signed_member_bytes", 0) + len(
                data
            )
        if len(data) != a["bytes"] or sha(data) != a["sha256"]:
            a["invalid"] = True
            raise OSError("changed sidecar")
    for r in selected:
        result = store.inspect_yara(
            r["publisher"],
            r["pack"],
            r["version"],
            r["manifest_sha256"],
            region=region,
            data=data,
            size=a["bytes"],
        )
        results.append(result)
        if result["coverage"] != "FULL_MEMBER":
            gap(m, a, "signed YARA: " + result["reason"])
        elif result["disposition"] == "REVIEW":
            previous = len(m["findings"])
            record(m, a, "IOC-201", "signed YARA pattern " + r["rule"], region)
            if (
                len(m["findings"]) > previous
                and m["findings"][-1]["id"] == "MAVRIS-IOC-201"
            ):
                m["findings"][-1].update(source=r["source"], signature=r)


def compare_upstream(m, a, reference):
    local = a["checks"].get("template_bindings")
    if set(a["templates"]) == {"standalone"}:
        path = Path(a["path"])
        if path.parent.name == "additional_chat_templates":
            local = {sha(path.stem.encode()): a["templates"]["standalone"]}
        elif path.name == "chat_template.jinja":
            local = {sha(b"default"): a["templates"]["standalone"]}
    reason = a["checks"].get("template_assignment_gap")
    if reason:
        if not any(
            f["artifact"] == a["path"]
            and f["level"] == "INCOMPLETE"
            and f["explanation"] == reason
            for f in m["findings"]
        ):
            gap(m, a, "missing local template failure record")
        return
    if a["templates"] and not local:
        gap(m, a, "unsupported local template assignments")
        return
    try:
        expected = upstream_templates(reference)
    except Exception:
        gap(m, a, "immutable upstream template comparison unavailable")
        return
    matched = expected == local
    a["upstream_templates"] = dict(
        reference={k: reference[k] for k in ("repo", "revision", "filename")},
        digests=sorted(expected.values()),
        named_digests=expected,
        exact_text_match=matched,
    )
    if not matched:
        record(
            m,
            a,
            "TPL-003",
            "upstream template text or name assignment differs; runtime-specific changes possible",
        )


def provenance(m, a, c, args, rules):
    actual = a["sha256"]
    conflicting_digest = None
    ref = c.get("references", {}).get(a["path"], {})
    expected = ref.get("sha256")
    source = ref.get("source")
    if args.online and "upstream" in ref:
        compare_upstream(m, a, ref["upstream"])
    if args.online and ref.get("repo"):
        try:
            got = online(ref)
            if got:
                if expected and expected != got:
                    conflicting_digest = got
                    record(m, a, "PRV-002", "trusted references disagree")
                else:
                    expected = got
                    source = "huggingface.co immutable LFS metadata"
            else:
                gap(m, a, "no authoritative LFS digest returned")
        except Exception:
            gap(m, a, "registry request failed")
    if expected and not (source and re.fullmatch("[0-9a-f]{64}", expected)):
        expected = None
    hf = re.search(r"/models--([^/]+)--([^/]+)/snapshots/([a-f0-9]{40})/", a["path"])
    if hf:
        a["cache_claim"] = {
            "publisher": hf[1],
            "repository": hf[1] + "/" + hf[2],
            "revision": hf[3],
            "trusted": False,
        }
    a["provenance"] = dict(
        expected=expected,
        actual=actual,
        algorithm="SHA-256",
        source=source,
        repository=ref.get("repo"),
        revision=ref.get("revision"),
        filename=ref.get("filename", Path(a["path"]).name),
        verified=actual == expected and not conflicting_digest,
        conflicting_lfs_sha256=conflicting_digest,
        time=now(),
        equivalence="not established",
    )
    if not expected:
        record(m, a, "PRV-001", "no independent trusted digest")
    elif expected != actual:
        record(m, a, "INT-001", "trusted SHA-256 mismatch", "whole file", "BLOCK")
    if a["manifest_digest"] and a["manifest_digest"] != actual:
        record(m, a, "INT-002", "Ollama digest mismatch", "whole file", "BLOCK")
    if actual in rules["hashes"]:
        record(m, a, "IOC-001", "published campaign file digest", "whole file", "BLOCK")
        m["findings"][-1].update(
            source=rules.get("source", "pinned indicator set"),
            published=rules.get("date"),
            confidence=rules.get("confidence", "HIGH"),
            applicability=rules.get("applies", "exact SHA-256"),
        )
    for collection in (rules, *c.get("_signed", {}).get("releases", [])):
        for code, indicator, where, level in indicators.matches(
            a, ref, c.get("runtime_versions", {}), collection
        ):
            why = f"{indicator['type']} indicator {indicator['id']}: {indicator['applies']}"
            previous = len(m["findings"])
            record(m, a, code, why, where, level)
            if (
                len(m["findings"]) > previous
                and m["findings"][-1]["id"] == "LMSCA-" + code
            ):
                m["findings"][-1].update(
                    source=indicator["source"],
                    published=indicator["date"],
                    confidence=indicator["confidence"],
                    indicator_id=indicator["id"],
                    applicability=indicator["applies"],
                )
                if collection is not rules:
                    m["findings"][-1]["signature"] = {
                        k: v for k, v in collection.items() if k != "supplement"
                    }

    if (
        ref.get("template_sha256")
        and ref["template_sha256"] not in a["templates"].values()
    ):
        record(m, a, "TPL-003", "trusted upstream template differs")


def package(m):
    files = m["artifacts"]
    parent = next(
        (Path(a["path"]).parent for a in files if a["format"] == "index"), None
    )

    def relative(a):
        p = Path(a["path"])
        return (
            str(p.relative_to(parent))
            if parent and p.is_relative_to(parent)
            else p.name
        )

    names = {relative(a) for a in files}
    seen = {}
    templates = []
    layout = {}
    validated = set()
    shards = {}
    metadata = {}
    for a in files:
        name = relative(a)
        metadata.update(a.get("metadata", {}))
        templates.extend(a.get("templates", {}).values())
        match = re.search(r"-([0-9]{5})-of-([0-9]{5})(?=\.|$)", name)
        if match:
            start, total = map(int, match.groups())
            family = (name[: match.start()], name[match.end() :])
            if not 1 <= start <= total:
                gap(m, a, "invalid shard ordinal or count")
            else:
                totals = shards.setdefault(family, {})
                totals.setdefault(total, set()).add(start)
        if "tensors" in a:
            validated.add(name)
        layout.update(a.get("tensors", {}))
        for t in a.get("tensors", {}):
            if t in seen:
                record(m, a, "STR-004", "duplicate tensor across shards", t, "BLOCK")
            seen[t] = name
    for totals in shards.values():
        if len(totals) > 1:
            gap(m, files[0], "conflicting shard counts")
        if any(len(part_ids) != total for total, part_ids in totals.items()):
            gap(m, files[0], "missing shard")
    for a in files:
        if "index" in a:
            missing = unvalidated = False
            mismatch = None
            for t, n in a["index"].items():
                if n not in names:
                    missing = True
                elif n not in validated:
                    unvalidated = True
                elif seen.get(t) != n and (mismatch is None or t < mismatch):
                    mismatch = t
            # One bounded finding per condition, independent of JSON order.
            if missing:
                gap(m, a, "missing indexed shard")
            if unvalidated:
                gap(m, a, "indexed shard could not be validated")
            if mismatch is not None:
                record(m, a, "STR-005", "tensor/index mismatch", mismatch, "BLOCK")
            if set(seen) - set(a["index"]):
                record(m, a, "STR-006", "unindexed tensors")
        a["tensor_count"] = len(a.pop("tensors", {}))
        a.pop("index", None)
    if inventory_class(files) == "PARTIAL_DOWNLOAD":
        gap(m, files[0], "unfinished download marker; not an installed release")
    digests = sorted(set(templates))
    m["package_templates"] = dict(
        candidates=len(templates),
        distinct=len(digests),
        content_sha256=digests[0] if len(digests) == 1 else None,
        selection="none observed"
        if not templates
        else "single candidate"
        if len(templates) == 1
        else "identical candidate content"
        if len(digests) == 1
        else "unresolved",
        runtime_override="not established",
    )
    if len(digests) > 1:
        gap(m, files[0], "template override precedence unresolved")
    if "split.count" in metadata:
        parts = [x["metadata"] for x in files if "split.no" in x.get("metadata", {})]
        count = int(metadata["split.count"])
        if count > 1 and (
            len(parts) != count
            or sorted(int(x["split.no"]) for x in parts) != list(range(count))
        ):
            gap(m, files[0], "missing or inconsistent GGUF split metadata")
    if "quantization" in metadata:
        q = metadata["quantization"]
        bits, group = q.get("bits"), q.get("group_size")
        checked = 0
        if (
            type(bits) == int
            and bits in (1, 2, 3, 4, 5, 6, 8)
            and type(group) == int
            and group in (32, 64, 128)
            and q.get("mode", "affine") == "affine"
        ):
            for key, (_, shape) in layout.items():
                if not key.endswith(".scales"):
                    continue
                prefix = key[:-7]
                local = metadata.get("layer_overrides", {}).get(prefix, q)
                bits, group = local.get("bits"), local.get("group_size")
                if (
                    type(bits) != int
                    or bits not in (1, 2, 3, 4, 5, 6, 8)
                    or type(group) != int
                    or group not in (32, 64, 128)
                    or local.get("mode", "affine") != "affine"
                ):
                    continue
                dtype, packed = layout.get(prefix + ".weight", (None, None))
                if dtype != "U32" or not shape or not packed:
                    continue
                checked += 1
                if (
                    packed[:-1] != shape[:-1]
                    or packed[-1] * 32 != shape[-1] * group * bits
                ):
                    record(
                        m,
                        files[0],
                        "WGT-005",
                        "packed affine weight and scale shapes disagree",
                        key,
                    )
                if (
                    prefix + ".biases" in layout
                    and layout[prefix + ".biases"][1] != shape
                ):
                    record(
                        m, files[0], "WGT-006", "affine biases and scales disagree", key
                    )
        metadata["affine_pairs_checked"] = checked
        gap(m, files[0], "architecture-specific packed layout not verified")
    metadata.pop("layer_overrides", None)
    for artifact in files:
        artifact.get("metadata", {}).pop("layer_overrides", None)
    m["metadata"] = metadata


def decide(m):
    levels = {x["level"] for x in m["findings"]}
    m["incomplete"] = "INCOMPLETE" in levels
    m["decision"] = next(
        (s for s in ("BLOCK", "INCOMPLETE", "REVIEW") if s in levels), "PASS"
    )
    return m


def assess(key, files, args, c, rules, cache, counts):
    m = dict(model=key, artifacts=files, findings=[])
    if c.get("_signed", {}).get("gaps"):
        gap(m, files[0], "signed pack unavailable or withdrawn; check pack receipts")
    if any(a.get("mount_gap") for a in files):
        gap(m, files[0], "unverified package mount; artifact membership incomplete")
    focused = getattr(args, "targeted", False)
    if focused:
        record(
            m,
            files[0],
            "COV-201",
            "targeted scope excludes weight checks and package approval",
            "package",
            "INCOMPLETE",
        )
    elif not any(a["format"] not in targeted.SIDECARS for a in files):
        gap(m, files[0], "sidecar or manifest only; no model weights assessed")
    isolation_ready = c.get("_isolation", {}).get("state") == "ready"
    pinned = c.get("_dependencies", {}).get("state") == "matched"
    if not isolation_ready or not pinned:
        for a in files:
            a["supervision"] = dict(termination="not launched", applied=False)
        if not isolation_ready:
            gap(m, files[0], "mandatory scanner isolation unavailable or unverified")
        if not pinned:
            gap(
                m,
                files[0],
                "mandatory scanner dependency versions or YARA native files unavailable or unapproved",
            )
        return decide(m)
    packing = None
    for a in sorted(files, key=lambda x: Path(x["path"]).name != "config.json"):
        if focused and a["format"] not in targeted.SIDECARS:
            a["supervision"] = dict(termination="outside targeted scope", applied=False)
            continue
        say(
            "  SHA256 / structure / static / numerical / provenance",
            a["format"],
            a["path"],
        )
        try:
            before = identity(a)
            if before != a["identity"]:
                raise OSError()
            token = tuple(before) + (a["format"],)
            if a["format"] == "text":
                token += (Path(a["path"]).suffix, a.get("ollama_role"))
            params = c
            if a["format"] == "safetensors" and packing:
                token += (sha(packing),)
                params = {**c, "_packing": packing}
            if token not in cache:
                result = worker(a, params)
                counts["unique_artifacts"] += 1
                counts["hashed_bytes"] += result["bytes"]
                if identity(a) != before:
                    raise OSError()
                if len(cache) < 2048 and len(result.get("tensors", {})) < 20000:
                    cache[token] = result
            else:
                result = cache[token]
            reused = "supervision" not in a
            a.update(result)
            if reused and "supervision" in result:
                a["supervision"] = {
                    **result["supervision"],
                    "reused_physical_result": True,
                }
            a["metadata"] = dict(a["metadata"])
            if (
                Path(a["path"]).name == "config.json"
                and "quantization" in a["metadata"]
                and not any(i[3] in ("BLOCK", "INCOMPLETE") for i in a["issues"])
            ):
                packing = json.dumps(
                    {
                        k: a["metadata"][k]
                        for k in ("quantization", "layer_overrides")
                        if k in a["metadata"]
                    },
                    sort_keys=True,
                ).encode()
                if len(packing) > 1 << 20:
                    packing = None
                    gap(m, a, "quantization descriptor size")

            for x in a.pop("issues"):
                record(m, a, *x)
            provenance(m, a, c, args, rules)
            if c.get("_signed", {}).get("yara"):
                signed_yara(
                    m,
                    a,
                    c["_store"],
                    c["_signed"]["yara"],
                    c["_adapter"].region(a["format"]),
                )
            say("  hashed", a["bytes"], "bytes", a["checks"], a["numeric"]["mode"])
        except Exception as e:
            gap(m, a, "unreadable, changed or scanner failure: " + type(e).__name__)
    try:
        if not focused:
            package(m)
        else:
            for a in files:
                a.pop("index", None)
                a.get("metadata", {}).pop("layer_overrides", None)
    except Exception:
        gap(m, files[0], "package consistency unavailable")
    for a in files:
        try:
            if identity(a) == a["identity"]:
                continue
        except Exception:
            pass
        gap(m, a, "changed or inaccessible; result invalid")
        a["invalid"] = True
    for a in files:
        relevant = [
            x
            for x in m["findings"]
            if x["artifact"] == a["path"]
            and not x["id"].startswith(("LMSCA-PRV", "LMSCA-COV", "MAVRIS-COV"))
        ]
        if not relevant:
            continue
        for finding in relevant:
            finding["impact"] = incidents.impact(
                finding, c.get("runtime_permissions", {})
            )
        if not args.investigate or not a.get("sha256") or a.get("invalid"):
            a["incident"] = {
                "status": "UNKNOWN",
                "recommendation": "--investigate with stable artifacts and authorized logs",
            }
            continue
        try:
            trace = investigate(
                a,
                c["log_files"],
                {x["id"] for x in relevant},
                c.get("incident_sources", []),
            )
            a["incident"] = trace
            for finding in relevant:
                finding["history"] = trace["by_finding"][finding["id"]]
            if trace["evidence"]:
                record(
                    m,
                    a,
                    "INC-001",
                    "historical records: " + trace["status"],
                    "artifact incident evidence",
                )
            if trace["unreadable"]:
                gap(m, a, "incident evidence source unavailable or changed")
        except Exception:
            a["incident"] = {"status": "UNKNOWN"}
            gap(m, a, "incident evidence processing failed")
    return decide(m)


def cli():
    p = argparse.ArgumentParser(
        prog="mavris",
        allow_abbrev=False,
        epilog="Installed wheels: mavris signatures --help for offline pack management."
        if __package__
        else None,
        description="MAVRIS · Model Artifact Verification, Risk and Integrity Scanner. Verify before you infer. Read-only static inspection. Recommendations only.",
    )
    modes = p.add_mutually_exclusive_group()
    for flag, helptext in {
        "history": "list audit runs",
        "findings": "latest unresolved findings",
        "update-rules": "verify pinned rules and optionally install approved data",
        "targeted": "recheck package sidecars with --model DIR; no full approval",
        "quick": "sample signatures in known stores only; never approval",
        "doctor": "check dependencies and scanner sandbox",
        "inventory": "discover only; no security verdict",
        "new": "reuse stable metadata matches, preserving unresolved scope gaps",
        "full": "force full reinspection",
    }.items():
        modes.add_argument("--" + flag, action="store_true", help=helptext)
    p.add_argument(
        "--root", action="append", default=[], help="extra local model directory"
    )
    p.add_argument(
        "--model", action="append", help="restrict to one artifact or directory"
    )
    p.add_argument(
        "--all-local",
        action="store_true",
        help="include shared internal application and user roots",
    )
    p.add_argument(
        "--online",
        action="store_true",
        help="query only configured public immutable Hugging Face references",
    )
    p.add_argument(
        "--investigate",
        action="store_true",
        help="correlate suspicious findings with configured logs",
    )
    p.add_argument(
        "--rules-file", help="complete local JSON supplement for --update-rules"
    )
    p.add_argument(
        "--rules-sha256", help="independently verified SHA-256 of supplement"
    )
    args = p.parse_args()
    if args.model is not None:
        if len(args.model) != 1 or not args.model[0].strip():
            p.error("--model requires exactly one nonempty path")
        args.model = args.model[0]
    if any(not root.strip() for root in args.root):
        p.error("--root requires a nonempty path")
    if (args.history or args.findings or args.doctor) and (
        args.model or args.root or args.all_local or args.online or args.investigate
    ):
        p.error("administrative commands cannot be combined with scan options")
    if args.inventory and (args.online or args.investigate):
        p.error("--inventory does not verify provenance or investigate")

    if args.rules_file is not None or args.rules_sha256 is not None:
        if not (args.update_rules and args.rules_file and args.rules_sha256):
            p.error(
                "use --update-rules --rules-file FILE --rules-sha256 DIGEST together"
            )
    if args.update_rules and (
        args.online or args.investigate or args.model or args.root or args.all_local
    ):
        p.error("rule updates are local-only and separate from scans")
    if args.targeted and (
        not args.model
        or args.online
        or args.investigate
        or not Path(args.model).expanduser().is_dir()
    ):
        p.error("--targeted requires a local --model directory and is offline")
    if args.quick and (args.online or args.investigate or args.all_local):
        p.error("--quick is offline, scoped and not investigative")
    if args.model and (args.root or args.all_local):
        p.error("--model restricts scope; do not combine with extra roots")
    return args


def dbopen(base, *, existing=False):
    path = base / "registry.sqlite3"
    if (__package__ and host.managed_binding(base)) or existing:
        db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)
    else:
        db = sqlite3.connect(path)
    db.executescript("""CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY,started TEXT,mode TEXT,status TEXT,context TEXT,summary TEXT);
 CREATE TABLE IF NOT EXISTS audits(run INTEGER,model TEXT,policy TEXT,result TEXT,PRIMARY KEY(run,model));
 CREATE INDEX IF NOT EXISTS lookup ON audits(model,run);
 CREATE VIEW IF NOT EXISTS artifacts AS SELECT run,model,j.value AS artifact FROM audits,json_each(result,'$.artifacts') j;
 CREATE VIEW IF NOT EXISTS findings AS SELECT run,model,j.value AS finding FROM audits,json_each(result,'$.findings') j;""")
    return db


# Deterministic scope limitations cannot be cured by immediately reading the same
# weights again. Never include a timeout, scanner error, unresolved reference or
# missing shard here. The old verdict, gaps and verification time are preserved.
STABLE_GAPS = frozenset(
    {
        "unsupported numerical tensor representation",
        "architecture-specific packed layout not verified",
        "template override precedence unresolved",
        "no independent numerical validation for numpy",
        "no independent numerical validation for pickle",
        "no independent numerical validation for pytorch_zip",
        "no independent numerical validation for onnx",
    }
)


def scoped_policy(base, receipts):
    if not any(receipts.values()):
        return base
    return sha((base + json.dumps(receipts, sort_keys=True)).encode())


def replay_signed(old, selected, runtimes):
    if __package__:
        from . import reassess
    else:
        import reassess
    return reassess.incremental(old, selected, runtimes)


def recheck_members(old, selected, c, counts):
    """Refresh restricted text rules only. Never upgrade a prior decision."""
    # The evidence and findings are decoded from SQLite for this one run.
    # Work on separate copies so a partial attempt cannot mutate the baseline.
    model = dict(
        old,
        artifacts=[dict(a) for a in old["artifacts"]],
        findings=[dict(f, observation="reused") for f in old["findings"]],
    )
    for a in model["artifacts"]:
        region = c["_adapter"].region(a["format"])
        if not region:
            continue
        a.pop("signed_yara", None)
        if not any(r["region"] == region for r in selected["yara"]):
            continue
        try:
            if identity(a) != a["identity"]:
                raise OSError()
            signed_yara(model, a, c["_store"], selected["yara"], region, counts)
        except Exception as exc:
            gap(model, a, "signed YARA: recheck failed: " + type(exc).__name__)
    for a in model["artifacts"]:
        try:
            if identity(a) == a["identity"]:
                continue
        except OSError:
            pass
        a["invalid"] = True
        gap(model, a, "changed or inaccessible; result invalid")
    new = model["findings"][len(old["findings"]) :]
    for f in new:
        f["observation"] = "new"
        f["history"] = "not investigated"
        f["impact"] = incidents.impact(f, c.get("runtime_permissions", {}))
    model["finding_delta"] = dict(
        new=len(new), not_reobserved=None, comparison="signed members only"
    )
    return decide(model)


def can_reuse(old, files, c, args):
    if args.investigate or not old:
        return False
    if args.online and any(
        c.get("references", {}).get(a["path"], {}).keys() & {"repo", "upstream"}
        for a in files
    ):
        return False
    if any(
        not a.get("sha256") or a.get("invalid") or not a["identity"]
        for a in old["artifacts"]
    ):
        return False
    gaps = [x for x in old["findings"] if x["level"] == "INCOMPLETE"]
    if bool(gaps) != old["incomplete"] or any(
        x["explanation"] not in STABLE_GAPS for x in gaps
    ):
        return False
    try:
        # Metadata is never enough to make a previously failed check pass.
        return all(identity(a) == a["identity"] for a in files)
    except OSError:
        return False


def label_findings(model, previous, reused):
    """Compare occurrence counts, not timestamps. Absence is not resolution."""
    from collections import Counter

    def key(item):
        history = item.get("history")
        return (
            item["id"],
            item["artifact"],
            item["location"],
            item["explanation"],
            item["level"],
            item["severity"],
            item["confidence"],
            item.get("signature", {}).get("manifest_sha256"),
            history.get("status") if isinstance(history, dict) else history,
        )

    prior = Counter(key(x) for x in previous["findings"]) if previous else Counter()
    new = 0
    for finding in model["findings"]:
        identity = key(finding)
        if reused:
            finding["observation"] = "reused"
        elif prior[identity]:
            prior[identity] -= 1
            finding["observation"] = "repeated"
        else:
            new += 1
            finding["observation"] = "new"
    model["finding_delta"] = dict(
        new=new,
        not_reobserved=None if reused else sum(prior.values()),
        comparison="metadata reuse"
        if reused
        else "prior assessment"
        if previous
        else "initial",
    )
    return new


def fingerprint_changes(before, after):
    """Compare only stable SHA-256 pairs at the same logical path."""

    def usable(items):
        return {
            a["path"]: a.get("sha256")
            if not a.get("invalid")
            and re.fullmatch("[0-9a-f]{64}", a.get("sha256") or "")
            else None
            for a in items
        }

    old, new = usable(before), usable(after)
    common = old.keys() & new.keys()
    comparable = {p for p in common if old[p] and new[p]}
    return dict(
        changed_paths=sorted(p for p in comparable if old[p] != new[p]),
        comparable_paths=len(comparable),
        added_paths=sorted(new.keys() - old.keys()),
        removed_paths=sorted(old.keys() - new.keys()),
        first_fingerprint=sorted(p for p in common if new[p] and not old[p]),
        fingerprint_lost=sorted(p for p in common if old[p] and not new[p]),
        still_unverified=sorted(p for p in common if not old[p] and not new[p]),
    )


def inventory_class(files):
    if any(
        a["path"].lower().endswith((".incomplete", ".download", ".partial"))
        for a in files
    ):
        return "PARTIAL_DOWNLOAD"
    weights = [
        a for a in files if a["format"] not in ("text", "manifest", "source", "index")
    ]
    if weights and all(
        a.get("checks", {}).get("GGUF_role") in ("VOCABULARY_ONLY", "METADATA_ONLY")
        for a in weights
    ):
        return (
            "VOCABULARY_ONLY"
            if all(a["checks"]["GGUF_role"] == "VOCABULARY_ONLY" for a in weights)
            else "METADATA_ONLY"
        )
    if any(
        a["format"] in ("gguf", "safetensors", "numpy", "onnx", "pickle", "pytorch_zip")
        for a in files
    ):
        return "MODEL_CANDIDATE"
    return "UNRESOLVED"


def dependency_status():
    """Check version pins and reviewed YARA members, not distributor trust."""
    try:
        info = host.environment()
        filename, expected_hash = host.RUNTIME_LOCKS[info["os"], info["architecture"]]
        data = (CODE / filename).read_bytes()
    except (OSError, KeyError, ValueError):
        return {"state": "lock unavailable"}
    digest = sha(data)
    if digest != expected_hash:
        return {"state": "lock changed", "sha256": digest}
    mismatches = []
    for line in data.decode().splitlines():
        name, expected = line.split()[0].split("==")
        try:
            actual = version(name)
        except Exception:
            actual = None
        if actual != expected:
            mismatches.append(name)
    native_ok = host.yara_matches((info["os"], info["architecture"]))
    if not native_ok:
        mismatches.append("yara-python native files")
    return dict(
        yara_native="matched" if native_ok else "unverified",
        state="drift" if mismatches else "matched",
        sha256=digest,
        mismatches=mismatches,
    )


def run(base, args, c, versions, rules, db, *, config_digest=None):
    if config_digest is None:
        config_digest = sha((base / "config.toml").read_bytes())
    effective_policy = sha(json.dumps(c, sort_keys=True, default=str).encode())
    start = time.monotonic()
    groups, scope = discover(args, c, base)
    scanning = not (args.inventory or getattr(args, "quick", False))
    provider = isolation.capabilities(c["timeout"], inspect=scanning)
    dependencies = dependency_status()
    c = {**c, "_isolation": provider, "_dependencies": dependencies}
    context = dict(
        isolation=provider,
        dependencies=dependencies,
        scope=scope,
        versions=versions,
        rules=rules,
        policy=config_digest,
        yara_sha256=sha((CODE / "rules/radar.yar").read_bytes()),
        environment=host.environment(),
        investigation=args.investigate,
        code=sha(b"".join(x.read_bytes() for x in sorted(MODULE.glob("*.py")))),
    )
    base_policy = sha(
        json.dumps(
            {
                **context,
                "effective_policy": effective_policy,
                "scope": scope["runtime"],
                "isolation": {
                    k: v for k, v in provider.items() if k not in ("verified", "state")
                },
            },
            sort_keys=True,
        ).encode()
    )
    mode = "inventory" if args.inventory else "incremental" if args.new else "full"
    quick = getattr(args, "quick", False)
    focused = getattr(args, "targeted", False)
    if quick:
        mode = "quick"
    elif focused:
        mode = "targeted"
    data_version = db.execute("PRAGMA data_version").fetchone()
    adapter, store = (None, None) if args.inventory else signed_store(db, dependencies)
    if store:
        snapshot = store.snapshot()
        context["signed_packs"] = adapter.receipts(snapshot)
        started_at = store.now
        expires = min(
            (
                adapter.V.timestamp(r["expires"])
                for r in snapshot["releases"] + snapshot.get("yara", [])
            ),
            default=None,
        )
        c.update(_adapter=adapter, _store=store)
    stamp = now()
    rid = db.execute(
        "INSERT INTO runs(started,mode,status,context) VALUES(?,?,?,?)",
        (stamp, mode, "started", json.dumps(context)),
    ).lastrowid
    db.commit()
    counts = dict(
        discovered=len(groups),
        inspected=0,
        unchanged=0,
        unique_artifacts=0,
        hashed_bytes=0,
        incidents=0,
        coverage_errors=len(scope["errors"]),
    )
    report = dict(
        run=rid, started=stamp, mode=mode, models=[], summary=counts, **context
    )
    if scanning and not focused:
        counts["new_findings"] = 0
    if quick:
        counts.update(screened_artifacts=0, sampled_bytes=0)
    cache = {}
    states = []
    for row in scope.get("lms", []):
        for key in row.get("local_packages", []):
            for artifact in groups[key]:
                artifact["lm_studio"] = row["path"]
    if not groups or scope["errors"]:
        states.append(30)
    for n, (key, files) in enumerate(sorted(groups.items()), 1):
        say(f"[{n}/{len(groups)}] {time.monotonic() - start:.1f}s", key)
        for a in files:
            try:
                a["identity"] = identity(a)
            except OSError:
                a["identity"] = None
        row = db.execute(
            "SELECT policy,result,run FROM audits WHERE model=? AND run IN (SELECT id FROM runs WHERE mode IN ('full','incremental')) ORDER BY run DESC LIMIT 1",
            (key,),
        ).fetchone()
        old = json.loads(row[1]) if row else None

        def meta(items):
            return {
                x["path"]: [
                    x["physical"],
                    x["identity"],
                    x["format"],
                    x["manifest_digest"],
                    x.get("ollama_role"),
                    x.get("mount_gap"),
                ]
                for x in items
            }

        policy = base_policy
        if store:
            selected = adapter.applicable(snapshot, {a["format"] for a in files})
            c["_signed"] = selected
            policy = scoped_policy(base_policy, adapter.receipts(selected))
        unchanged_metadata = bool(old and meta(files) == meta(old["artifacts"]))
        same = unchanged_metadata and row[0] == policy
        prior = None
        if quick or (args.new and unchanged_metadata):
            qrow = db.execute(
                "SELECT result FROM audits WHERE model=? AND run>? AND run IN (SELECT id FROM runs WHERE mode='quick') ORDER BY run DESC LIMIT 1",
                (key, row[2] if row else 0),
            ).fetchone()
            if qrow:
                prior = json.loads(qrow[0])
        if (quick or args.new) and db.execute(
            "SELECT 1 FROM audits JOIN runs ON runs.id=audits.run "
            "WHERE model=? AND run>? AND mode='targeted' "
            "AND coalesce(json_extract(result,'$.pending_probe'),1) LIMIT 1",
            (key, row[2] if row else 0),
        ).fetchone():
            prior = {**(prior or {}), "pending_probe": True}
        replay = None
        members_only = False
        eligible = (
            args.new
            and scanning
            and not focused
            and unchanged_metadata
            and provider["state"] == "ready"
            and dependencies["state"] == "matched"
            and not (prior or {}).get("pending_probe")
            and can_reuse(old, files, c, args)
        )
        reuse = eligible and same
        if (
            eligible
            and not same
            and store
            and scoped_policy(base_policy, old.get("signed_packs", {})) == row[0]
        ):
            original = old.get("original_run", row[2])
            if db.execute(
                "SELECT 1 FROM runs WHERE id=? AND status='finished' AND mode IN ('full','incremental')",
                (original,),
            ).fetchone():
                replay = replay_signed(old, selected, c.get("runtime_versions", {}))
                replay["evidence_run"] = original
                no_match = replay["status"] == "NO_MATCH_IN_RECORDED_EVIDENCE"
                reuse = no_match and can_reuse(old, files, c, args)
                members_only = (
                    replay["status"] == "MEMBER_CHECK_REQUIRED"
                    and old.get("signed_packs", {}).get("releases", [])
                    == adapter.receipts(selected)["releases"]
                    and bool(selected.get("yara"))
                    and not any(f["id"] == "MAVRIS-IOC-201" for f in old["findings"])
                )
                say(
                    "  signed evidence:",
                    replay["status"],
                    "retain prior decision"
                    if reuse
                    else "verify sidecars"
                    if members_only
                    else "verify package",
                )
        if focused:
            m = assess(key, files, args, c, rules, cache, counts)
            counts["inspected"] += 1
            targeted.summarize(
                m, old, row[2] if row else None, bool(row and row[0] != policy)
            )
            say(
                "TARGETED only; prior:",
                m["previous_full_decision"],
                "; ".join(m["reasons"]),
            )
            say(m["next"])
        elif quick:
            m = screen(
                key,
                files,
                old,
                prior,
                identity,
                record,
                counts,
                dict(rules, signed=c.get("_signed", {})),
                c.get("references", {}),
            )
            if old and not same and m["priority"] == "NO_NEW_SIGNAL":
                counts["NO_NEW_SIGNAL"] -= 1
                counts["BEFORE_USE"] = counts.get("BEFORE_USE", 0) + 1
                m["priority"] = "BEFORE_USE"
                m["changes"] = "metadata or policy differs from last full assessment"
            reasons = list(dict.fromkeys(x["explanation"] for x in m["findings"]))
            if m["previous_full_decision"] == "BLOCK":
                reasons.append("previous block")
            if m.get("pending_probe"):
                reasons.append(
                    "unresolved quick or targeted alert since last assessment"
                )
            if not old:
                reasons.append("no full assessment")
            elif not same:
                reasons.append("package metadata or audit policy changed")
            m["reasons"] = reasons or ["no new signal; keep previous restrictions"]
            say(
                m["priority"],
                "previous full:",
                m["previous_full_decision"],
                "·",
                "; ".join(m["reasons"]),
            )
        elif args.inventory:
            m = dict(
                model=key,
                artifacts=files,
                decision="INVENTORY",
                findings=[],
                incomplete=False,
            )
        elif members_only:
            m = recheck_members(old, selected, c, counts)
            m["reuse"] = "signed sidecars reassessed; other evidence metadata only"
            m["changes"] = dict(
                previous=row[2],
                policy_changed=True,
                metadata_changed=False,
                content="signed sidecars only",
            )
            m.setdefault("original_run", row[2])
            counts["inspected"] += 1
        elif reuse:
            m = old
            m["reuse"] = "metadata only; not reverified"
            m["changes"] = dict(
                previous=row[2],
                policy_changed=not same,
                metadata_changed=False,
                content="not reverified",
            )
            if replay:
                m["reuse"] = (
                    "metadata plus signed historical comparison; not reverified"
                )
                counts["signed_replays"] = counts.get("signed_replays", 0) + 1
            if m["incomplete"]:
                counts["cached_incomplete"] = counts.get("cached_incomplete", 0) + 1
            m.setdefault("original_run", row[2])
            counts["unchanged"] += 1
        else:
            m = assess(key, files, args, c, rules, cache, counts)
            counts["inspected"] += 1
            m["reuse"] = "fresh attempt"
            m["changes"] = (
                "first assessment"
                if not old
                else dict(
                    previous=row[2],
                    policy_changed=row[0] != policy,
                    metadata_changed=not unchanged_metadata,
                    **fingerprint_changes(old["artifacts"], files),
                    previous_decision=old["decision"],
                )
            )
        if replay:
            m["changes"]["signed_reassessment"] = replay
        if store:
            # Never commit a result if review, withdrawal or expiry changed in flight.
            current = store.clock()
            indicators.require(
                current >= started_at
                and (expires is None or current < expires)
                and db.execute("PRAGMA data_version").fetchone() == data_version,
                "registry changed or signed pack validity ended; retry audit",
            )
            m["signed_packs"] = adapter.receipts(selected)
            m["signed_scope"] = (
                "complete-file hash leads only"
                if quick
                else "signed sidecars only"
                if members_only
                else "historical predicates only"
                if replay and reuse
                else "metadata reuse only"
                if m is old
                else "targeted sidecars only"
                if focused
                else "applicable checks attempted"
            )
        m["inventory_class"] = inventory_class(m["artifacts"])
        if scanning:
            m["assessment"] = explain.describe(m, mode, old if focused else None)
            for line in m["assessment"]["lines"]:
                say("  ", line)
        if isinstance(m.get("changes"), dict) and "changed_paths" in m["changes"]:
            delta = m["changes"]
            say(
                "  fingerprints compared",
                delta["comparable_paths"],
                "changed",
                len(delta["changed_paths"]),
                "newly available",
                len(delta["first_fingerprint"]),
                "lost",
                len(delta["fingerprint_lost"]),
            )
        if scanning and not focused:
            counts["new_findings"] += (
                m["finding_delta"]["new"]
                if members_only
                else label_findings(m, old, m is old)
            )
        for x in m["findings"]:
            tag = "[" + x["observation"] + "]" if scanning and not focused else " "
            say(
                tag,
                x["id"],
                x["severity"],
                x["confidence"],
                x["location"],
                x["explanation"],
            )
            if x["id"] == "LMSCA-INC-001":
                counts["incidents"] += 1
        states.append(EXIT[m["decision"]])
        label = m["decision"] + (" + gaps" if m["incomplete"] else "")
        if sys.stdout.isatty():
            print("\033[1m" + label + "\033[0m")
        else:
            say(label)
        say(m.get("reuse", "not assessed"))
        say(
            "Progress",
            f"{n}/{len(groups)}",
            f"packages remaining: {len(groups) - n}",
            "elapsed seconds",
            round(time.monotonic() - start, 1),
            "sampled bytes" if quick else "fingerprint bytes",
            counts["sampled_bytes"] if quick else counts["hashed_bytes"],
        )
        report["models"].append(m)
        db.execute(
            "INSERT INTO audits VALUES(?,?,?,?)", (rid, key, policy, json.dumps(m))
        )
        db.commit()
    for v in ("PASS", "REVIEW", "BLOCK", "INCOMPLETE"):
        counts[v] = sum(
            (x["incomplete"] if v == "INCOMPLETE" else x["decision"] == v)
            for x in report["models"]
        )
    for category, field in (
        ("primary_decisions", "decision"),
        ("inventory_classes", "inventory_class"),
    ):
        tally = counts[category] = {}
        for item in report["models"]:
            value = item[field]
            tally[value] = tally.get(value, 0) + 1
    counts["groups_with_gaps"] = counts["INCOMPLETE"]
    classes = counts["coverage_class_groups"] = {}
    for item in report["models"]:
        for name in sorted(
            {f["coverage_class"] for f in item["findings"] if "coverage_class" in f}
        ):
            classes[name] = classes.get(name, 0) + 1
    counts["elapsed_seconds"] = round(time.monotonic() - start, 2)
    counts["exit"] = exitcode(states)
    reports(base, report)
    db.execute(
        "UPDATE runs SET status='finished',summary=? WHERE id=?",
        (json.dumps(counts), rid),
    )
    db.commit()
    for line in summary_lines(report):
        say(line)
    say("Open report:", base / "reports" / f"{rid}.html")
    say("JSON:", base / "reports" / f"{rid}.json")
    return counts["exit"]


def check_package():
    """Detect installed resource drift, not an attacker controlling the interpreter."""
    import base64
    from importlib.metadata import distribution

    dist = distribution("mavris")
    if dist.version != APP or Path(dist.locate_file("mavris")).resolve() != MODULE:
        raise ValueError("unexpected distribution")
    expected = {
        "config.example.toml",
        "requirements.lock",
        "sources.tsv",
        "requirements/cp312-linux-arm64.lock",
        "requirements/cp312-linux-arm64.tsv",
        "rules/radar.yar",
        "rules/seed.json",
        "NOTICE.md",
        "THIRD_PARTY_NOTICES.md",
        "LICENSES/Promptfoo-MIT.txt",
        "LICENSES/YARA-COPYING.txt",
        "LICENSES/packageurl-python-MIT.txt",
        "LICENSES/GGUF-Radar-LICENSE-ASSETS.txt",
    }
    expected.update(
        name + ".py"
        for name in (
            "__init__",
            "__main__",
            "audit",
            "discovery",
            "explain",
            "host",
            "incidents",
            "indicators",
            "isolation",
            "linux_guard",
            "targeted",
            "triage",
            "worker",
            "verify",
            "registry",
            "packs",
            "reassess",
            "yara_review",
        )
    )
    seen = set()
    for entry in dist.files or ():
        if not str(entry).startswith("mavris/"):
            continue
        name = str(entry)[7:]
        if name.startswith("__pycache__/") and name.endswith(".pyc"):
            continue
        if name not in expected or name in seen:
            raise ValueError("unexpected package entry")
        path = MODULE / name
        if (
            path.resolve() != path
            or not host.protected_package_file(path)
            or path.stat().st_size != entry.size
            or entry.size > 4 << 20
            or not entry.hash
            or entry.hash.mode != "sha256"
        ):
            raise ValueError("unsafe or missing package entry")
        actual = (
            base64.urlsafe_b64encode(hashlib.sha256(path.read_bytes()).digest())
            .decode()
            .rstrip("=")
        )
        if actual != entry.hash.value:
            raise ValueError("package digest mismatch")
        seen.add(name)
    if seen != expected:
        raise ValueError("incomplete package record")
    for folder in ("", "LICENSES", "rules", "requirements"):
        for path in (MODULE / folder).iterdir():
            if path.is_symlink() or (
                path.relative_to(MODULE).as_posix() not in expected
                and not (
                    not folder
                    and path.is_dir()
                    and path.name
                    in ("LICENSES", "rules", "requirements", "__pycache__")
                )
            ):
                raise ValueError("unrecorded package file")
    say(
        "Application integrity: installed package files match local wheel RECORD",
        len(seen),
    )


def main():
    global BASE
    host.private_creation_mask()
    if __package__ and sys.argv[1:2] == ["signatures"]:
        from . import packs

        print(json.dumps(packs.main(sys.argv[2:]), ensure_ascii=True, sort_keys=True))
        return 0
    args = cli()
    try:
        info = host.environment()
    except ValueError as exc:
        say("Unsupported host:", exc)
        return 40
    reason = host.unsupported(info)
    if args.doctor or reason:
        say("Host", info)
    if reason:
        say("Unsupported host:", reason)
        return 40
    if __package__:
        if args.doctor:
            try:
                check_package()
            except Exception:
                say("Application integrity check failed; repair from a verified wheel")
                return 40
        BASE = host.package_state(CODE)
    elif args.doctor:
        say("Source checkout: wheel RECORD verification not applicable")
    with host.audit_lock(BASE):
        if __package__:
            host.check_state_files(BASE)
        return locked_request(args)


def locked_request(args):
    db = dbopen(BASE)
    if args.history:
        for row in db.execute(
            "SELECT id,started,mode,status,summary FROM runs ORDER BY id DESC"
        ):
            say(row)
        return 0
    if args.findings:
        for key, data in db.execute(
            "SELECT model,result FROM audits a JOIN runs r ON r.id=a.run "
            "WHERE r.mode='targeted' AND NOT EXISTS (SELECT 1 FROM audits b "
            "JOIN runs t ON t.id=b.run WHERE b.model=a.model AND b.run>a.run "
            "AND t.mode IN ('full','incremental'))"
        ):
            for x in json.loads(data)["findings"]:
                say("TARGETED", key, x["id"], x["explanation"])
        for key, data in db.execute(
            "SELECT model,result FROM audits WHERE run IN (SELECT max(run) FROM audits WHERE run IN (SELECT id FROM runs WHERE mode IN ('full','incremental')) GROUP BY model)"
        ):
            for x in json.loads(data)["findings"]:
                say(key, x["id"], x["explanation"])
        return 0
    raw_config = (BASE / "config.toml").read_bytes()
    c = tomllib.loads(raw_config.decode("utf-8"))
    if (
        not 1 <= c.get("sidecar_mib", 32) <= 64
        or not 1 <= c["timeout"] <= 86400
        or not 1 <= c["header_mib"] <= 64
    ):
        raise ValueError()
    roots = c.get("roots")
    if not isinstance(roots, list) or not all(
        isinstance(root, str)
        and root.strip()
        and "\0" not in root
        and Path(root).expanduser().is_absolute()
        for root in roots
    ):
        raise ValueError("configured roots must be absolute local paths")
    incidents.validate_config(c)
    seed = (CODE / "rules/seed.json").read_bytes()
    if sha(seed) != "d507eac6ba8e5c595a923864670704a7625d1dc9b9cd9bf3c926b58f876af736":
        raise ValueError("rule integrity")
    active = BASE / "rules/active.json"
    if active.exists() and active.read_bytes() != seed:
        raise indicators.RuleError("bundled snapshot changed")
    rules = json.loads(seed)
    runtimes = c.get("runtime_versions", {})
    if (
        not isinstance(runtimes, dict)
        or len(runtimes) > 64
        or not all(
            isinstance(value, str)
            and re.fullmatch(indicators.NAME, key)
            and re.fullmatch(indicators.NAME, value)
            for key, value in runtimes.items()
        )
    ):
        raise ValueError("invalid runtime version map")
    versions = {"mavris": APP}
    for name in (
        "gguf-radar",
        "modelaudit",
        "safetensors",
        "gguf",
        "numpy",
        "onnx",
        "yara-python",
    ):
        try:
            versions[name] = version(name)
        except Exception:
            versions[name] = "missing"
    if (
        sha((CODE / "rules/radar.yar").read_bytes())
        != "21d1e5a53994d0402a3f4c271eccb12ef09cfebf7f7c5518ebc2e19de4753e87"
    ):
        raise ValueError("YARA rule drift")
    if args.update_rules and args.rules_file:
        supplement = indicators.install(db, args.rules_file, args.rules_sha256, now())
    else:
        supplement = indicators.current(db)
    if supplement:
        rules["supplement"] = supplement
    if args.update_rules or args.doctor:
        say(
            "Rules: bundled version",
            rules["version"],
            "campaign hashes",
            len(rules["hashes"]),
            "supplement",
            supplement["version"] if supplement else "none",
            "additional indicators",
            len(supplement["indicators"]) if supplement else 0,
        )
    if args.update_rules:
        if not active.exists():
            atomic(active, seed.decode())
        if supplement:
            say("Approved data SHA-256", supplement["digest"])
        return 0
    if args.doctor:
        say("MAVRIS · Verify before you infer.")
        say(versions)
        if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
            raise RuntimeError("registry check failed")
        if __package__:
            host.check_state_files(BASE)
            say("Private state permissions and registry quick_check OK")
        say(
            "Inspection: GGUF and Safetensors (including MLX packages); partial static checks for ONNX, NumPy, pickle and PyTorch. Coverage depends on representation and package completeness."
        )
        dependencies = dependency_status()
        if dependencies["state"] != "matched":
            say("Unapproved dependency environment", dependencies)
            raise ValueError("dependency drift")
        provider = isolation.capabilities(c["timeout"])
        say("Scanner controls", provider["state"], provider["verified"])
        if provider["state"] != "ready":
            raise RuntimeError("mandatory sandbox failed")
        probe = isolation.command(
            WORKER,
            "import yara,gguf_radar.hf_scanner,modelaudit.scanners.safetensors_scanner,gguf,safetensors,numpy,onnx",
        )
        with host.supervised_output(
            probe, isolation.environment(), BASE, None, min(30, c["timeout"]), {}
        ):
            pass
        say(
            "Dependency versions, YARA native files, imports, registry, rules and sandbox startup OK. No guarantee of containment."
        )
        return 0
    return run(BASE, args, c, versions, rules, db, config_digest=sha(raw_config))


def entry():
    try:
        sys.exit(main())
    except host.MacStateOverride:
        say("Unexpected macOS data directory. Check XDG_DATA_HOME and locate your existing registry before retrying. No state was selected.")
        sys.exit(40)
    except host.BindingError:
        say("Managed state binding mismatch. Restore the original home, data directory and registry before retrying.")
        sys.exit(40)
    except indicators.RuleError as e:
        say("Indicator verification failed:", e)
        sys.exit(40)
    except BrokenPipeError:
        os._exit(30)
    except KeyboardInterrupt:
        say("Interrupted; use --new to resume completed models")
        sys.exit(30)
    except Exception as e:
        say("Initialization or audit failure", type(e).__name__)
        sys.exit(40)


if __name__ == "__main__":
    entry()
