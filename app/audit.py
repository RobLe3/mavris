import contextlib, argparse, datetime, fcntl, hashlib, html, http.client, json, os, re, resource, sqlite3, subprocess, sys, tempfile, time, tomllib
from pathlib import Path
from importlib.metadata import version

sys.path.insert(0, str(Path(__file__).resolve().parent))
from discovery import discover, regular, H

BASE = Path(__file__).resolve().parents[1]
APP = "1.0.0-rc4"
WORKER = Path(__file__).with_name("worker.py")
PROFILE = (
    "(version 1)(allow default)(deny network*)(deny file-write*)(deny process-fork)"
)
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


def reports(base, r):
    s = json.dumps(r, ensure_ascii=True, indent=2)
    dest = base / "reports" / str(r["run"])
    atomic(dest.with_suffix(".json"), s)
    body = (
        "<meta charset=utf-8><meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>LMSCA</title><style>body{font:16px system-ui;margin:4%;color:#163047}pre{white-space:pre-wrap;overflow-wrap:anywhere}summary{cursor:pointer;padding:1em;background:#eef5fa}details{margin:.5em}</style><h1>Local model audit</h1>"
        + html.escape(str(datetime.datetime.now().astimezone()))
        + "<pre>"
        + html.escape(json.dumps(r["summary"], indent=2))
        + "</pre>"
    )
    for m in r["models"]:
        body += (
            "<details><summary>"
            + html.escape(clean(m["decision"] + " · " + m["model"]))
            + "</summary><pre>"
            + html.escape(json.dumps(m, indent=2))
            + "</pre></details>"
        )
    atomic(
        dest.with_suffix(".html"),
        body
        + "<details><summary>Scope and versions</summary><pre>"
        + html.escape(
            json.dumps({k: v for k, v in r.items() if k != "models"}, indent=2)
        )
        + "</pre></details>",
    )
    say("Reports", dest.with_suffix(".html"), dest.with_suffix(".json"))


def identity(a):
    p = Path(a["path"])
    q = Path(a["physical"])
    if p.resolve(strict=True) != q:
        raise OSError("link identity")
    s = regular(q)
    return [
        s.st_dev,
        s.st_ino,
        s.st_size,
        s.st_mtime_ns,
        s.st_ctime_ns,
        s.st_blocks * 512,
        getattr(s, "st_birthtime", None),
    ]


def limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        resource.setrlimit(
            resource.RLIMIT_DATA, (1024**3, resource.getrlimit(resource.RLIMIT_DATA)[1])
        )
    except (ValueError, OSError):
        pass
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))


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
    for code, why, where, level in d["issues"]:
        if not re.fullmatch("[A-Z]{3}-[0-9]{3}", code) or level not in (
            "BLOCK",
            "REVIEW",
            "INCOMPLETE",
        ):
            raise ValueError()
    return d


@contextlib.contextmanager
def packing_input(payload):
    if not payload:
        yield subprocess.DEVNULL
        return
    if len(payload) > 1 << 20:
        raise ValueError("packing descriptor too large")
    with tempfile.TemporaryFile(dir=BASE) as data:
        data.write(payload)
        data.seek(0)
        yield data


def worker(a, c):
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/var/empty",
        "HF_HUB_OFFLINE": "1",
        "PROMPTFOO_DISABLE_TELEMETRY": "1",
        "NO_ANALYTICS": "1",
        "OPENBLAS_NUM_THREADS": "1",
        "OMP_NUM_THREADS": "1",
        "VECLIB_MAXIMUM_THREADS": "1",
    }
    cmd = [
        "/usr/bin/sandbox-exec",
        "-p",
        PROFILE,
        sys.executable,
        "-IB",
        str(WORKER),
        a["physical"],
        a["format"],
        str(
            c.get("sidecar_mib", 32)
            if a["format"] in ("text", "manifest", "index", "source")
            else c["header_mib"]
        ),
        Path(a["path"]).suffix.lower(),
    ]
    with (
        packing_input(c.get("_packing")) as source,
        subprocess.Popen(
            cmd,
            stdin=source,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            cwd=BASE,
            preexec_fn=limits,
        ) as p,
    ):
        import selectors

        buf = bytearray()
        until = time.monotonic() + c["timeout"]
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout, selectors.EVENT_READ)
                while True:
                    left = until - time.monotonic()
                    if left <= 0:
                        raise TimeoutError()
                    if not sel.select(min(1, left)):
                        rss = subprocess.check_output(
                            ["/bin/ps", "-o", "rss=", "-p", str(p.pid)], timeout=3
                        )
                        if int(rss) > 1024 * 1024:
                            raise MemoryError()
                        continue
                    b = os.read(p.stdout.fileno(), 65536)
                    if not b:
                        break
                    buf.extend(b)
                    if len(buf) > 32 << 20:
                        raise ValueError("worker output limit")
            if p.wait(timeout=5):
                raise ValueError("scanner exit")
            d = parse_result(buf)
            if not d["issues"]:
                checks = d["checks"]
                if "YARA_prefix_bytes" not in checks:
                    raise ValueError()
                if a["format"] in ("gguf", "safetensors") and not (
                    checks.get("structure")
                    and checks.get("ModelAudit", {}).get("success")
                ):
                    raise ValueError()
                if a["format"] == "gguf" and checks.get("Radar") != "CLEAN":
                    raise ValueError()
            if d["bytes"] != a["identity"][2]:
                raise ValueError("short hash")
            return d
        finally:
            if p.poll() is None:
                p.kill()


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
    templates = templates_from_config_text(name, raw.decode("utf8"))
    if not templates:
        raise ValueError("no upstream templates")
    return sorted(sha(x.encode()) for x in templates.values())


def runtime_logs():
    # Only ordinary top-level inference log files. Never read conversation stores.
    roots = [
        H / ".ollama/logs",
        H / ".lmstudio/server-logs",
        H / "Library/Logs/LM Studio",
        H / ".local/share/opencode/log",
    ]
    for root in roots:
        try:
            if root.resolve() != root:
                continue
            for path in sorted(root.glob("*.log"), reverse=True)[:5]:
                if not path.is_symlink():
                    yield str(path)
        except OSError:
            continue


def investigate(a, files, codes):
    # Explicit trusted local JSONL audit exports, never model-provided evidence paths.
    evidence = []
    loads = set()
    requests = set()
    executed = set()
    read = 0
    missed = []
    seen_logs = set()
    for name in [*files, *runtime_logs()]:
        if name in seen_logs:
            continue
        seen_logs.add(name)
        p = Path(name).expanduser()
        try:
            if p.resolve() != p:
                raise ValueError()
            regular(p)
            with os.fdopen(
                os.open(p, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY), "rb"
            ) as f:
                f.seek(max(0, p.stat().st_size - (8 << 20)))
                if f.tell():
                    f.readline(65536)
                while (off := f.tell()) >= 0:
                    line = f.readline(65537)
                    if not line:
                        break
                    if len(line) > 65536:
                        raise ValueError()
                    read += 1
                    digest_hit = a["sha256"].encode() in line
                    path_hit = os.fsencode(a["path"]) in line
                    if not (digest_hit or path_hit):
                        continue
                    if (
                        re.search(
                            rb"\b(load(?:ed|ing)?|model_load|runner started)\b",
                            line,
                            re.I,
                        )
                        and len(evidence) < 100
                    ):
                        evidence.append(
                            dict(
                                source=str(p),
                                offset=off,
                                event="possible load reference",
                                match="digest"
                                if digest_hit
                                else "path only; revision unknown",
                            )
                        )
                    if name not in files or not digest_hit:
                        continue
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(e, dict) or e.get("model_sha256") != a["sha256"]:
                        continue
                    sid = e.get("session")
                    event = e.get("event")
                    action = e.get("finding")
                    call = e.get("call_id")
                    if not isinstance(sid, str) or not sid:
                        continue
                    if event == "load":
                        loads.add(sid)
                    elif (
                        action in codes
                        and call
                        and event
                        in ("request", "process_exec", "file_write", "connection")
                    ):
                        k = (sid, action, call)
                        if event == "request":
                            requests.add(k)
                        elif k in requests and sid in loads:
                            executed.add(k)
                        else:
                            event = "unlinked execution record"
                    else:
                        continue
                    evidence.append(
                        dict(
                            source=str(p),
                            offset=off,
                            time=clean(e.get("time"))[:40],
                            session=sha(sid.encode())[:16],
                            event=event,
                            finding=action if action in codes else None,
                        )
                    )
        except Exception:
            missed.append(str(p))
    linked = [k for k in executed & requests if k[0] in loads]
    return dict(
        status="CONFIRMED"
        if linked
        else "CORRELATED"
        if executed & requests
        else "POSSIBLE"
        if evidence
        else "NOT_OBSERVED"
        if read
        else "UNKNOWN",
        load_observed=bool(loads),
        execution_linked=bool(linked),
        evidence=evidence[:100],
        unreadable=missed,
        checked_logs=len(seen_logs) - len(missed),
        scope="Last 8 MiB per configured trace. Confirmation concerns linked event only; authorization, intent and causality unknown.",
    )


def record(m, a, code, why, where="file", level="REVIEW"):
    if len(m["findings"]) >= 500 and level == "REVIEW":
        return
    m["findings"].append(
        dict(
            id="LMSCA-" + code,
            model=m["model"],
            artifact=a["path"],
            severity="HIGH"
            if level == "BLOCK" or code.startswith(("TPL", "PAY"))
            else "MEDIUM"
            if level == "REVIEW"
            else "LOW",
            confidence="CONFIRMED"
            if level == "BLOCK"
            else "HIGH"
            if level == "INCOMPLETE" or code.startswith("PRV")
            else "MEDIUM",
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


def provenance(m, a, c, args, rules):
    actual = a["sha256"]
    ref = c.get("references", {}).get(a["path"], {})
    expected = ref.get("sha256")
    source = ref.get("source")
    if args.online and "upstream" in ref:
        try:
            expected_templates = upstream_templates(ref["upstream"])
            matched = expected_templates == sorted(a["templates"].values())
            a["upstream_templates"] = dict(
                reference={
                    k: ref["upstream"][k] for k in ("repo", "revision", "filename")
                },
                digests=expected_templates,
                exact_text_match=matched,
            )
            if not matched:
                record(
                    m,
                    a,
                    "TPL-003",
                    "upstream template content differs; runtime-specific changes possible",
                )
        except Exception:
            gap(m, a, "immutable upstream template comparison unavailable")
    if args.online and ref.get("repo"):
        try:
            got = online(ref)
            if got:
                if expected and expected != got:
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
        verified=actual == expected,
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
    metadata = {}
    for a in files:
        name = relative(a)
        metadata.update(a.get("metadata", {}))
        templates.extend(a.get("templates", {}))
        match = re.search(r"-(\d{5})-of-(\d{5})", name)
        if match and not all(
            name[: match.start()] + f"-{i:05d}-of-" + name[match.start() + 10 :]
            in names
            for i in range(1, int(match[2]) + 1)
        ):
            gap(m, a, "missing shard")
        if "tensors" in a:
            validated.add(name)
        layout.update(a.get("tensors", {}))
        for t in a.get("tensors", {}):
            if t in seen:
                record(m, a, "STR-004", "duplicate tensor across shards", t, "BLOCK")
            seen[t] = name
    for a in files:
        if "index" in a:
            for t, n in a["index"].items():
                if n not in names:
                    gap(m, a, "missing indexed shard")
                    break
                if n not in validated:
                    gap(m, a, "indexed shard could not be validated")
                    break
                if seen.get(t) != n:
                    record(m, a, "STR-005", "tensor/index mismatch", t, "BLOCK")
                    break
            if set(seen) - set(a["index"]):
                record(m, a, "STR-006", "unindexed tensors")
        a["tensor_count"] = len(a.pop("tensors", {}))
        a.pop("index", None)
    if any(a["path"].endswith((".incomplete", ".download", ".partial")) for a in files):
        gap(m, files[0], "unfinished download marker; not an installed release")
    if len(templates) > 1:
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
            and group > 0
            and q.get("mode", "affine") == "affine"
        ):
            for key, (_, shape) in layout.items():
                if not key.endswith(".scales"):
                    continue
                prefix = key[:-7]
                local = {**q, **metadata.get("layer_overrides", {}).get(prefix, {})}
                bits, group = local.get("bits"), local.get("group_size")
                if (
                    type(bits) != int
                    or bits not in (1, 2, 3, 4, 5, 6, 8)
                    or type(group) != int
                    or group <= 0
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
    if not any(
        a["format"] not in ("text", "index", "source", "manifest") for a in files
    ):
        gap(m, files[0], "sidecar or manifest only; no model weights assessed")
    packing = None
    for a in sorted(files, key=lambda x: Path(x["path"]).name != "config.json"):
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
                token += (Path(a["path"]).suffix,)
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
            a.update(result)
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
            codes = {
                x["id"]
                for x in m["findings"]
                if x["artifact"] == a["path"]
                and not x["id"].startswith(("LMSCA-PRV", "LMSCA-COV"))
            }
            if codes:
                if args.investigate:
                    a["incident"] = investigate(a, c["log_files"], codes)
                    for finding in m["findings"]:
                        if finding["artifact"] == a["path"]:
                            finding["history"] = a["incident"]["status"]
                    if a["incident"]["evidence"]:
                        record(
                            m,
                            a,
                            "INC-001",
                            "linked records: " + a["incident"]["status"],
                        )
                else:
                    a["incident"] = {
                        "status": "UNKNOWN",
                        "recommendation": "--investigate with authorized logs",
                    }
            say("  hashed", a["bytes"], "bytes", a["checks"], a["numeric"]["mode"])
        except Exception as e:
            gap(m, a, "unreadable, changed or scanner failure: " + type(e).__name__)
    try:
        package(m)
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
    return decide(m)


def cli():
    p = argparse.ArgumentParser(
        prog="model-audit",
        description="Read-only static inspection. Recommendations only.",
    )
    modes = p.add_mutually_exclusive_group()
    for flag, helptext in {
        "history": "list audit runs",
        "findings": "latest unresolved findings",
        "update-rules": "activate bundled verified indicators",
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
    p.add_argument("--model", help="restrict to one artifact or directory")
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
    args = p.parse_args()
    if args.quick and (args.online or args.investigate or args.all_local):
        p.error("--quick is offline, scoped and not investigative")
    if args.model and (args.root or args.all_local):
        p.error("--model restricts scope; do not combine with extra roots")
    return args


def dbopen(base):
    db = sqlite3.connect(base / "registry.sqlite3")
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


def run(base, args, c, versions, rules, db):
    start = time.monotonic()
    groups, scope = discover(args, c, base)
    context = dict(
        scope=scope,
        versions=versions,
        rules=rules,
        policy=sha((base / "config.toml").read_bytes()),
        yara_sha256=sha((BASE / "rules/radar.yar").read_bytes()),
        environment=dict(python=sys.version.split()[0], platform=sys.platform),
        investigation=args.investigate,
        code=sha(b"".join(x.read_bytes() for x in sorted((base / "app").glob("*.py")))),
    )
    policy = sha(
        json.dumps(
            {**context, "scope": scope["runtime"]},
            sort_keys=True,
        ).encode()
    )
    mode = "inventory" if args.inventory else "incremental" if args.new else "full"
    quick = getattr(args, "quick", False)
    if quick:
        mode = "quick"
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
                ]
                for x in items
            }

        unchanged_metadata = bool(old and meta(files) == meta(old["artifacts"]))
        same = unchanged_metadata and row[0] == policy
        if quick:
            from triage import screen

            qrow = db.execute(
                "SELECT result FROM audits WHERE model=? AND run IN (SELECT id FROM runs WHERE mode='quick') ORDER BY run DESC LIMIT 1",
                (key,),
            ).fetchone()
            m = screen(
                key,
                files,
                old,
                json.loads(qrow[0]) if qrow else None,
                identity,
                record,
                counts,
                rules,
                c.get("references", {}),
            )
            if old and not same and m["priority"] == "NO_NEW_SIGNAL":
                counts["NO_NEW_SIGNAL"] -= 1
                counts["BEFORE_USE"] = counts.get("BEFORE_USE", 0) + 1
                m["priority"] = "BEFORE_USE"
                m["changes"] = "metadata or policy differs from last full assessment"
            say(m["priority"], "previous full:", m["previous_full_decision"])
        elif args.inventory:
            m = dict(
                model=key,
                artifacts=files,
                decision="INVENTORY",
                findings=[],
                incomplete=False,
            )
        elif args.new and same and can_reuse(old, files, c, args):
            m = old
            m["reuse"] = "metadata only; not reverified"
            m["changes"] = dict(
                previous=row[2],
                policy_changed=False,
                metadata_changed=False,
                content="not reverified",
            )
            if m["incomplete"]:
                counts["cached_incomplete"] = counts.get("cached_incomplete", 0) + 1
            m.setdefault("original_run", row[2])
            counts["unchanged"] += 1
        else:
            m = assess(key, files, args, c, rules, cache, counts)
            counts["inspected"] += 1
            m["reuse"] = "fresh attempt"
            hashes = lambda items: {x["path"]: x.get("sha256") for x in items}
            m["changes"] = (
                "first assessment"
                if not old
                else dict(
                    previous=row[2],
                    policy_changed=row[0] != policy,
                    metadata_changed=not unchanged_metadata,
                    changed_paths=sorted(
                        {
                            x
                            for x, v in hashes(files).items()
                            ^ hashes(old["artifacts"]).items()
                        }
                    ),
                    previous_decision=old["decision"],
                )
            )
        for x in m["findings"]:
            say(" ", x["id"], x["location"], x["explanation"])
            if x["id"] == "LMSCA-INC-001":
                counts["incidents"] += 1
        states.append(EXIT[m["decision"]])
        label = m["decision"] + (" + gaps" if m["incomplete"] else "")
        if sys.stdout.isatty():
            print("\033[1m" + label + "\033[0m")
        else:
            say(label)
        say(m.get("reuse", "not assessed"))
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
    counts["elapsed_seconds"] = round(time.monotonic() - start, 2)
    counts["exit"] = exitcode(states)
    reports(base, report)
    db.execute(
        "UPDATE runs SET status='finished',summary=? WHERE id=?",
        (json.dumps(counts), rid),
    )
    db.commit()
    if quick:
        say(
            "Triage only. NOW = investigate signals promptly; BEFORE_USE = full scan before use; NO_NEW_SIGNAL preserves prior restrictions. Run model-audit --full --model PATH"
        )
    say(counts)
    return counts["exit"]


def main():
    os.umask(0o077)
    args = cli()
    lock = open(BASE / "audit.lock", "a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    db = dbopen(BASE)
    if args.history:
        for row in db.execute(
            "SELECT id,started,mode,status,summary FROM runs ORDER BY id DESC"
        ):
            say(row)
        return 0
    if args.findings:
        for key, data in db.execute(
            "SELECT model,result FROM audits WHERE run IN (SELECT max(run) FROM audits WHERE run IN (SELECT id FROM runs WHERE mode IN ('full','incremental')) GROUP BY model)"
        ):
            for x in json.loads(data)["findings"]:
                say(key, x["id"], x["explanation"])
        return 0
    c = tomllib.loads((BASE / "config.toml").read_text())
    if (
        not 1 <= c.get("sidecar_mib", 32) <= 64
        or not 1 <= c["timeout"] <= 86400
        or not 1 <= c["header_mib"] <= 64
    ):
        raise ValueError()
    seed = (BASE / "rules/seed.json").read_bytes()
    if sha(seed) != "d507eac6ba8e5c595a923864670704a7625d1dc9b9cd9bf3c926b58f876af736":
        raise ValueError("rule integrity")
    active = BASE / "rules/active.json"
    if args.update_rules:
        atomic(active, seed.decode())
        say("Activated bundled pinned rules", sha(seed))
        return 0
    if active.exists() and active.read_bytes() != seed:
        raise ValueError()
    rules = json.loads(seed)
    versions = {"LMSCA": APP}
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
        sha((BASE / "rules/radar.yar").read_bytes())
        != "21d1e5a53994d0402a3f4c271eccb12ef09cfebf7f7c5518ebc2e19de4753e87"
    ):
        raise ValueError("YARA rule drift")
    if args.doctor:
        say(versions)
        for line in (BASE / "requirements.lock").read_text().splitlines():
            name, v = line.split()[0].split("==")
            if version(name) != v:
                raise ValueError("dependency drift")
        subprocess.run(
            [
                "/usr/bin/sandbox-exec",
                "-p",
                PROFILE,
                sys.executable,
                "-IB",
                "-c",
                "import yara,gguf_radar.hf_scanner,modelaudit.scanners.safetensors_scanner,gguf,safetensors,numpy,onnx",
            ],
            check=True,
            env={"PROMPTFOO_DISABLE_TELEMETRY": "1", "HOME": "/var/empty"},
            timeout=30,
        )
        say(
            "Dependency versions, imports, registry, rules and sandbox startup OK. No guarantee of containment."
        )
        return 0
    return run(BASE, args, c, versions, rules, db)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        os._exit(30)
    except KeyboardInterrupt:
        say("Interrupted; use --new to resume completed models")
        sys.exit(30)
    except Exception as e:
        say("Initialization or audit failure", type(e).__name__)
        sys.exit(40)
