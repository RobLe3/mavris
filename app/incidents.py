"""Conservative, read-only correlation. A trace may support an event, never intent."""

import datetime
import hashlib
import json
import os
import re
from pathlib import Path

if __package__:
    from .discovery import regular
else:
    from discovery import regular

MAX_BYTES = 8 << 20
MAX_RECORDS = 4096
MAX_EVIDENCE = 100
EXECUTION = {"process_exec", "file_write", "connection", "persistence_change"}
EVENTS = EXECUTION | {"request", "load", "unload", "denied"}
RANK = ("UNKNOWN", "NOT_OBSERVED", "POSSIBLE", "CORRELATED", "CONFIRMED")
LOAD = re.compile(rb"\b(load(?:ed|ing)?|model_load|runner started)\b", re.I)


def token(value):
    return hashlib.sha256(value.encode()).hexdigest()[:20]


def unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("ambiguous record")
    return result


def timestamp(value):
    if not isinstance(value, str) or len(value) > 48:
        return None
    try:
        dt = datetime.datetime.fromisoformat(value)
        if dt.tzinfo is not None:
            return dt.astimezone(datetime.timezone.utc).isoformat()
    except (ValueError, OverflowError):
        pass
    return None


def ordered(*items):
    if any(x.get("invalid_time") for x in items):
        return False
    times = [x["time"] for x in items if x["time"] is not None]
    return times == sorted(times)


def local_lines(path):
    if path.resolve(strict=True) != path:
        raise ValueError("link")
    st = regular(path)
    with os.fdopen(
        os.open(path, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY), "rb"
    ) as f:
        if not os.path.samestat(st, os.fstat(f.fileno())):
            raise OSError()
        start = max(0, st.st_size - MAX_BYTES)
        if start:
            f.seek(start - 1)
            if f.read(1) != b"\n" and len(f.readline(65537)) > 65536:
                raise ValueError()
        while f.tell() < st.st_size:
            offset = f.tell()
            line = f.readline(min(65537, st.st_size - offset))
            if not line or len(line) > 65536:
                raise ValueError()
            yield offset, line
        if (
            not os.path.samestat(st, regular(path))
            or st.st_ctime_ns != os.fstat(f.fileno()).st_ctime_ns
        ):
            raise OSError("log changed")


def trace_record(line, digest, codes):
    entry = json.loads(line, object_pairs_hook=unique)
    if not isinstance(entry, dict):
        return None
    sid = entry.get("session")
    event = entry.get("event")
    if (
        not isinstance(sid, str)
        or not 1 <= len(sid) <= 256
        or not isinstance(event, str)
        or event not in EVENTS
    ):
        return None
    # Stable identity, never timestamps alone. A session switch breaks old links.
    model = entry.get("model_sha256")
    if model != digest:
        return ("reset", sid, None, None, None) if event in ("load", "unload") else None
    code = call = None
    if event not in ("load", "unload"):
        code = entry.get("finding")
        call = entry.get("call_id")
        if (
            not isinstance(code, str)
            or code not in codes
            or not isinstance(call, str)
            or not 1 <= len(call) <= 256
        ):
            return None
    if event in EXECUTION and (
        entry.get("success", True) is not True
        or entry.get("executed", True) is not True
        or entry.get("denied", False) is not False
        or entry.get("status", "success") not in ("success", "completed", "executed")
    ):
        event = (
            "denied"
            if entry.get("denied") is True or entry.get("status") == "denied"
            else "unverified execution report"
        )
    t = timestamp(entry.get("time"))
    data = dict(
        event=event,
        time=t,
        session=token(sid),
        finding=code,
        invalid_time=entry.get("time") is not None and t is None,
    )
    rid = entry.get("record_id")
    if isinstance(rid, str) and 1 <= len(rid) <= 256:
        data["record"] = token(rid)
    if call:
        data["call"] = token(call)
    return event, sid, code, call, data


# Only owner-selected, narrow sources; no discovery of personal histories or repositories.
HINT_KINDS = {
    "shell",
    "git",
    "unified",
    "endpoint",
    "agent",
    "opencode",
    "ollama",
    "lmstudio",
}
ACTIVITY = (
    ("load reference", LOAD),
    (
        "tool request reference",
        re.compile(rb"\b(tool_call|tool_request|function_call)\b", re.I),
    ),
    ("process reference", re.compile(rb"\b(exec|process_exec|spawn|execve)\b", re.I)),
    (
        "file change reference",
        re.compile(rb"\b(file_write|file_create|rename|unlink|file_modified)\b", re.I),
    ),
    (
        "connection reference",
        re.compile(rb"\b(connect|connection|network_connect)\b", re.I),
    ),
    (
        "persistence reference",
        re.compile(rb"\b(launchagents|launchctl|crontab|persistence_change)\b", re.I),
    ),
)
TIME_PATTERN = re.compile(
    rb"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)"
)


def native_hint(kind, line, match):
    # Never retain the command, log message, commit subject, host, or user.
    t = None
    iso = TIME_PATTERN.search(line)
    if iso:
        t = timestamp(iso.group().decode("ascii"))
    zsh = re.match(rb"^: ([0-9]{9,10}):[0-9]+;", line) if kind == "shell" else None
    reflog = (
        re.match(
            rb"^[0-9a-f]{40,64} [0-9a-f]{40,64} .*? ([0-9]{9,10}) [+-]\d{4}\t", line
        )
        if kind == "git"
        else None
    )
    epoch = zsh or reflog
    if epoch:
        try:
            t = datetime.datetime.fromtimestamp(
                int(epoch[1]), datetime.timezone.utc
            ).isoformat()
        except (ValueError, OverflowError, OSError):
            pass
    event = next((label for label, pat in ACTIVITY if pat.search(line)), None)
    if kind == "git":
        event = "git change reference"
    elif kind == "shell":
        event = "shell history entry; not proof of execution"
    if not event:
        return None
    return (
        "reference",
        None,
        None,
        None,
        dict(kind=kind, event=event, time=t, match=match),
    )


def validate_config(c):
    sources = c.get("incident_sources", [])
    traces = c.get("log_files", [])
    permissions = c.get("runtime_permissions", {})
    if (
        not isinstance(sources, list)
        or not isinstance(traces, list)
        or len(sources) + len(traces) > 32
    ):
        raise ValueError("incident sources")
    seen = set()
    for source in sources:
        if (
            not isinstance(source, dict)
            or set(source) != {"path", "kind"}
            or source["kind"] not in HINT_KINDS
        ):
            raise ValueError("incident source")
    for p in traces + [x["path"] for x in sources]:
        if (
            not isinstance(p, str)
            or not Path(p).expanduser().is_absolute()
            or "\0" in p
            or Path(p).expanduser() in seen
        ):
            raise ValueError("incident source path")
        seen.add(Path(p).expanduser())
    if not isinstance(permissions, dict) or not all(
        k in ("shell", "file_write", "network", "tools", "custom_code")
        and type(v) is bool
        for k, v in permissions.items()
    ):
        raise ValueError("runtime permission declaration")


def impact(finding, permissions):
    why = finding["behavior"].lower()
    if "disclose credentials" in why:
        needs = ("network", "tools")
        effect = "Possible disclosure if the process has access to sensitive data and an output channel."
    elif "download" in why or "external" in why:
        needs = ("network", "shell")
        effect = "Fetching content and executing it would require suitable runtime capabilities."
    elif "persistent" in why:
        needs = ("file_write", "shell")
        effect = "Potential configuration change if the target is writable."
    elif finding["id"].startswith("LMSCA-COD"):
        needs = ("custom_code", "shell")
        effect = "Code could act with loader or subprocess privileges if invoked."
    elif finding["id"].startswith("LMSCA-TPL"):
        needs = ("tools",)
        effect = "May affect generated instructions; a tool action also requires an agent to accept it."
    else:
        needs = ()
        effect = "No specific runtime action inferred from this finding."
    return dict(
        potential=effect,
        declared_capabilities={k: permissions.get(k, "unknown") for k in needs},
        basis="owner declarations only, not verified historical permissions",
    )


def read_source(path, artifact, codes, kind):
    digest = artifact["sha256"]
    key = digest.encode()
    local_path = os.fsencode(artifact["path"])
    records = []
    lines = 0
    for offset, line in local_lines(path):
        lines += 1
        if len(records) >= MAX_RECORDS:
            raise ValueError("matched event budget")
        item = None
        if kind == "trace":
            # Load transitions for other models are deliberately parsed but never reported.
            if not line.strip():
                continue
            try:
                item = trace_record(line, digest, codes)
            except (ValueError, UnicodeError, RecursionError):
                raise ValueError("invalid trace")
        elif key in line or local_path in line:
            item = native_hint(
                kind, line, "digest" if key in line else "path only; revision unknown"
            )
        if item:
            if item[-1] is not None:
                item[-1].update(source=str(path), offset=offset)
            records.append(item)
    return lines, records


def correlate(artifact, files, codes, logs, extra=()):
    best = {code: ("UNKNOWN", []) for code in codes}
    any_load = False
    requested = set()
    denied = set()
    direct = set()
    matched = 0
    hints = []
    lines = 0
    missed = []
    sources = {}

    def offer(code, status, chain):
        if (RANK.index(status), len(chain)) > (
            RANK.index(best[code][0]),
            len(best[code][1]),
        ):
            best[code] = (status, chain)

    for name in files:
        sources[Path(name).expanduser()] = "trace"
    for spec in extra:
        sources[Path(spec["path"]).expanduser()] = spec["kind"]
    for name in logs:
        sources.setdefault(Path(name).expanduser(), "runtime")
    for path, kind in sources.items():
        try:
            count, records = read_source(path, artifact, codes, kind)
        except (OSError, ValueError, RuntimeError):
            missed.append(str(path))
            continue
        lines += count
        # Identifiers are only unique within one export and one loading epoch.
        sessions = {}
        for event, sid, code, call, record in records:
            if event == "reset":
                sessions.pop(sid, None)
                continue
            matched += 1
            if event == "reference" and len(hints) < MAX_EVIDENCE:
                hints.append(record)
            if event in ("load", "reference"):
                if event == "load":
                    any_load = True
                    sessions[sid] = (record, {})
                for c in codes:
                    offer(c, "POSSIBLE", [record])
                continue
            if event == "unload":
                sessions.pop(sid, None)
                continue
            loaded, pending = sessions.setdefault(sid, (None, {}))
            action = (code, call)
            if event == "request":
                requested.add(code)
                if action in pending:
                    pending[action] = None
                    continue
                pending[action] = record
                if loaded and ordered(loaded, record):
                    offer(code, "CORRELATED", [loaded, record])
                else:
                    offer(code, "POSSIBLE", [record])
            elif event in ("denied", "unverified execution report"):
                if event == "denied":
                    denied.add(code)
                request = pending.get(action)
                pending[action] = None
                if loaded and request and ordered(loaded, request, record):
                    offer(code, "CORRELATED", [loaded, request, record])
                else:
                    offer(code, "POSSIBLE", [record])
            elif event in EXECUTION:
                direct.add(code)
                request = pending.get(action)
                pending[action] = None
                if loaded and request and ordered(loaded, request, record):
                    offer(code, "CONFIRMED", [loaded, request, record])
                elif request and ordered(request, record):
                    offer(code, "CORRELATED", [request, record])
                else:
                    offer(code, "POSSIBLE", [record])
    if not codes:
        raise ValueError("expected finding")
    evidence = []
    found = set()
    status = {}
    for code, (classification, chain) in sorted(
        best.items(), key=lambda x: -RANK.index(x[1][0])
    ):
        if classification == "UNKNOWN" and lines and not missed:
            classification = "NOT_OBSERVED"
        for record in chain:
            marker = (record["source"], record["offset"])
            if marker not in found:
                found.add(marker)
                evidence.append(record)
        status[code] = classification
    for hint in hints:
        if (hint["source"], hint["offset"]) not in found:
            evidence.append(hint)
    overall = max(status.values(), key=RANK.index)
    return dict(
        status=overall,
        by_finding=status,
        load_observed=any_load,
        request_findings=sorted(requested),
        denied_findings=sorted(denied),
        direct_event_findings=sorted(direct),
        execution_linked=overall == "CONFIRMED",
        evidence=evidence[:MAX_EVIDENCE],
        evidence_truncated=len(evidence) > MAX_EVIDENCE or len(hints) >= MAX_EVIDENCE,
        records_matched=matched,
        unreadable=missed,
        checked_logs=len(sources) - len(missed),
        attribution="exact artifact SHA-256 in recorded load"
        if any_load
        else "model revision not established",
        scope="Last 8 MiB per file. One best chain per finding; order is file offset, checked against available UTC timestamps. A recorded event does not establish authorization, intent or causation.",
    )
