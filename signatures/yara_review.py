"""Private ADR-016 review gate. No production trust or activation."""

import base64
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile

if __package__:
    from . import audit as A
    from .indicators import require
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
    import audit as A
    from indicators import require

LIMIT = 512 << 10
# Fixed program. Candidate bytes and controls only travel on stdin.
WORKER = """
import sys, json, base64, time, resource, yara
payload=json.loads(sys.stdin.buffer.read((1<<20)+1))
start=time.perf_counter_ns()
rule=yara.compile(source=payload["source"],includes=False,error_on_warning=True)
compile_ns=time.perf_counter_ns()-start
def match(name):
    data=base64.b64decode(payload[name],validate=True)
    t=time.perf_counter_ns()
    hits=rule.match(data=data,timeout=2)
    elapsed=time.perf_counter_ns()-t
    if hits and (len(hits)!=1 or hits[0].rule!=payload["id"]):raise ValueError()
    return [bool(hits),len(data),elapsed]
positive=match("positive")
negative=match("negative")
passed=positive[0] and not negative[0]
sample=match("sample") if passed else None
rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
print(json.dumps(dict(positive=positive,negative=negative,sample=sample,compile_ns=compile_ns,
    peak_native=rss,version=yara.__version__)))
"""


def profile(source, expected):
    """Allow one literal-only YARA rule; do not strip comments or normalize bytes."""
    require(
        type(source) is bytes
        and 0 < len(source) <= 8192
        and hashlib.sha256(source).hexdigest() == expected,
        "unreviewed rule bytes",
    )
    text = source.decode("ascii")
    lines = text.split("\n")
    require(
        9 <= len(lines) <= 23
        and re.fullmatch(r"rule [A-Za-z_][A-Za-z0-9_]{0,62}", lines[0])
        and lines[1:3] == ["{", "    strings:"]
        and lines[-4:] == ["    condition:", "        all of them", "}", ""],
        "unsupported rule profile",
    )
    literals = set()
    for i, line in enumerate(lines[3:-4], 1):
        m = re.fullmatch(
            r"        \$s" + str(i) + r' = "([a-zA-Z0-9 ./_:@+-]{8,128})" ascii', line
        )
        require(m and m[1].strip() and m[1] not in literals, "unsupported literal")
        literals.add(m[1])
    return text, lines[0][5:]


def review(source, expected, positive, negative, *, region, data, size, timeout=10):
    """Run reviewer-supplied inert controls before one complete text member."""
    text, rule_id = profile(source, expected)
    require(region in ("source", "configuration"), "unsupported region")
    require(type(timeout) is int and 1 <= timeout <= 30, "invalid deadline")
    require(
        all(type(x) is bytes and 0 < len(x) <= 8192 for x in (positive, negative))
        and positive != negative,
        "invalid controls",
    )
    result = dict(
        rule=rule_id,
        sha256=expected,
        scope=region,
        coverage="INCOMPLETE",
        disposition=None,
        bytes_inspected=0,
        supervision={},
    )
    if (
        type(data) is not bytes
        or type(size) is not int
        or len(data) != size
        or not 0 < size <= LIMIT
    ):
        return dict(result, reason="missing, partial or oversized input")
    try:
        if "\x00" in data.decode("utf8"):
            return dict(result, reason="binary input")
    except UnicodeDecodeError:
        return dict(result, reason="non-UTF8 input")
    if A.dependency_status()["state"] != "matched":
        return dict(result, reason="dependency mismatch")
    isolation = A.isolation.capabilities(timeout)
    result["isolation"] = isolation
    if isolation["state"] != "ready":
        return dict(result, reason="isolation unavailable")
    payload = {"id": rule_id, "source": text}
    for key, value in (
        ("positive", positive),
        ("negative", negative),
        ("sample", data),
    ):
        payload[key] = base64.b64encode(value).decode("ascii")
    try:
        # The sandbox requires a read target. Grant the existing trusted worker
        # only; the rule cannot select arbitrary files or include other sources.
        cmd = A.isolation.command(A.isolation.WORKER, WORKER)
        with (
            tempfile.TemporaryDirectory() as work,
            A.host.supervised_output(
                cmd,
                A.isolation.environment(),
                work,
                json.dumps(payload).encode("ascii"),
                timeout,
                result["supervision"],
            ) as raw,
        ):
            metrics = json.loads(raw)
            require(
                type(metrics) is dict
                and set(metrics)
                == {
                    "positive",
                    "negative",
                    "sample",
                    "compile_ns",
                    "peak_native",
                    "version",
                }
                and metrics["version"] == A.version("yara-python")
                and all(
                    type(metrics[k]) is int and metrics[k] >= 0
                    for k in ("compile_ns", "peak_native")
                ),
                "bad worker metrics",
            )
            metrics["peak_kib"] = A.host.peak_kib(metrics.pop("peak_native"))
            for key, member in (
                ("positive", positive),
                ("negative", negative),
                ("sample", data),
            ):
                row = metrics[key]
                if key == "sample" and row is None:
                    continue
                require(
                    type(row) is list
                    and len(row) == 3
                    and type(row[0]) is bool
                    and type(row[1]) is int
                    and row[1] == len(member)
                    and type(row[2]) is int
                    and row[2] >= 0,
                    "bad worker result",
                )
            passed = metrics["positive"][0] and not metrics["negative"][0]
            require(passed == (metrics["sample"] is not None), "control mismatch")
        if not passed:
            return dict(result, reason="fixture mismatch", metrics=metrics)
        return dict(
            result,
            coverage="FULL_MEMBER",
            bytes_inspected=size,
            metrics=metrics,
            disposition="REVIEW" if metrics["sample"][0] else None,
        )
    except (ValueError, TypeError, OSError, MemoryError, RecursionError):
        return dict(result, bytes_inspected=None, reason="worker failed or timed out")


def review_directory(
    path,
    *,
    publisher,
    pack,
    public_key,
    now,
    previous,
    reviewed_manifest,
    region,
    positive,
    negative,
    data,
    size,
    timeout=10,
):
    """Authenticate schema 2 for testing only. Never hand a rule to the JSON registry."""
    files = read_pack(path)
    require(
        hashlib.sha256(files["manifest.json"]).hexdigest() == reviewed_manifest,
        "manifest does not match local review pin",
    )
    receipt = verify(
        files,
        publisher=publisher,
        pack=pack,
        public_key=public_key,
        current_version=A.APP,
        now=now,
        previous=previous,
    )
    require(receipt["region"] == region, "region mismatch")
    result = review(
        files["rule.yar"],
        receipt["rule_sha256"],
        positive,
        negative,
        region=region,
        data=data,
        size=size,
        timeout=timeout,
    )
    return dict(result, receipt=receipt)


LIMITS = {"manifest.json": 16384, "manifest.sig": 64, "rule.yar": 8192}
CREDIT = ("author", "modified", "revision", "source", "region", "license")


def read_pack(path):
    if __package__:
        from . import verify as V
    else:
        import verify as V

    return V._read_pack(path, LIMITS)


def verify(files, *, publisher, pack, public_key, current_version, now, previous):
    if __package__:
        from . import verify as V
    else:
        import verify as V

    m, receipt = V._envelope(
        files,
        publisher,
        pack,
        public_key,
        current_version,
        now,
        previous,
        schema=2,
        fields=V.FIELDS | {"region", "source", "revision", "author", "modified"},
        limits=LIMITS,
        member="rule.yar",
    )
    require(
        m["region"] in ("source", "configuration")
        and isinstance(m["source"], str)
        and re.fullmatch(
            r"https://[A-Za-z0-9.-]{1,128}/[A-Za-z0-9._~/#%:+-]{1,256}", m["source"]
        )
        and isinstance(m["revision"], str)
        and re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", m["revision"])
        and isinstance(m["author"], str)
        and m["author"].isascii()
        and m["author"].isprintable()
        and 0 < len(m["author"].strip()) <= 96
        and type(m["modified"]) is bool,
        "missing source record or wrong region",
    )
    checksum = m["contents"]["rule.yar"]["sha256"]
    _, rule_id = profile(files["rule.yar"], checksum)
    return {
        **receipt,
        **{k: m[k] for k in CREDIT},
        "rule_sha256": checksum,
        "rule": rule_id,
    }
