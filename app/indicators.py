"""Owner-pinned local data, never code. Source URIs are citations, not fetch targets."""

import datetime
import hashlib
import hmac
import json
import os
import re
import stat
from pathlib import Path
from urllib.parse import urlsplit

LIMIT = 1 << 20
DIGEST = r"[0-9a-f]{64}"
NAME = r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}"
REPO = NAME + "/" + NAME
FORMAT = frozenset(
    "gguf safetensors numpy pickle pytorch_zip onnx text source index manifest unknown any".split()
)
TYPES = {
    "artifact_sha256": ("IOC-003", DIGEST),
    "template_sha256": ("IOC-004", DIGEST),
    "payload_sha256": ("IOC-005", DIGEST),
    "publisher": ("IOC-006", NAME),
    "repository": ("IOC-007", REPO),
    "revision": ("IOC-008", REPO + r"@[a-f0-9]{40}"),
    "runtime": ("IOC-009", NAME + "@" + NAME),
}
TABLE = """CREATE TABLE IF NOT EXISTS indicator_updates (
    version INTEGER PRIMARY KEY,
    digest TEXT UNIQUE NOT NULL, approved_at TEXT NOT NULL, bundle BLOB NOT NULL
)"""


class RuleError(ValueError):
    """Uses constant errors: never copy untrusted source data into diagnostics."""


def require(ok, why="invalid indicator bundle"):
    if not ok:
        raise RuleError(why)


def pairs(items):
    data = dict(items)
    require(len(data) == len(items), "duplicate JSON key")
    return data


def validate(data, expected):
    require(len(data) <= LIMIT, "bundle exceeds 1 MiB")
    require(
        isinstance(expected, str)
        and re.fullmatch(DIGEST, expected)
        and hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected),
        "rule digest mismatch",
    )
    try:
        obj = json.loads(data.decode("utf8"), object_pairs_hook=pairs)
    except (ValueError, RecursionError) as exc:
        raise RuleError("invalid or duplicate-key JSON") from exc
    require(type(obj) is dict and set(obj) == {"version", "indicators"})
    require(type(obj["version"]) is int and 1 <= obj["version"] < 2**63)
    rules = obj["indicators"]
    require(type(rules) is list and len(rules) <= 2048)
    ids = set()
    seen = set()
    for item in rules:
        require(
            type(item) is dict
            and set(item)
            == {
                "id",
                "type",
                "value",
                "format",
                "source",
                "date",
                "confidence",
                "applies",
            }
        )
        require(
            all(
                type(v) is str and v.isascii() and v.isprintable()
                for k, v in item.items()
                if not (k == "date" and v is None)
            )
        )
        require(re.fullmatch(NAME, item["id"]) and item["id"] not in ids)
        ids.add(item["id"])
        kind = item["type"]
        require(kind in TYPES and re.fullmatch(TYPES[kind][1], item["value"]))
        require(item["format"] in FORMAT)
        if kind == "payload_sha256":
            require(item["format"] in ("gguf", "safetensors"))
        key = (kind, item["value"], item["format"])
        require(key not in seen, "duplicate indicator")
        seen.add(key)
        require(item["confidence"] in ("HIGH", "MEDIUM", "LOW"))
        require(0 < len(item["applies"].strip()) <= 240)
        require(
            len(item["source"]) <= 384
            and re.fullmatch(
                r"https://[a-zA-Z0-9.-]+/[a-zA-Z0-9._~/#%:+-]*", item["source"]
            )
        )
        require(urlsplit(item["source"]).hostname)
        if item["date"] is not None:
            try:
                date = datetime.date.fromisoformat(item["date"])
            except ValueError as exc:
                raise RuleError("invalid date") from exc
            require(date.isoformat() == item["date"])
    return obj


def current(db):
    db.execute(TABLE)
    row = db.execute(
        "SELECT version,digest,bundle FROM indicator_updates ORDER BY version DESC LIMIT 1"
    ).fetchone()
    if not row:
        return None
    version, digest, raw = row
    result = validate(raw, digest)
    require(result["version"] == version, "stored rule version mismatch")
    return {**result, "digest": digest}


def install(db, path, expected, stamp):
    path = Path(path).expanduser().absolute()
    require(path.resolve(strict=True) == path, "rule file must not traverse symlinks")
    st = path.lstat()
    require(
        stat.S_ISREG(st.st_mode)
        and not getattr(st, "st_flags", 0) & 0x40000000
        and st.st_size <= LIMIT,
        "expected a bounded local regular file",
    )
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as f:
        opened = os.fstat(f.fileno())
        require(stat.S_ISREG(opened.st_mode) and os.path.samestat(st, opened))
        data = f.read(LIMIT + 1)
        require(
            len(data) == st.st_size
            and st.st_ctime_ns == os.fstat(f.fileno()).st_ctime_ns
        )
    candidate = validate(data, expected)
    with db:
        previous = current(db)
        if previous and previous["digest"] == expected:
            return previous
        require(
            not previous or candidate["version"] > previous["version"],
            "a newer complete supplement is required",
        )
        db.execute(
            "INSERT INTO indicator_updates VALUES(?,?,?,?)",
            (candidate["version"], expected, stamp, data),
        )
    return {**candidate, "digest": expected}


def matches(a, ref, runtimes, rules):
    """Match identity as a lead only. Never pair a claimed revision with another repository."""
    candidates = {}

    def add(kind, value, where):
        if isinstance(value, str) and value:
            candidates.setdefault((kind, value), where)

    add("artifact_sha256", a.get("sha256"), "whole file")
    for key, digest in a.get("templates", {}).items():
        add("template_sha256", digest, key)
    for region in a.get("checks", {}).get("trailing_regions", []):
        add(
            "payload_sha256",
            region["sha256"],
            f"offset {region['offset']} length {region['length']}",
        )
    local = a.get("cache_claim", {})
    for repo, rev, source in (
        (ref.get("repo"), ref.get("revision"), "configured repository"),
        (local.get("repository"), local.get("revision"), "unverified cache identity"),
    ):
        if not isinstance(repo, str) or not re.fullmatch(REPO, repo):
            continue
        add("publisher", repo.split("/")[0], source)
        add("repository", repo, source)
        if isinstance(rev, str):
            add("revision", repo + "@" + rev, source)
    for name, version in runtimes.items():
        add("runtime", name + "@" + version, "owner-declared runtime version")
    for rule in rules.get("supplement", {}).get("indicators", []):
        if rule["format"] not in ("any", a["format"]):
            continue
        kind = rule["type"]
        where = candidates.get((kind, rule["value"]))
        if where is None:
            continue
        level = (
            "BLOCK"
            if kind.endswith("_sha256") and rule["confidence"] == "HIGH"
            else "REVIEW"
        )
        yield TYPES[kind][0], rule, where, level
