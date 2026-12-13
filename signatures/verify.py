"""Offline ADR-016 review only. Never installs, approves or activates a pack."""

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from packaging.version import Version

if __package__:
    from . import indicators, host
    from .indicators import require, RuleError
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
    import indicators
    import host
    from indicators import require, RuleError

LIMITS = {
    "manifest.json": 16384,
    "manifest.sig": 64,
    "indicators.json": indicators.LIMIT,
}
FIELDS = {
    "schema",
    "publisher",
    "pack",
    "version",
    "minimum_mavris",
    "created",
    "expires",
    "previous",
    "key_sha256",
    "license",
    "contents",
}
ID = r"[a-z0-9][a-z0-9._-]{0,62}"


def timestamp(value):
    require(
        type(value) is str
        and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value
        ),
        "invalid UTC timestamp",
    )
    try:
        return dt.datetime.fromisoformat(value)
    except ValueError:
        raise RuleError("invalid date") from None


def verify(files, *, publisher, pack, public_key, current_version, now, previous=None):
    """The caller supplies trust, application version, UTC time and prior checkpoint."""
    m, result = _envelope(
        files,
        publisher,
        pack,
        public_key,
        current_version,
        now,
        previous,
        schema=1,
        fields=FIELDS,
        limits=LIMITS,
        member="indicators.json",
    )
    validated = indicators.validate(
        files["indicators.json"], m["contents"]["indicators.json"]["sha256"]
    )
    require(
        validated["version"] == m["version"] and validated["indicators"],
        "empty or inconsistent supplement",
    )
    return dict(result, indicators=len(validated["indicators"]))


def _envelope(
    files,
    publisher,
    pack,
    public_key,
    current_version,
    now,
    previous,
    *,
    schema,
    fields,
    limits,
    member,
):
    require(files.keys() == limits.keys(), "unexpected pack members")
    for name, limit in limits.items():
        require(
            type(files[name]) is bytes and 0 < len(files[name]) <= limit,
            "invalid member size",
        )
    require(
        type(public_key) is bytes
        and len(public_key) == 32
        and len(files["manifest.sig"]) == 64,
        "invalid key or signature size",
    )
    raw = files["manifest.json"]
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            files["manifest.sig"], raw
        )
    except (ValueError, InvalidSignature):
        raise RuleError("invalid publisher signature") from None
    try:
        m = json.loads(raw.decode("utf-8"), object_pairs_hook=indicators.pairs)
    except (ValueError, RecursionError):
        raise RuleError("malformed manifest") from None
    require(type(m) is dict and m.keys() == fields, "unsupported manifest fields")
    require(type(m["schema"]) is int and m["schema"] == schema, "unsupported schema")
    require(
        all(type(s) is str and re.fullmatch(ID, s) for s in (publisher, pack))
        and (m["publisher"], m["pack"]) == (publisher, pack),
        "untrusted publisher or pack",
    )
    key_id = hashlib.sha256(public_key).hexdigest()
    require(m["key_sha256"] == key_id, "wrong publisher key identity")
    version = m["version"]
    require(type(version) is int and 1 <= version < 2**63, "invalid release version")
    if previous is None:
        require(version == 1 and m["previous"] is None, "expected first release")
    else:
        prior, digest = previous
        require(
            type(prior) is int
            and prior >= 1
            and type(digest) is str
            and re.fullmatch(indicators.DIGEST, digest)
            and version == prior + 1
            and m["previous"] == digest,
            "rollback or discontinuous history",
        )
    require(
        now.tzinfo is not None
        and timestamp(m["created"]) <= now < timestamp(m["expires"]),
        "not valid at supplied time",
    )
    minimum = m["minimum_mavris"]
    require(
        type(minimum) is str
        and re.fullmatch(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", minimum)
        and Version(current_version) >= Version(minimum),
        "incompatible application",
    )
    require(
        type(m["license"]) is str
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+-]{0,95}", m["license"]),
        "missing or unsupported license field",
    )
    data = files[member]
    contents = m["contents"]
    require(
        type(contents) is dict and set(contents) == {member},
        "unsupported content",
    )
    content = contents[member]
    require(
        type(content) is dict
        and set(content) == {"size", "sha256"}
        and type(content["size"]) is int
        and content["size"] == len(data),
        "invalid member descriptor",
    )
    require(
        hashlib.sha256(data).hexdigest() == content["sha256"], "member digest mismatch"
    )
    return m, dict(
        status="PENDING_REVIEW",
        publisher=publisher,
        pack=pack,
        version=version,
        manifest_sha256=hashlib.sha256(raw).hexdigest(),
        key_sha256=key_id,
        expires=m["expires"],
        license=m["license"],
    )


def read_pack(path):
    """Read three fixed regular files from one local directory, without extraction."""
    return _read_pack(path, LIMITS)


def _read_pack(path, limits):
    local = host.local_check()
    require(
        local(path) and not any(p.is_symlink() for p in reversed(path.parents)),
        "not a local pack path",
    )
    directory = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        before = os.fstat(directory)
        require(not host.placeholder(before), "placeholder directory")
        seen = set()
        with os.scandir(directory) as entries:
            for entry in entries:
                require(
                    entry.name in limits and entry.name not in seen,
                    "unexpected pack entry",
                )
                seen.add(entry.name)
        require(seen == limits.keys(), "incomplete pack")
        files = {}
        for name, limit in limits.items():
            require(local(path / name), "nonlocal member")
            initial = os.stat(name, dir_fd=directory, follow_symlinks=False)
            require(
                initial.st_dev == before.st_dev
                and initial.st_nlink == 1
                and 0 < initial.st_size <= limit,
                "invalid member",
            )
            identity = host.artifact_identity(initial)
            fd = os.open(
                name, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY, dir_fd=directory
            )
            with os.fdopen(fd, "rb") as f:
                require(
                    host.artifact_identity(os.fstat(fd)) == identity, "member changed"
                )
                files[name] = f.read(limit + 1)
                require(
                    len(files[name]) == initial.st_size
                    and host.artifact_identity(os.fstat(fd)) == identity,
                    "member changed",
                )
        after = path.lstat()
        require(
            os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns,
            "directory changed",
        )
        return files
    finally:
        os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--publisher", required=True)
    parser.add_argument("--pack", required=True)
    parser.add_argument(
        "--public-key",
        required=True,
        help="independently trusted Ed25519 public key, lowercase hex",
    )
    history = parser.add_mutually_exclusive_group(required=True)
    history.add_argument("--first", action="store_true")
    history.add_argument("--previous", nargs=2, metavar=("VERSION", "MANIFEST_SHA256"))
    args = parser.parse_args()
    try:
        require(re.fullmatch(indicators.DIGEST, args.public_key), "invalid public key")
        previous = None if args.first else (int(args.previous[0]), args.previous[1])
        if __package__:
            from . import audit
        else:
            import audit

        result = verify(
            read_pack(args.directory),
            publisher=args.publisher,
            pack=args.pack,
            public_key=bytes.fromhex(args.public_key),
            current_version=audit.APP,
            now=dt.datetime.now(dt.timezone.utc),
            previous=previous,
        )
    except (OSError, ValueError, RuntimeError, RuleError):
        print(
            "Rejected: unverified signature pack, history or environment",
            file=sys.stderr,
        )
        return 40
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
