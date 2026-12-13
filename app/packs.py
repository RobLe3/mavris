"""Offline administration of reviewed packs in an initialized wheel registry."""

import argparse
from collections import Counter
import contextlib
import json
from pathlib import Path
import re
import sys

from . import audit, host, indicators
from .indicators import require

MOVES = dict(
    validate="VALIDATED", approve="APPROVED", activate="ACTIVE", revoke="REVOKED"
)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. See mavris signatures --help.\n")


def parse(argv):
    parser = Parser(
        prog="mavris signatures",
        allow_abbrev=False,
        description="Offline signed pack administration. No model approval or downloads.",
    )
    actions = parser.add_subparsers(dest="action", required=True)
    for action, purpose in (
        ("list", "Show active receipts, expired coverage and key fingerprints"),
        ("reassess", "Compare active rules against retained observations only"),
        ("pin", "Trust an independently verified Ed25519 public key for one scope"),
        ("rotate", "Replace a key and revoke its outstanding content"),
        ("stage", "Authenticate a JSON directory for review only"),
        (
            "stage-yara",
            "Test a signed rule with independently supplied review controls",
        ),
        ("history", "Show signed intake and recorded decisions for one release"),
        ("validate", "Record completion of independent content validation"),
        ("approve", "Record explicit approval of the reviewed release"),
        ("activate", "Use an approved release in future assessments"),
        ("revoke", "Withdraw a release without rolling back"),
        ("withdraw", "Veto a particular indicator in the active release"),
    ):
        p = actions.add_parser(
            action, help=purpose, description=purpose, allow_abbrev=False
        )
        if action in ("list", "reassess"):
            continue
        p.add_argument("publisher")
        p.add_argument("pack")
        if action in ("pin", "rotate"):
            p.add_argument(
                "public_key", help="64 lowercase hex characters; never a private key"
            )
            if action == "rotate":
                p.add_argument("previous_key_sha256")
        elif action in ("stage", "stage-yara"):
            p.add_argument("directory", type=Path)
            if action == "stage-yara":
                p.add_argument("digest", help="independently reviewed manifest SHA-256")
                p.add_argument(
                    "controls", type=Path, help="independent review directory"
                )
        else:
            p.add_argument("version", type=int)
            if action != "history":
                p.add_argument("digest", help="exact reviewed manifest SHA-256")
            if action == "withdraw":
                p.add_argument("indicator")
    return parser.parse_args(argv)


def execute(store, args, base):
    from . import registry, verify

    action = args.action
    if action in ("list", "reassess"):
        snapshot = store.snapshot()
        if action == "list":
            keys = []
            for publisher, pack, key in store.db.execute(
                "SELECT publisher,pack,public_key FROM pack_keys ORDER BY publisher,pack LIMIT 33"
            ):
                latest = store.prior((publisher, pack), 2**63 - 1)
                keys.append(
                    dict(
                        publisher=publisher,
                        pack=pack,
                        key_sha256=audit.sha(key),
                        latest_intake=latest,
                    )
                )
            return dict(keys=keys, **registry.receipts(snapshot))
        from . import reassess

        with host.read_file(base / "config.toml") as stream:
            config = stream.read((1 << 20) + 1)
        counts = Counter()
        hits = []
        for row in reassess.reassess(
            store.db, {"releases": [], "gaps": []}, snapshot, [config]
        ):
            counts[row["status"]] += 1
            if row["status"] == "HISTORICAL_MATCH" and len(hits) < 100:
                hits.append(
                    {
                        k: row[k]
                        for k in (
                            "publisher",
                            "pack",
                            "version",
                            "rule",
                            "run",
                            "artifact_index",
                            "manifest",
                            "recheck",
                        )
                    }
                )
        return dict(
            scope="HISTORICAL_ONLY",
            counts=counts,
            matches=hits,
            omitted_matches=counts["HISTORICAL_MATCH"] - len(hits),
            gaps=snapshot["gaps"],
        )
    scope = args.publisher, args.pack
    require(all(re.fullmatch(verify.ID, k) for k in scope), "invalid publisher or pack")
    for field in ("digest", "public_key", "previous_key_sha256"):
        if hasattr(args, field):
            require(
                re.fullmatch(indicators.DIGEST, getattr(args, field)),
                "invalid digest or key",
            )
    if hasattr(args, "version"):
        require(0 < args.version < 2**63, "invalid version")
    if action in ("pin", "rotate"):
        key = bytes.fromhex(args.public_key)
        store.pin(*scope, key, expected_old=getattr(args, "previous_key_sha256", None))
        return dict(
            event="PINNED" if action == "pin" else "ROTATED", key_sha256=audit.sha(key)
        )
    if action == "stage":
        return store.stage(*scope, verify.read_pack(args.directory))
    if action == "stage-yara":
        files = verify._read_pack(
            args.controls,
            {"credit.json": 4096, "positive.txt": 8192, "negative.txt": 8192},
        )
        credit = json.loads(
            files["credit.json"].decode("utf8"), object_pairs_hook=indicators.pairs
        )
        return store.stage_yara(
            *scope,
            args.directory,
            reviewed_manifest=args.digest,
            credit=credit,
            positive=files["positive.txt"],
            negative=files["negative.txt"],
        )
    if action == "history":
        return store.history_report(*scope, args.version)
    identity = (*scope, args.version, args.digest)
    if action == "withdraw":
        return store.revoke_indicator(
            *identity, args.indicator, "explicit local indicator withdrawal"
        )
    state = MOVES[action]
    store.transition(*identity, state, "explicit local " + action)
    return dict(status=state, version=args.version, manifest_sha256=args.digest)


def main(argv):
    args = parse(argv)
    require(not host.unsupported(host.environment()), "unsupported host")
    # Keep stdout JSON-only. Do not initialize a new registry on a typo.
    with contextlib.redirect_stdout(sys.stderr):
        audit.check_package()
    deps = audit.dependency_status()
    require(deps["state"] == "matched", "dependency verification failed")
    from platformdirs import PlatformDirs

    expected = PlatformDirs("mavris", appauthor=False).user_data_path
    legacy = Path.home() / ".local/share/model-audit"
    if sys.platform == "darwin":
        require(
            not legacy.is_symlink() and not legacy.exists(),
            "legacy state: signed management unavailable",
        )
    require(
        host.local_check()(expected)
        and expected.resolve() == expected
        and (expected / "registry.sqlite3").is_file(),
        "initialize a fresh wheel installation with --doctor first",
    )
    base = host.package_state(audit.CODE)
    require(base == expected, "state binding mismatch")
    with (base / "audit.lock").open("a") as lock:
        host.lock_exclusive(lock)
        with contextlib.closing(audit.dbopen(base)) as db:
            require(
                db.execute("PRAGMA quick_check").fetchone() == ("ok",),
                "registry integrity check failed",
            )
            _, store = audit.signed_store(db, deps)
            if store is None:
                if args.action == "list":
                    return dict(keys=[], releases=[], yara=[], gaps=[])
                require(args.action == "pin", "pin an independent public key first")
                from .registry import PackRegistry

                store = PackRegistry(db, audit.APP)
            return execute(store, args, base)
