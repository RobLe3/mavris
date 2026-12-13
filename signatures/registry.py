"""ADR-016 transaction boundary. Caller supplies a trusted, private SQLite connection."""

from contextlib import contextmanager
import datetime as dt
import hashlib
import json
import re
import verify as V
from indicators import require, matches

# Same connection as the audit registry; no default path, network or key discovery.
TABLES = (
    """CREATE TABLE IF NOT EXISTS pack_receipts(
        event_id INTEGER PRIMARY KEY, public_key BLOB NOT NULL, app_version TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS pack_keys(
        publisher TEXT, pack TEXT, public_key BLOB NOT NULL,
        PRIMARY KEY(publisher,pack))""",
    """CREATE TABLE IF NOT EXISTS pack_releases(
        publisher TEXT, pack TEXT, version INTEGER, digest TEXT NOT NULL,
        manifest BLOB NOT NULL, signature BLOB NOT NULL, content BLOB NOT NULL,
        state TEXT NOT NULL, PRIMARY KEY(publisher,pack,version))""",
    """CREATE UNIQUE INDEX IF NOT EXISTS pack_one_active
        ON pack_releases(publisher,pack) WHERE state='ACTIVE'""",
    """CREATE TABLE IF NOT EXISTS pack_events(
        seq INTEGER PRIMARY KEY, stamp TEXT NOT NULL, publisher TEXT,pack TEXT,
        version INTEGER,digest TEXT,event TEXT NOT NULL,note TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS pack_impacts(
        event_id INTEGER PRIMARY KEY, previous TEXT, changes TEXT NOT NULL)""",
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def veto_key(rule):
    return "RULE_REVOKED:" + rule["type"] + ":" + sha(rule["value"].encode("ascii"))


class PackRegistry:
    def __init__(self, db, app_version, clock=lambda: dt.datetime.now(dt.timezone.utc)):
        self.db = db
        self.app_version = app_version
        self.clock = clock
        require(
            not db.in_transaction and getattr(db, "autocommit", None) is not True,
            "unsupported registry transaction mode",
        )
        with db:
            db.execute("BEGIN IMMEDIATE")
            for sql in TABLES:
                db.execute(sql)

    @contextmanager
    def transaction(self):
        require(not self.db.in_transaction, "uncommitted registry changes")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            now = self.clock()
            require(now.tzinfo is not None, "missing trusted time")
            self.now = now.astimezone(dt.timezone.utc)
            self.stamp = self.now.isoformat(timespec="microseconds")
            last = self.db.execute(
                "SELECT stamp FROM pack_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            require(not last or self.stamp >= last[0], "clock moved backwards")
            yield

    def event(self, scope, version, digest, state, note):
        require(
            type(note) is str
            and note.isascii()
            and note.isprintable()
            and 0 < len(note.strip()) <= 240,
            "invalid review note",
        )
        return self.db.execute(
            "INSERT INTO pack_events(stamp,publisher,pack,version,digest,event,note) VALUES(?,?,?,?,?,?,?)",
            (self.stamp, *scope, version, digest, state, note),
        ).lastrowid

    def key(self, scope):
        row = self.db.execute(
            "SELECT public_key FROM pack_keys WHERE publisher=? AND pack=?", scope
        ).fetchone()
        require(row is not None, "no trusted publisher for pack")
        return row[0]

    def pin(self, publisher, pack, public_key, *, expected_old=None):
        """Independent owner action; a candidate can never call this through import."""
        scope = publisher, pack
        require(
            all(type(s) is str and re.fullmatch(V.ID, s) for s in scope),
            "invalid scope",
        )
        require(
            type(public_key) is bytes and len(public_key) == 32,
            "expected raw public key",
        )
        with self.transaction():
            old = self.db.execute(
                "SELECT public_key FROM pack_keys WHERE publisher=? AND pack=?", scope
            ).fetchone()
            if old:
                require(
                    expected_old == sha(old[0]) and public_key != old[0],
                    "unexpected key change",
                )
                self.db.execute(
                    "UPDATE pack_keys SET public_key=? WHERE publisher=? AND pack=?",
                    (public_key, *scope),
                )
                self.event(scope, None, sha(public_key), "ROTATED", expected_old)
                # Key replacement withdraws prior content, never the high-water mark.
                for v, d in self.db.execute(
                    "SELECT version,digest FROM pack_releases WHERE publisher=? AND pack=? AND state IN ('PENDING_REVIEW','VALIDATED','APPROVED','ACTIVE')",
                    scope,
                ).fetchall():
                    self._change(scope, v, d, "REVOKED", "owner replaced publisher key")
            else:
                require(expected_old is None, "missing prior key")
                require(
                    self.db.execute("SELECT COUNT(*) FROM pack_keys").fetchone()[0]
                    < 32,
                    "scope budget exceeded",
                )
                self.db.execute(
                    "INSERT INTO pack_keys VALUES(?,?,?)", (*scope, public_key)
                )
                self.event(
                    scope, None, sha(public_key), "PINNED", "explicit local trust"
                )

    def prior(self, scope, before):
        row = self.db.execute(
            "SELECT version,digest FROM pack_releases WHERE publisher=? AND pack=? AND version<? ORDER BY version DESC LIMIT 1",
            (*scope, before),
        ).fetchone()
        return tuple(row) if row else None

    def verify(self, scope, files, prior):
        return V.verify(
            files,
            publisher=scope[0],
            pack=scope[1],
            public_key=self.key(scope),
            current_version=self.app_version,
            now=self.now,
            previous=prior,
        )

    def stage(self, publisher, pack, files):
        scope = publisher, pack
        try:
            return self._stage(scope, dict(files))
        except V.RuleError:
            if all(type(s) is str and re.fullmatch(V.ID, s) for s in scope):
                with self.transaction():
                    self.event(
                        scope, None, None, "REJECTED", "unverified release or history"
                    )
            raise

    def _stage(self, scope, files):
        with self.transaction():
            previous = self.db.execute(
                "SELECT version,digest FROM pack_releases WHERE publisher=? AND pack=? ORDER BY version DESC LIMIT 1",
                scope,
            ).fetchone()
            release = self.verify(scope, files, previous)
            identity = (*scope, release["version"], release["manifest_sha256"])
            self.db.execute(
                "INSERT INTO pack_releases VALUES(?,?,?,?,?,?,?,?)",
                (
                    *identity,
                    files["manifest.json"],
                    files["manifest.sig"],
                    files["indicators.json"],
                    "PENDING_REVIEW",
                ),
            )
            intake = self.event(
                scope, *identity[2:], "PENDING_REVIEW", "authenticated; not approved"
            )
            self.db.execute(
                "INSERT INTO pack_receipts VALUES(?,?,?)",
                (intake, self.key(scope), self.app_version),
            )
            return release

    def _change(self, scope, version, digest, state, note):
        impact = None
        if state in ("ACTIVE", "REVOKED", "EXPIRED"):
            active = self.db.execute(
                "SELECT version,digest,content,manifest FROM pack_releases WHERE publisher=? AND pack=? AND state='ACTIVE'",
                scope,
            ).fetchone()
            if state == "ACTIVE" or (active and active[0] == version):
                old = []
                uncertain = False
                if active:
                    try:
                        require(sha(active[3]) == active[1])
                        member = json.loads(active[3])["contents"]["indicators.json"]
                        old = V.indicators.validate(active[2], member["sha256"])[
                            "indicators"
                        ]
                    except (ValueError, TypeError, KeyError, RecursionError):
                        # Broken prior evidence must not prevent a withdrawal.
                        uncertain = True
                new = []
                if state == "ACTIVE":
                    new = json.loads(
                        self.db.execute(
                            "SELECT content FROM pack_releases WHERE publisher=? AND pack=? AND version=?",
                            (*scope, version),
                        ).fetchone()[0]
                    )["indicators"]
                impact = changes(self._effective(scope, old), new)
                impact["prior_unverified"] = uncertain
                if active and state == "ACTIVE":
                    self._change(
                        scope,
                        *active[:2],
                        "RETIRED",
                        "superseded by approved successor",
                    )
        result = self.db.execute(
            "UPDATE pack_releases SET state=? WHERE publisher=? AND pack=? AND version=? AND digest=?",
            (state, *scope, version, digest),
        )
        require(result.rowcount == 1, "unknown pack release")
        event_id = self.event(scope, version, digest, state, note)
        if impact is not None:
            self.db.execute(
                "INSERT INTO pack_impacts VALUES(?,?,?)",
                (
                    event_id,
                    active[1] if active else None,
                    json.dumps(impact, sort_keys=True),
                ),
            )

    def checked(self, scope, version, digest):
        raw = self.db.execute(
            "SELECT manifest,signature,content,state FROM pack_releases WHERE publisher=? AND pack=? AND version=? AND digest=?",
            (*scope, version, digest),
        ).fetchone()
        require(raw is not None and sha(raw[0]) == digest, "release identity mismatch")
        # A valid signature alone cannot replace missing local approval evidence.
        self._history(scope, version)
        release = self.verify(
            scope,
            dict(zip(("manifest.json", "manifest.sig", "indicators.json"), raw[:3])),
            self.prior(scope, version),
        )
        require(release["version"] == version, "stored version mismatch")
        return release, raw[3], json.loads(raw[2])

    def _effective(self, scope, rules):
        # The local veto follows an exact predicate, even if a later signed
        # release changes the ID, confidence or format. Never cross publishers.
        pending = {veto_key(rule) for rule in rules}
        events = self.db.execute(
            """SELECT event FROM pack_events
            WHERE publisher=? AND pack=? AND event GLOB 'RULE_REVOKED:*'""",
            scope,
        )
        for (key,) in events:
            pending.discard(key)
        return [r for r in rules if veto_key(r) in pending]

    def revoke_indicator(self, publisher, pack, version, digest, rule_id, note):
        """Withdraw a predicate in the active release without editing signed bytes."""
        scope = publisher, pack
        with self.transaction():
            _, state, content = self.checked(scope, version, digest)
            require(state == "ACTIVE", "expected active release")
            old = self._effective(scope, content["indicators"])
            target = next((r for r in old if r["id"] == rule_id), None)
            require(target is not None, "unknown or withdrawn indicator")
            event = self.event(scope, version, digest, veto_key(target), note)
            new = self._effective(scope, old)
            impact = changes(old, new)
            require(rule_id in impact["removed"], "withdrawal failed")
            impact["prior_unverified"] = False
            self.db.execute(
                "INSERT INTO pack_impacts VALUES(?,?,?)",
                (event, digest, json.dumps(impact, sort_keys=True)),
            )
            return impact

    def transition(self, publisher, pack, version, digest, state, note):
        """Local review decisions bind to exact manifest bytes, never just a version."""
        scope = publisher, pack
        with self.transaction():
            if state == "REVOKED":
                row = self.db.execute(
                    "SELECT state FROM pack_releases WHERE publisher=? AND pack=? AND version=? AND digest=?",
                    (*scope, version, digest),
                ).fetchone()
                require(
                    row and row[0] not in ("REVOKED", "EXPIRED"),
                    "unknown or withdrawn release",
                )
            else:
                _, old, content = self.checked(scope, version, digest)
                rules = content["indicators"]
                require(
                    self._effective(scope, rules) == rules,
                    "release contains withdrawn indicator",
                )
                require(
                    {
                        "PENDING_REVIEW": "VALIDATED",
                        "VALIDATED": "APPROVED",
                        "APPROVED": "ACTIVE",
                    }.get(old)
                    == state
                    and state is not None,
                    "invalid review transition",
                )
                latest = self.db.execute(
                    "SELECT max(version) FROM pack_releases WHERE publisher=? AND pack=?",
                    scope,
                ).fetchone()[0]
                require(version == latest, "superseded release")
            self._change(scope, version, digest, state, note)

    def history_report(self, publisher, pack, version):
        """One historical JSON-ready record. Never consult this to authorize use."""
        scope = publisher, pack
        with self.transaction():
            return self._history(scope, version)

    def _history(self, scope, version):
        publisher, pack = scope
        row = self.db.execute(
            """SELECT digest,manifest,signature,content,state FROM pack_releases
              WHERE publisher=? AND pack=? AND version=?""",
            (*scope, version),
        ).fetchone()
        require(row is not None, "unknown release")
        digest, manifest, signature, content, state = row
        require(sha(manifest) == digest, "historical digest mismatch")
        events = self.db.execute(
            """SELECT seq,stamp,event,note,digest FROM pack_events
            WHERE publisher=? AND pack=? AND version=? AND event NOT GLOB 'RULE_REVOKED:*'
            ORDER BY seq LIMIT 8""",
            (*scope, version),
        ).fetchall()
        require(
            events
            and len(events) <= 6
            and events[0][2] == "PENDING_REVIEW"
            and all(e[4] == digest for e in events)
            and events[-1][2] == state,
            "inconsistent release events",
        )
        chain = ["PENDING_REVIEW", "VALIDATED", "APPROVED", "ACTIVE", "RETIRED"]
        recorded = [e[2] for e in events]
        if recorded[-1] == "REVOKED":
            recorded.pop()
        elif recorded[-1] == "EXPIRED":
            require(recorded[-2:] == ["ACTIVE", "EXPIRED"], "invalid expiry")
            recorded.pop()
        require(recorded == chain[: len(recorded)], "invalid review history")
        seq, stamp = events[0][:2]
        context = self.db.execute(
            "SELECT public_key,app_version FROM pack_receipts WHERE event_id=?",
            (seq,),
        ).fetchone()
        require(context is not None, "historical verification receipt unavailable")
        key, app = context
        pin = self.db.execute(
            """SELECT digest FROM pack_events WHERE publisher=? AND pack=?
                     AND seq<? AND event IN ('PINNED','ROTATED') ORDER BY seq DESC LIMIT 1""",
            (*scope, seq),
        ).fetchone()
        require(pin and pin[0] == sha(key), "historical trust mismatch")
        result = V.verify(
            {
                "manifest.json": manifest,
                "manifest.sig": signature,
                "indicators.json": content,
            },
            publisher=publisher,
            pack=pack,
            public_key=key,
            current_version=app,
            now=dt.datetime.fromisoformat(stamp),
            previous=self.prior(scope, version),
        )
        require(result["version"] == version, "historical version mismatch")
        rules = json.loads(content)["indicators"]
        grouped = {}
        for rule in rules:
            grouped.setdefault(veto_key(rule), []).append(rule["id"])
        withdrawals = []
        end = next(
            (e[0] for e in events if e[2] in ("RETIRED", "EXPIRED", "REVOKED")), None
        )
        start = next((e[0] for e in events if e[2] == "ACTIVE"), None)
        for i, t, key, n, d in self.db.execute(
            """SELECT seq,stamp,event,note,digest FROM pack_events
            WHERE publisher=? AND pack=? AND version=? AND event GLOB 'RULE_REVOKED:*'
            ORDER BY seq""",
            (*scope, version),
        ):
            require(
                start
                and start < i
                and (not end or i < end)
                and d == digest
                and key in grouped,
                "invalid withdrawal evidence",
            )
            withdrawals.append(dict(seq=i, stamp=t, removed=grouped.pop(key), note=n))
        return dict(
            withdrawals=withdrawals,
            scope="HISTORICAL_ONLY",
            app_version=app,
            at_intake=result,
            last_recorded_state=state,
            rules=rules,
            events=[dict(seq=i, stamp=t, state=s, note=n) for i, t, s, n, _ in events],
        )

    def snapshot(self):
        """Verify active content again; a missing active release is a coverage gap."""
        result = {"releases": [], "gaps": []}
        with self.transaction():
            rows = self.db.execute("""SELECT k.publisher,k.pack,r.version,r.digest,r.manifest
                FROM pack_keys k LEFT JOIN pack_releases r ON
                  k.publisher=r.publisher AND k.pack=r.pack AND r.state='ACTIVE'
                ORDER BY k.publisher,k.pack LIMIT 33""").fetchall()
            require(len(rows) <= 32, "too many active scopes")
            for publisher, pack, version, digest, manifest in rows:
                scope = publisher, pack
                if version is not None:
                    require(sha(manifest) == digest, "corrupt active manifest")
                    if self.now >= V.timestamp(json.loads(manifest)["expires"]):
                        self._change(
                            scope, version, digest, "EXPIRED", "validity interval ended"
                        )
                    else:
                        release, _, content = self.checked(scope, version, digest)
                        original = content["indicators"]
                        effective = self._effective(scope, original)
                        if len(effective) != len(original):
                            result["gaps"].append(
                                dict(
                                    publisher=publisher,
                                    pack=pack,
                                    reason="local indicator withdrawal",
                                    removed=changes(original, effective)["removed"],
                                )
                            )
                        if not effective:
                            continue
                        content["indicators"] = effective
                        release["effective_indicators"] = len(effective)
                        result["releases"].append(
                            dict(release, status="ACTIVE", supplement=content)
                        )
                        continue
                result["gaps"].append(
                    dict(
                        publisher=publisher, pack=pack, reason="no valid active release"
                    )
                )
        return result


def changes(old, new):
    before = {r["id"]: r for r in old}
    after = {r["id"]: r for r in new}
    changed = {key for key in before.keys() & after.keys() if before[key] != after[key]}
    added = after.keys() - before.keys()
    removed = before.keys() - after.keys()
    affected = {
        mapping[key]["type"]
        for mapping in (before, after)
        for key in changed | added | removed
        if key in mapping
    }
    return dict(
        added=sorted(added),
        removed=sorted(removed),
        changed=sorted(changed),
        types=sorted(affected),
    )


def observations(snapshot, artifact, reference, runtimes):
    for release in snapshot["releases"]:
        for finding, rule, where, level in matches(
            artifact, reference, runtimes, release
        ):
            yield dict(
                publisher=release["publisher"],
                pack=release["pack"],
                version=release["version"],
                digest=release["manifest_sha256"],
                rule=rule["id"],
                finding=finding,
                where=where,
                level=level,
            )
