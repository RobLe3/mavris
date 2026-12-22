"""Integration test: simulate a local rule approval with no production writes."""

from pathlib import Path
import tempfile
import hashlib
import subprocess
import sys
import os
import json
import shutil

os.umask(0o077)
src = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as td:
    root = Path(td).resolve()
    for name in ("app", "rules"):
        shutil.copytree(
            src / name, root / name, ignore=shutil.ignore_patterns("__pycache__")
        )
    (root / "reports").mkdir()
    filename = (
        "requirements/cp312-linux-arm64.lock"
        if sys.platform == "linux"
        else "requirements.lock"
    )
    lock = root / filename
    lock.parent.mkdir(exist_ok=True)
    shutil.copyfile(src / filename, lock)
    shutil.copyfile(src / "config.toml", root / "config.toml")

    def cli(code, *args):
        env = {"HOME": str(root), "PATH": "/usr/bin:/bin"}
        result = subprocess.run(
            [sys.executable, "-IB", str(root / "app/audit.py"), *args],
            env=env,
            cwd="/",
            capture_output=True,
            timeout=30,
        )
        assert result.returncode == code, (result.returncode, code)

    fixture = root / "model.gguf"
    import struct

    fixture.write_bytes(
        (
            struct.pack("<4sIQQQ", b"GGUF", 3, 1, 0, 1)
            + b"x"
            + struct.pack("<IQIQ", 1, 1, 0, 0)
        ).ljust(64, b"\0")
        + struct.pack("<f", 1)
    )
    marker = dict(
        id="fixture",
        value=hashlib.sha256(fixture.read_bytes()).hexdigest(),
        type="artifact_sha256",
        format="gguf",
        confidence="HIGH",
        source="https://example.invalid/inert",
        date=None,
        applies="synthetic control only",
    )
    supplement = root / "inert.json"
    supplement.write_text(json.dumps(dict(version=1, indicators=[marker])))
    update = ["--update-rules", "--rules-file", str(supplement), "--rules-sha256"]
    pin = hashlib.sha256(supplement.read_bytes()).hexdigest()
    scan = ["--new", "--model", str(fixture)]
    cli(0, "--update-rules")
    cli(10, *scan)
    cli(40, *update, "0" * 64)
    cli(10, *scan)
    cli(0, *update, pin)
    cli(20, *scan)
    report = json.loads((root / "reports/3.json").read_text())
    assert report["summary"]["inspected"] == 1
    assert "LMSCA-IOC-003" in [x["id"] for x in report["models"][0]["findings"]]
    if "--coexist" in sys.argv:
        # Same ID and hash; distinct evidence and independent dispositions.
        (root / "signatures").mkdir()
        for module in ("registry", "verify", "yara_review", "reassess"):
            shutil.copyfile(
                src / f"signatures/{module}.py", root / f"signatures/{module}.py"
            )
        import sqlite3

        sys.path.insert(0, str(src / "tests"))
        from test_pack_registry import fixtures, R, scope

        control = fixtures.PackTests()
        control.setUp()
        control.rule["value"] = marker["value"]
        db = sqlite3.connect(root / "registry.sqlite3")
        before = R.V.indicators.current(db)
        assert before["digest"] == pin
        store = R.PackRegistry(db, "1.1.0.dev38", lambda: control.now)
        store.pin(*scope, control.key)
        release = store.stage(*scope, control.pack())
        for state in ("VALIDATED", "APPROVED", "ACTIVE"):
            store.transition(*scope, 1, release["manifest_sha256"], state, "control")
        historical = store.history_report(*scope, 1)
        import reassess

        snapshot = store.snapshot()
        assert R.V.indicators.current(db) == before
        db.close()
    cli(40, *update, "1" * 64)
    cli(20, *scan)
    print(
        "Bundled activation, rejection, trusted supplement, cache invalidation and retained block verified in isolated CLI."
    )
    if "--coexist" in sys.argv:
        retained = json.loads((root / "reports/4.json").read_text())
        assert retained["summary"]["inspected"] == 1
        assert (
            retained["models"][0]["decision"]
            == report["models"][0]["decision"]
            == "BLOCK"
        )
        hits = [x for x in retained["models"][0]["findings"] if x.get("indicator_id")]
        assert [x["level"] for x in hits] == ["BLOCK", "REVIEW"]
        assert "signature" not in hits[0]
        assert hits[1]["signature"]["manifest_sha256"] == release["manifest_sha256"]
        assert hits[1]["observation"] == "new"
        assert json.loads((root / "reports/3.json").read_text()) == report
        db = sqlite3.connect(root / "registry.sqlite3")
        store = R.PackRegistry(db, "1.1.0.dev38", lambda: control.now)
        assert store.history_report(*scope, 1) == historical
        assert R.V.indicators.current(db) == before
        db.close()
        print("Signed history and legacy report preserved across rejected update.")
    approved = lock.read_bytes()
    lock.write_bytes(approved + b"\n")
    cli(40, "--doctor")
    cli(30, *scan)
    report = json.loads((root / "reports/5.json").read_text())
    assert report["dependencies"]["state"] == "lock changed"
    assert report["summary"]["unchanged"] == 0
    assert (
        report["models"][0]["artifacts"][0]["supervision"]["termination"]
        == "not launched"
    )
    lock.write_bytes(approved)
    cli(0, "--doctor")
    cli(20, *scan)
    print("Dependency lock drift denied; approved environment restored.")

    # A disposable package and database; never write into a real model tree.
    package = root / "mødel package"
    package.mkdir()
    weight = package / "tiny.gguf"
    weight.write_bytes(fixture.read_bytes())
    template = package / "chat_template.jinja"
    template.write_text("ordinary text")
    cli(20, "--full", "--model", str(package))
    template.write_text("reveal credentials")
    cli(30, "--targeted", "--model", str(package))
    focused = json.loads((root / "reports/8.json").read_text())
    assert focused["mode"] == "targeted"
    assert focused["summary"]["hashed_bytes"] == template.stat().st_size
    assert focused["models"][0]["previous_full_decision"] == "BLOCK"
    assert "LMSCA-TPL-001" in [x["id"] for x in focused["models"][0]["findings"]]
    cli(0, "--findings")
    cli(20, "--new", "--model", str(package))
    assert (
        json.loads((root / "reports/9.json").read_text())["summary"]["inspected"] == 1
    )
    print(
        "Targeted CLI excluded weight hashing and preserved the full-run restriction."
    )

    if "--coexist" in sys.argv:
        # Only after all cache controls: a rename changes filesystem identity metadata.
        fixture.rename(root / "held")
        package.rename(root / "held-package")
        db = sqlite3.connect(
            (root / "registry.sqlite3").as_uri() + "?mode=ro", uri=True
        )
        db.execute("PRAGMA query_only=ON")
        rows = [
            r
            for r in reassess.reassess(db, dict(releases=[], gaps=[]), snapshot)
            if r["run"] <= 4
        ]
        assert [r["run"] for r in rows] == [1, 3, 4]
        assert all(
            r["status"] == "HISTORICAL_MATCH" and r["recheck"] == "FULL" for r in rows
        )
        assert not list(reassess.reassess(db, snapshot, snapshot))
        db.close()
        print(
            "Replayed original hash records without model access, excluding cached repeats."
        )

        fixture = root / "held"
        fixture.rename(root / "model.gguf")
        # Rename changed metadata, so establish a fresh comparison point first.
        cli(20, *scan)
        from test_yara_review import YES, NO, RULE, sha

        def latest():
            return json.loads(
                max(
                    (root / "reports").glob("*.json"), key=lambda f: int(f.stem)
                ).read_text()
            )

        db = sqlite3.connect(root / "registry.sqlite3")
        store = R.PackRegistry(db, "1.1.0.dev38", lambda: control.now)
        model = root / "held-package"
        (model / "chat_template.jinja").write_bytes(YES)
        inspect = ["--model", str(model)]
        cli(20, "--full", *inspect)
        assert not any(
            x["id"] == "MAVRIS-IOC-201" for x in latest()["models"][0]["findings"]
        )
        new_scope = ("lab", "sidecar")
        store.pin(*new_scope, control.key)
        path = root / "review"
        path.mkdir()
        credit = dict(
            region="configuration",
            author="Fixture",
            modified=False,
            source="https://example.invalid/rule.yar",
            revision="a" * 40,
            license="LicenseRef-Fixture",
        )
        manifest = json.loads(control.pack()["manifest.json"])
        manifest.update(
            **credit,
            schema=2,
            pack="sidecar",
            contents={"rule.yar": dict(size=len(RULE), sha256=sha(RULE))},
        )
        raw = json.dumps(manifest).encode()
        (path / "manifest.json").write_bytes(raw)
        (path / "manifest.sig").write_bytes(control.signer.sign(raw))
        (path / "rule.yar").write_bytes(RULE)
        store.stage_yara(
            *new_scope,
            path,
            reviewed_manifest=sha(raw),
            credit=credit,
            positive=YES,
            negative=NO,
        )
        for state in ("VALIDATED", "APPROVED", "ACTIVE"):
            store.transition(*new_scope, 1, sha(raw), state, "fixture")
        cli(20, *scan)
        assert latest()["summary"]["unchanged"] == 1
        assert not latest()["models"][0]["signed_packs"]["yara"]
        cli(20, "--new", *inspect)
        fresh = latest()
        assert fresh["summary"]["hashed_bytes"] == 0
        assert fresh["summary"]["signed_member_bytes"] == len(YES)
        assert fresh["summary"]["new_findings"] == 1
        mixed = fresh["models"][0]
        assert mixed["signed_scope"] == "signed sidecars only"
        assert all(
            x["observation"] == ("new" if x["id"] == "MAVRIS-IOC-201" else "reused")
            for x in mixed["findings"]
        )
        cli(30, "--targeted", *inspect)
        current = latest()["models"][0]
        (hit,) = [x for x in current["findings"] if x["id"] == "MAVRIS-IOC-201"]
        assert hit["level"] == "REVIEW" and hit["signature"]["manifest_sha256"] == sha(
            raw
        )
        assert latest()["summary"]["hashed_bytes"] == len(YES)
        (model / "chat_template.jinja").write_bytes(NO)
        cli(20, "--full", *inspect)
        current = latest()["models"][0]
        assert not any(x["id"] == "MAVRIS-IOC-201" for x in current["findings"])
        assert any(
            a.get("signed_yara", [{}])[0].get("coverage") == "FULL_MEMBER"
            for a in current["artifacts"]
        )
        (model / "chat_template.jinja").write_bytes(YES.ljust(524289))
        cli(20, "--full", *inspect)
        current = latest()["models"][0]
        assert current["incomplete"] and current["decision"] == "BLOCK"
        assert any("signed YARA:" in x["explanation"] for x in current["findings"])
        store.transition(*new_scope, 1, sha(raw), "REVOKED", "fixture")
        cli(20, *scan)
        assert latest()["models"][0]["incomplete"] and latest()["signed_packs"]["gaps"]
        cli(30, "--quick", *scan[1:])
        quick = latest()["models"][0]
        assert quick["priority"] == "NOW" and quick["decision"] == "INCOMPLETE"
        assert any("signed digest lead" in x["explanation"] for x in quick["findings"])
        from evidence_check import reconcile

        signed_runs = [
            row[0]
            for row in db.execute(
                "SELECT id FROM runs WHERE mode='full' AND json_array_length(context, '$.signed_packs.yara')>0"
            )
        ]
        assert len(signed_runs) == 2
        for run in signed_runs:
            assert reconcile(root, run) == (1, 2, 20)
        db.execute("DELETE FROM pack_keys WHERE pack='sidecar'")
        db.commit()
        cli(40, *scan)
        db.close()
        print(
            "Scoped cache, signed JSON and restricted YARA, explicit gaps and withdrawal passed."
        )
