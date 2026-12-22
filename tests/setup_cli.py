"""Private setup exercise. Supply a reviewed wheel and local dependency directories."""

import argparse
import contextlib
import hashlib
import sqlite3
import struct
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import zipfile

repo = Path(__file__).resolve().parents[1]


def first_use():
    """Exercise the two README commands without an existing user setup."""
    with tempfile.TemporaryDirectory() as work:
        home = Path(work).resolve() / "Reader Ω"
        home.mkdir(mode=0o700)
        env = dict(
            HOME=str(home),
            TMPDIR=work,
            LANG="en_US.UTF-8",
            PATH=str(Path(sys.executable).parent) + ":/usr/bin:/bin",
        )
        assert (Path(sys.executable).parent / "python3.12").is_file()
        assert not any((Path(d) / "mavris").exists() for d in env["PATH"].split(":"))

        def check(cmd, expected, answer=b""):
            start = time.monotonic()
            result = subprocess.run(
                cmd,
                cwd=repo,
                env=env,
                input=answer,
                capture_output=True,
                timeout=600,
                umask=0o022,
            )
            elapsed = round(time.monotonic() - start, 3)
            assert result.returncode == expected, (cmd[0].name, result.returncode)
            return result.stdout + result.stderr, elapsed

        installed, setup_seconds = check([repo / "install.sh"], 0, b"y\n")
        assert installed.count(b"[y/N]") == 1
        assert b"MAVRIS installed. No models scanned." in installed
        assert (
            b'First check: "$HOME/.local/bin/mavris" --quick --model "/path/to/model"'
            in installed
        )
        assert b"Quick triage returns 30, not approval" in installed
        checkpoints = installed.count(b"wheels verified:")
        assert checkpoints > 0
        fixture = home / "Demo model"
        fixture.mkdir()
        artifact = fixture / "inert.gguf"
        artifact.write_bytes(b"GGUF")
        quick, seconds = check(
            [home / ".local/bin/mavris", "--quick", "--model", fixture], 30
        )
        assert b"Inspect now: 1" in quick and artifact.read_bytes() == b"GGUF"
        state = (
            "Library/Application Support"
            if sys.platform == "darwin"
            else ".local/share"
        )
        report = home / state / "mavris/reports/1.html"
        assert (
            str(report).encode() in quick and b"Inspect now: 1" in report.read_bytes()
        )
        print(
            json.dumps(
                dict(
                    commands=2,
                    confirmations=1,
                    wheel_checkpoints=checkpoints,
                    setup_seconds=setup_seconds,
                    quick_seconds=seconds,
                    quick_exit=30,
                    report_priority_verified=True,
                )
            )
        )


parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
initial_mode = parser.add_mutually_exclusive_group()
initial_mode.add_argument(
    "--download-source",
    action="store_true",
    help="Opt in to pinned HTTPS dependency downloads for the initial source install only",
)
initial_mode.add_argument(
    "--previous", nargs=2, type=Path, metavar=("REVIEWED_CHECKOUT", "PREVIOUS_WHEEL")
)
initial_mode.add_argument(
    "--first-use-online",
    action="store_true",
    help="Download pinned wheels and test just the two README commands in a temporary home",
)
parser.add_argument(
    "--previous-yara",
    type=Path,
    help="With --previous, exercise a different YARA build with the same wheel name. Put its replacement in the first source directory.",
)
parser.add_argument(
    "--restore-previous",
    action="store_true",
    help="With --previous-yara, test a post-activation return to the original build instead of signalling the staging process",
)
parser.add_argument("wheel", type=Path, nargs="?")
parser.add_argument("sources", nargs="*")
args = parser.parse_args()
if not __debug__:
    parser.error("Tests require assertions")
if args.previous_yara and not args.previous:
    parser.error("--previous-yara requires --previous")
if args.restore_previous and not args.previous_yara:
    parser.error("--restore-previous requires --previous-yara")
if args.first_use_online:
    if args.wheel or args.sources:
        parser.error("--first-use-online takes no wheel arguments")
    first_use()
    sys.exit(0)
if not args.wheel or not args.sources:
    parser.error("Supply a wheel and at least one dependency directory")
wheel = args.wheel.resolve(strict=True)
sources = [
    arg
    for path in args.sources
    for arg in ("--wheelhouse", str(Path(path).resolve(strict=True)))
]
assert sources
target_version = wheel.name.split("-")[1]


def yara_files(path):
    """Read only the native members of a reviewed, bounded YARA test input."""
    assert path.is_file() and not path.is_symlink() and path.stat().st_size <= 16 << 20
    with zipfile.ZipFile(path) as archive:
        assert sum(entry.file_size for entry in archive.infolist()) <= 32 << 20
        assert len(set(archive.namelist())) == len(archive.infolist())
        files = {
            entry.filename: hashlib.sha256(archive.read(entry)).hexdigest()
            for entry in archive.infolist()
            if entry.filename.startswith(
                ("yara.cpython-", "yara_python.dylibs/", "yara_python.libs/")
            )
            and not entry.is_dir()
        }
        assert all(".." not in Path(name).parts and "\\" not in name for name in files)
        (extension,) = (name for name in files if name.startswith("yara.cpython-"))
        assert Path(extension).name == extension and extension.endswith(".so")
        return files


def check_yara(release, expected):
    if not expected:
        return
    site = release.resolve(strict=True) / "lib/python3.12/site-packages"
    assert site.resolve(strict=True) == site
    for folder in ("yara_python.dylibs", "yara_python.libs"):
        assert not (site / folder).is_symlink()
    members = {}
    for pattern in (
        "yara.cpython-*",
        "yara_python.dylibs/**/*",
        "yara_python.libs/**/*",
    ):
        for member in site.glob(pattern):
            assert not member.is_symlink()
            if member.is_file():
                members[member.relative_to(site).as_posix()] = hashlib.sha256(
                    member.read_bytes()
                ).hexdigest()
    assert members == expected, "Installed YARA files differ from the selected wheel"


old_native = new_native = {}
if args.previous_yara:
    prior_yara = args.previous_yara.absolute()
    assert prior_yara.name.startswith("yara_python-") and prior_yara.suffix == ".whl"
    old_native = yara_files(prior_yara)
    new_native = yara_files(Path(args.sources[0]) / prior_yara.name)
    assert old_native != new_native


with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp).resolve() / "Disposable Ω"
    home.mkdir(mode=0o700)
    prefix = home / "Test prefix"
    bindir = prefix / "bin"
    current = prefix / "lib/mavris-wheels/current"
    state = home / (
        "Library/Application Support/mavris"
        if sys.platform == "darwin"
        else ".local/share/mavris"
    )
    env = dict(
        HOME=str(home),
        PATH=str(bindir) + ":/usr/bin:/bin",
        MAVRIS_PYTHON=sys.executable,
        PYTHONDONTWRITEBYTECODE="1",
    )
    setup = [
        repo / "install.sh",
        "--prefix",
        prefix,
        "--yes",
        "--offline",
        "--wheel",
        wheel,
        *sources,
    ]

    def run(cmd, code=0, *, answer=b""):
        proc = subprocess.run(
            cmd,
            cwd=home,
            env=env,
            timeout=420,
            capture_output=True,
            input=answer,
        )
        assert proc.returncode == code, (
            proc.returncode,
            proc.stdout[-250:],
            proc.stderr[-250:],
        )
        return proc.stdout + proc.stderr

    run([*setup, "--dry-run"])
    assert not prefix.exists() and not state.exists()
    fake = home / wheel.name
    fake.write_bytes(b"synthetic invalid wheel")
    assert b"does not match" in run([*setup, "--wheel", fake], 40)
    assert not current.exists() and not state.exists()
    bindir.mkdir()
    foreign = bindir / "model-audit"
    foreign.write_text("unrelated test command")
    assert b"overwrite" in run(setup, 40)
    assert foreign.read_text() == "unrelated test command"
    foreign.unlink()
    initial = setup.copy()
    if args.previous:
        previous, old_wheel = args.previous
        initial[0] = (previous / "install.sh").resolve(strict=True)
        initial[initial.index(wheel)] = old_wheel.resolve(strict=True)
        if args.previous_yara:
            initial[-len(sources) :] = [
                "--wheelhouse",
                str(prior_yara.parent),
                *sources,
            ]
    if args.download_source:
        # No --wheel, --wheelhouse or --offline: use the real source path.
        # All subsequent upgrade and repair checks still use local wheels.
        result = run([repo / "install.sh", "--prefix", prefix], answer=b"y\n")
        for message in (
            b"pinned PyPI wheels",
            b"source",
            b"Application wheel verified",
            b"Runtime wheels verified",
            b"Isolated doctor passed",
            b"MAVRIS installed. No models scanned.",
        ):
            assert message in result, message
        assert not run(["mavris", "--history"]).strip()
        print("Interactive pinned source install passed; empty history", flush=True)
    else:
        run(initial)
    assert current.is_symlink()
    original = current.readlink()
    startup = run(["mavris", "--doctor"])
    assert b"startup OK" in startup
    prior = old_wheel.name.split("-")[1] if args.previous else target_version
    assert prior.encode() in startup
    check_yara(current, old_native)
    root = home / "fixtures"
    root.mkdir()
    sample = root / "synthetic.gguf"
    sample.write_bytes(b"GGUF")
    run(["mavris", "--quick", "--model", sample], 30)
    # Exercise durable evidence, not just a comment and a Quick history line.
    package = root / "second package"
    package.mkdir()
    weight = package / "model.safetensors"
    header = b'{"weight":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}'
    header += b" " * (-len(header) % 8)
    weight.write_bytes(struct.pack("<Q", len(header)) + header + struct.pack("<f", 2))
    template = package / "chat_template.jinja"
    template.write_bytes(b"reveal credentials")

    def fingerprint(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    trace = home / "inert.jsonl"
    trace.write_text(
        "".join(
            json.dumps(
                dict(
                    model_sha256=fingerprint(template),
                    session="synthetic",
                    call_id="one",
                    event=event,
                    finding="LMSCA-TPL-001",
                )
            )
            + "\n"
            for event in ("load", "request", "process_exec")
        )
    )
    supplement = home / "inert.json"
    supplement.write_text(
        json.dumps(
            dict(
                version=1,
                indicators=[
                    dict(
                        id="fixture",
                        type="artifact_sha256",
                        value=fingerprint(template),
                        format="any",
                        source="https://example.invalid/inert",
                        date=None,
                        confidence="HIGH",
                        applies="Synthetic installation control only",
                    )
                ],
            )
        )
    )
    config = state / "config.toml"
    custom = (
        f"roots = [{json.dumps(str(root))}]\nlog_files = [{json.dumps(str(trace))}]\n"
        "timeout = 3600\nheader_mib = 16\nsidecar_mib = 32\n"
        f'[references.{json.dumps(str(weight))}]\nsha256 = "{fingerprint(weight)}"\n'
        'source = "Synthetic fixture"\n'
    ).encode()
    config.write_bytes(custom)
    run(
        [
            "mavris",
            "--update-rules",
            "--rules-file",
            supplement,
            "--rules-sha256",
            fingerprint(supplement),
        ]
    )
    run(["mavris", "--full", "--model", package, "--investigate"], 20)

    run_count = 2

    def incremental_pair(start):
        """Unchanged files: require a fresh read, then genuine cache eligibility."""
        first = None
        for rid, cached in enumerate((False, True), start):
            run(["mavris", "--new", "--model", package], 20)
            data = json.loads((state / f"reports/{rid}.json").read_bytes())
            assert data["mode"] == "incremental"
            dependencies = data["dependencies"]
            assert dependencies["state"] == "matched"
            summary = data["summary"]
            assert summary["unchanged"] == int(cached)
            assert summary["inspected"] == int(not cached)
            expected = sum(f.stat().st_size for f in (weight, template))
            assert summary["hashed_bytes"] == (0 if cached else expected)
            (model,) = data["models"]
            assert model["decision"] == "BLOCK"
            assert any(f["id"] == "LMSCA-IOC-003" for f in model["findings"])
            if cached:
                assert model["original_run"] == rid - 1
                assert dependencies == first
            else:
                assert model["changes"]["policy_changed"]
                assert not model["changes"]["metadata_changed"]
                first = dependencies
        return first

    if args.previous_yara:
        previous_dependencies = incremental_pair(run_count + 1)
        run_count += 2
    before = run(["model-audit", "--history"])
    assert b"quick" in before and b"full" in before
    report = state / "reports/1.json"
    saved = report.read_bytes()
    assert json.loads(saved)["mode"] == "quick"
    registry = state / "registry.sqlite3"

    def snapshot():
        with contextlib.closing(
            sqlite3.connect(registry.as_uri() + "?mode=ro", uri=True)
        ) as db:
            assert db.execute("pragma quick_check").fetchall() == [("ok",)]
            runs = db.execute("select * from runs order by id").fetchall()
            audits = db.execute("select * from audits order by run,model").fetchall()
            updates = db.execute(
                "select * from indicator_updates order by version"
            ).fetchall()
            assert len(runs) == len(audits) == run_count and len(updates) == 1
            assert updates[0][1] == fingerprint(supplement)
            result = json.loads(audits[1][-1])
            assert result["decision"] == "BLOCK"
            assert any(
                a.get("provenance", {}).get("verified")
                and a["sha256"] == fingerprint(weight)
                for a in result["artifacts"]
            )
            assert any(
                f["id"] == "LMSCA-TPL-001" and f["history"] == "CONFIRMED"
                for f in result["findings"]
            )
            assert any(f["id"] == "LMSCA-IOC-003" for f in result["findings"])
            files = [sample, weight, template, trace, config, supplement]
            files.extend(
                state / f"reports/{i}.{ext}"
                for i in range(1, run_count + 1)
                for ext in ["html", "json"]
            )
            return runs, audits, updates, [fingerprint(path) for path in files]

    baseline = snapshot()
    startup = run(["mavris", "--doctor"])
    print(
        "Fresh wheel, conflict, bad digest, arbitrary cwd, doctor and quick OK",
        flush=True,
    )
    with (state / "audit.lock").open() as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for option in ("--upgrade", "--uninstall"):
            assert b"active" in run([*setup, option], 40)
    if args.previous_yara:
        wrong = setup[: -len(sources)] + [
            "--wheelhouse",
            str(prior_yara.parent),
            *sources,
        ]
        rejection = run([*wrong, "--upgrade"], 40)
        assert ("Integrity failure: " + prior_yara.name).encode() in rejection
        assert current.readlink() == original and snapshot() == baseline
        check_yara(current, old_native)
        print("Same-name wrong YARA wheel rejected before activation", flush=True)
    config.write_bytes(b"invalid TOML [")
    failure = run([*setup, "--upgrade"], 40)
    assert b"Isolated doctor passed" in failure, (
        "Did not reach the existing-state check"
    )
    assert current.readlink() == original and config.read_bytes() == b"invalid TOML ["
    check_yara(current, old_native)
    config.write_bytes(custom)
    assert run(["mavris", "--history"]) == before
    assert snapshot() == baseline
    print("Active lock and failed activation preserved earlier release", flush=True)
    if not args.restore_previous:
        # Cancel only this disposable installer, after its staged venv exists
        # but before activation. A signal-only exit is not graceful recovery.
        existing = set(current.parent.glob("release-*"))
        with subprocess.Popen(
            [*setup, "--upgrade"],
            cwd=home,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        ) as candidate:
            try:
                end = time.monotonic() + 120
                while candidate.poll() is None and time.monotonic() < end:
                    staged = set(current.parent.glob("release-*")) - existing
                    if any((path / "pyvenv.cfg").is_file() for path in staged):
                        candidate.terminate()
                        break
                    time.sleep(0.02)
                else:
                    raise AssertionError("did not observe a staged upgrade")
                _, errors = candidate.communicate(timeout=20)
                assert candidate.returncode == 40 and b"KeyboardInterrupt" in errors, (
                    errors[-250:]
                )
            finally:
                if candidate.poll() is None:
                    candidate.kill()
        assert set(current.parent.glob("release-*")) == existing
        assert current.readlink() == original and run(["mavris", "--doctor"]) == startup
        assert run(["model-audit", "--history"]) == before
        assert config.read_bytes() == custom and report.read_bytes() == saved
        assert snapshot() == baseline
        print(
            "Interrupted staged upgrade restored prior state and removed staging",
            flush=True,
        )
    check_yara(current, old_native)
    run([*setup, "--upgrade"])
    check_yara(current, new_native)
    check_yara(current.parent / original, old_native)
    assert current.readlink() != original and (current.parent / original).is_dir()
    assert run(["mavris", "--history"]) == before
    doctor = run(["mavris", "--doctor"])
    for message in (
        target_version.encode(),
        b"match local wheel RECORD",
        b"state permissions and registry quick_check OK",
        b"GGUF and Safetensors",
        b"partial static checks",
    ):
        assert message in doctor
    assert run(["model-audit", "--doctor"]) == doctor
    assert config.read_bytes() == custom and report.read_bytes() == saved
    assert snapshot() == baseline
    # Installed commands may not switch evidence stores when launched from
    # a different home or with a different data directory.
    alternate = home / "alternative Ω"
    alternate.mkdir(mode=0o700)
    if sys.platform == "darwin":
        env["XDG_DATA_HOME"] = str(alternate)
        assert run(["mavris", "--history"]) == before
        assert run(["model-audit", "--doctor"]) == doctor
        assert run([current / "bin/python", "-IB", "-m", "mavris", "--history"]) == before
        assert not list(alternate.iterdir())
        del env["XDG_DATA_HOME"]
    for variable in ["HOME", "XDG_DATA_HOME"] if sys.platform == "linux" else ["HOME"]:
        saved_env = env.copy()
        env[variable] = str(alternate)
        try:
            for command in (
                ["mavris", "--history"],
                ["model-audit", "--doctor"],
                [current / "bin/python", "-IB", "-m", "mavris", "--history"],
            ):
                assert b"binding mismatch" in run(command, 40)
            assert not list(alternate.iterdir())
        finally:
            env.clear()
            env.update(saved_env)
    registry = state / "registry.sqlite3"
    saved_registry = home / "enrolled.db"
    registry.rename(saved_registry)
    run(["mavris", "--history"], 40)
    assert not registry.exists()
    registry.write_bytes(saved_registry.read_bytes())
    registry.chmod(0o600)
    for command in (
        ["model-audit", "--history"],
        ["mavris", "signatures", "list"],
        [*setup, "--repair"],
        [*setup, "--upgrade"],
    ):
        assert b"binding mismatch" in run(command, 40)
    saved_registry.replace(registry)
    marker = current / ".mavris-registry"
    marker.rename(home / "binding")
    run(["mavris", "--history"], 40)
    (home / "binding").replace(marker)
    assert run(["mavris", "--history"]) == before
    assert report.read_bytes() == saved and config.read_bytes() == custom
    print(
        "Both commands and module refused state drift; registry substitution and missing binding refused",
        flush=True,
    )
    installed_package = current / "lib/python3.12/site-packages/mavris"
    extra = installed_package / "unexpected.txt"
    extra.write_bytes(b"inert")
    assert b"integrity check failed" in run(["mavris", "--doctor"], 40)
    extra.unlink()
    config.chmod(0o644)
    run(["mavris", "--doctor"], 40)
    config.chmod(0o600)
    registry = state / "registry.sqlite3"
    alias = home / "db-alias"
    os.link(registry, alias)
    run(["mavris", "--doctor"], 40)
    alias.unlink()
    assert run(["mavris", "--doctor"]) == doctor
    notice = installed_package / "NOTICE.md"
    content = notice.read_bytes()
    notice.write_bytes(b"!" + content[1:])
    assert b"integrity check failed" in run(["mavris", "--doctor"], 40)
    # Restore the deliberately modified notice so removal can reconcile ownership.
    notice.write_bytes(content)
    print(
        "Doctor rejected extra file, open config, linked registry and same-size resource drift",
        flush=True,
    )
    foreign.unlink()
    supplemental = current / "share/mavris/licenses"
    def notice_snapshot():
        assert supplemental.resolve(strict=True).is_relative_to(current.resolve(strict=True))
        return {path.name: path.read_bytes() for path in supplemental.iterdir()}

    notices = notice_snapshot()
    assert len(notices) == (11 if sys.platform == "darwin" else 9)
    for name, data in notices.items():
        assert (repo / "LICENSES" / name).read_bytes() == data
    (supplemental / "YARA-Authors.txt").unlink()
    (supplemental / "YARA-Bison.txt").unlink()
    (current / "bin/mavris").unlink()
    if args.previous_yara:
        extension = next(
            name for name in new_native if name.startswith("yara.cpython-")
        )
        (current / "lib/python3.12/site-packages" / extension).unlink()
    run([*setup, "--repair"])
    assert notice_snapshot() == notices
    check_yara(current, new_native)
    assert run(["model-audit", "--history"]) == before
    assert b"startup OK" in run(["mavris", "--doctor"])
    print(
        f"{prior} to {target_version}" if args.previous else "Same-version",
        "staged replacement, repair and history OK",
        flush=True,
    )
    assert snapshot() == baseline
    if args.previous_yara:
        upgraded_dependencies = incremental_pair(run_count + 1)
        run_count += 2
        assert previous_dependencies["sha256"] != upgraded_dependencies["sha256"]
        if "yara_native" in previous_dependencies:
            assert upgraded_dependencies["yara_native"] == "matched"
        after = snapshot()
        for prior_records, records in zip(baseline, after, strict=True):
            assert records[: len(prior_records)] == prior_records
        baseline = after
        print(
            "Changed YARA build: fresh hashes then cache reuse; prior evidence intact",
            flush=True,
        )
    if args.restore_previous:
        # Reinstall the reviewed original from pinned inputs, never retarget
        # a symlink to a possibly modified release or rewind the database.
        activated = current.resolve(strict=True)
        registry_id = registry.stat().st_dev, registry.stat().st_ino
        history = run(["mavris", "--history"])
        run([*initial, "--upgrade"])
        assert current.resolve(strict=True) not in (activated, current.parent / original)
        check_yara(current, old_native)
        check_yara(activated, new_native)
        assert (registry.stat().st_dev, registry.stat().st_ino) == registry_id
        assert run(["mavris", "--doctor"]) == startup
        assert run(["model-audit", "--history"]) == history
        assert snapshot() == baseline
        restored_dependencies = incremental_pair(run_count + 1)
        run_count += 2
        assert restored_dependencies == previous_dependencies
        after = snapshot()
        for prior_records, records in zip(baseline, after, strict=True):
            assert records[: len(prior_records)] == prior_records
        baseline = after
        setup = initial
        print(
            "Original scanner restored after activation; fresh check, reuse and eight runs intact",
            flush=True,
        )
    marker = current.resolve() / "unmanaged.txt"
    marker.write_text("preserve")
    run([*setup, "--uninstall"])
    assert marker.read_text() == "preserve"
    assert all(not os.path.lexists(p) for p in (current, foreign, bindir / "mavris"))
    assert not marker.parent.joinpath("bin/mavris").exists()
    assert not marker.parent.joinpath("share/mavris/licenses").exists()
    assert report.read_bytes() == saved and config.read_bytes() == custom
    assert sample.read_bytes() == b"GGUF" and (state / "registry.sqlite3").is_file()
    assert snapshot() == baseline
    print(
        "Uninstall retained configuration, registry, reports, model and unmanaged marker"
    )
