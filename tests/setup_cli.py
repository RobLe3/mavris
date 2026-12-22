"""Private setup exercise. Supply a reviewed wheel and local dependency directories."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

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
parser.add_argument("wheel", type=Path, nargs="?")
parser.add_argument("sources", nargs="*")
args = parser.parse_args()
if not __debug__:
    parser.error("Tests require assertions")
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
    prior = old_wheel.name.split("-")[1] if args.previous else "1.1.0.dev30"
    assert prior.encode() in startup
    root = home / "fixtures"
    root.mkdir()
    sample = root / "synthetic.gguf"
    sample.write_bytes(b"GGUF")
    run(["mavris", "--quick", "--model", sample], 30)
    before = run(["model-audit", "--history"])
    assert b"quick" in before
    report = state / "reports/1.json"
    assert json.loads(report.read_bytes())["mode"] == "quick"
    saved = report.read_bytes()
    config = state / "config.toml"
    custom = config.read_bytes() + b"\n# preserve test setting\n"
    config.write_bytes(custom)
    print(
        "Fresh wheel, conflict, bad digest, arbitrary cwd, doctor and quick OK",
        flush=True,
    )
    with (state / "audit.lock").open() as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for option in ("--upgrade", "--uninstall"):
            assert b"active" in run([*setup, option], 40)
    config.write_bytes(b"invalid TOML [")
    run([*setup, "--upgrade"], 40)
    assert current.readlink() == original and config.read_bytes() == b"invalid TOML ["
    config.write_bytes(custom)
    assert run(["mavris", "--history"]) == before
    print("Active lock and failed activation preserved earlier release", flush=True)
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
    print(
        "Interrupted staged upgrade restored prior state and removed staging",
        flush=True,
    )
    run([*setup, "--upgrade"])
    assert current.readlink() != original and (current.parent / original).is_dir()
    assert run(["mavris", "--history"]) == before
    doctor = run(["mavris", "--doctor"])
    for message in (
        b"1.1.0.dev30",
        b"match local wheel RECORD",
        b"state permissions and registry quick_check OK",
        b"GGUF and Safetensors",
        b"partial static checks",
    ):
        assert message in doctor
    assert run(["model-audit", "--doctor"]) == doctor
    assert config.read_bytes() == custom and report.read_bytes() == saved
    # Installed commands may not switch evidence stores when launched from
    # a different home or with a different data directory.
    alternate = home / "alternative Ω"
    alternate.mkdir(mode=0o700)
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
    package = current / "lib/python3.12/site-packages/mavris"
    extra = package / "unexpected.txt"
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
    notice = package / "NOTICE.md"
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
    (current / "bin/mavris").unlink()
    run([*setup, "--repair"])
    assert run(["model-audit", "--history"]) == before
    assert b"startup OK" in run(["mavris", "--doctor"])
    print(
        f"{prior} to dev30" if args.previous else "Same-version",
        "staged replacement, repair and history OK",
        flush=True,
    )
    marker = current.resolve() / "unmanaged.txt"
    marker.write_text("preserve")
    run([*setup, "--uninstall"])
    assert marker.read_text() == "preserve"
    assert all(not os.path.lexists(p) for p in (current, foreign, bindir / "mavris"))
    assert not marker.parent.joinpath("bin/mavris").exists()
    assert report.read_bytes() == saved and config.read_bytes() == custom
    assert sample.read_bytes() == b"GGUF" and (state / "registry.sqlite3").is_file()
    print(
        "Uninstall retained configuration, registry, reports, model and unmanaged marker"
    )
