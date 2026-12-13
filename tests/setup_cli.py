"""Private setup exercise. Supply a reviewed wheel and local dependency directories."""

import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

repo = Path(__file__).resolve().parents[1]
wheel = Path(sys.argv[1]).resolve(strict=True)
sources = [
    arg
    for path in sys.argv[2:]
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

    def run(cmd, code=0):
        proc = subprocess.run(
            cmd,
            cwd=home,
            env=env,
            timeout=420,
            capture_output=True,
            stdin=subprocess.DEVNULL,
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
    run(setup)
    assert current.is_symlink()
    original = current.readlink()
    assert b"startup OK" in run(["mavris", "--doctor"])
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
    run([*setup, "--upgrade"])
    assert current.readlink() != original and (current.parent / original).is_dir()
    assert run(["mavris", "--history"]) == before
    foreign.unlink()
    (current / "bin/mavris").unlink()
    run([*setup, "--repair"])
    assert run(["model-audit", "--history"]) == before
    assert b"startup OK" in run(["mavris", "--doctor"])
    print("Same-version staged replacement, repair and history OK", flush=True)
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
