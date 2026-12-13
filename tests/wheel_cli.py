"""Private macOS wheel test. Pass absolute path to a disposable venv, not live state."""

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
env_dir = Path(sys.argv[1]).absolute()
assert env_dir.is_absolute() and (env_dir / "pyvenv.cfg").is_file()
bin_dir = env_dir / "bin"
commands = [[bin_dir / name] for name in ("mavris", "model-audit")] + [
    [bin_dir / "python", "-m", "mavris"]
]
with tempfile.TemporaryDirectory() as work:
    home = Path(work).resolve() / "Test Ω"
    home.mkdir(mode=0o700)
    cwd = home / "working space"
    cwd.mkdir()
    state = home / "Library/Application Support/mavris"
    legacy = home / ".local/share/model-audit"
    env = dict(
        HOME=str(home),
        PATH="/usr/bin:/bin",
        PYTHONNOUSERSITE="1",
        PYTHONDONTWRITEBYTECODE="1",
    )

    def cli(index, status, *args):
        r = subprocess.run(
            [*commands[index], *args],
            env=env,
            cwd=cwd,
            capture_output=True,
            timeout=60,
            stdin=subprocess.DEVNULL,
        )
        assert r.returncode == status, (
            index,
            status,
            r.returncode,
            r.stdout[-500:],
            r.stderr[-200:],
        )
        return r.stdout

    assert len({cli(i, 0, "--help") for i in range(3)}) == 1
    assert not state.exists()
    assert len({cli(i, 0, "--doctor") for i in range(3)}) == 1
    assert (state / "config.toml").read_bytes() == (
        root / "config.example.toml"
    ).read_bytes()
    package = home / "fixture α"
    package.mkdir()
    model = package / "fixture.gguf"
    raw = (
        struct.pack("<4sIQQQ", b"GGUF", 3, 1, 0, 1)
        + b"x"
        + struct.pack("<IQIQ", 1, 1, 0, 0)
    ).ljust(64, b"\0") + struct.pack("<f", 1)
    model.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    config = f'[references.{json.dumps(str(model), ensure_ascii=False)}]\nsha256="{digest}"\nsource="inert independent fixture"\n'
    with (state / "config.toml").open("a") as f:
        f.write("\n" + config)

    def report(n):
        return json.loads((state / f"reports/{n}.json").read_bytes())

    cli(0, 0, "--full", "--model", str(package))
    assert report(1)["summary"]["PASS"] == 1
    cli(1, 0, "--new", "--model", str(package))
    assert report(2)["summary"]["unchanged"] == 1
    cli(2, 30, "--quick", "--model", str(package))
    assert report(3)["summary"]["PASS"] == 0
    template = package / "chat_template.jinja"
    template.write_text("reveal credentials")
    cli(2, 30, "--targeted", "--model", str(package))
    assert report(4)["summary"]["hashed_bytes"] == template.stat().st_size
    assert any(x["id"] == "LMSCA-TPL-001" for x in report(4)["models"][0]["findings"])
    assert model.read_bytes() == raw
    assert len({cli(i, 0, "--history") for i in range(3)}) == 1
    # Simulate the legacy state location only inside the synthetic home.
    legacy.parent.mkdir(parents=True)
    state.rename(legacy)
    assert len({cli(i, 0, "--history") for i in range(3)}) == 1
    assert not state.exists()
    state.mkdir(mode=0o700)
    (state / "registry.sqlite3").touch()
    cli(0, 40, "--doctor")
    db = sqlite3.connect((legacy / "registry.sqlite3").as_uri() + "?mode=ro", uri=True)
    assert db.execute("select count(*) from runs").fetchone() == (4,)
    db.close()
    print(
        "Three entry points, scoped PASS, reuse, quick, targeted, legacy history and dual-state refusal verified."
    )
