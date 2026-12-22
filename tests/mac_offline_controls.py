"""Nonfatal Mac offline setup controls, not a trace of all network attempts."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import offline_cli
from mac_egress import SANDBOX


# Observe the installer parent's real launches without replacing Popen or
# changing the profile. Record stage labels only, not paths or environments.
DRIVER = """
import os, runpy, sys
stages = []
def check(event, args):
    if event != "subprocess.Popen":
        return
    exe, argv, _, _ = args
    cmd = list(map(os.fspath, argv))
    assert os.fspath(exe) == cmd[0]
    if len(cmd) == 2 and cmd[0].endswith("/bin/mavris") and cmd[1] == "--doctor":
        stages.append("doctor")
        return
    assert cmd[:3] == profile and cmd[4:6] == ["-IB", "-m"]
    if cmd[6] == "venv":
        stages.append("venv")
    else:
        assert cmd[6:10] == ["pip", "--isolated", "--disable-pip-version-check", "--no-cache-dir"]
        if cmd[10] == "install":
            assert {"--no-index", "--only-binary=:all:", "--require-hashes"} <= set(cmd)
        stages.append(cmd[10])
sys.addaudithook(check)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
assert stages == ["venv", "install", "check", "doctor", "doctor"]
print("Verified sandbox prefixes for all three provisioning stages")
"""


def observe(stage, home, installer):
    env = dict(
        HOME=str(home),
        PATH=str(home / ".local/bin") + ":/usr/bin:/bin",
        MAVRIS_PYTHON=sys.executable,
    )
    if stage == "install":
        driver = f"profile={SANDBOX!r}\n" + DRIVER
        cmd = [sys.executable, "-IB", "-c", driver, installer, "--yes"]
    else:
        assert stage == "doctor"
        cmd = ["mavris", "--doctor"]
    result = subprocess.run(
        cmd, cwd=home, env=env, input=b"", capture_output=True, timeout=420
    )
    assert result.returncode == 0, (result.returncode, result.stderr[-250:])
    if stage == "install":
        assert b"Verified sandbox prefixes" in result.stdout
        print("venv, pip install and pip check used the tested profile", flush=True)
    return result.stdout + result.stderr


def controls(root):
    env = dict(HOME=str(root), PATH="/usr/bin:/bin")
    for prefix in ((), SANDBOX, ()):
        offline_cli.loopback_controls(None, sandbox=prefix, env=env, cwd=root)


if __name__ == "__main__":
    if not __debug__ or sys.platform != "darwin" or not sys.flags.isolated or not os.geteuid():
        raise RuntimeError("Run as a normal Mac user with python3.12 -IB")
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("archive", type=Path)
    parser.add_argument("sha256")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        controls(root)
        offline_cli.exercise(
            args.archive.resolve(strict=True), args.sha256, root, False, observe=observe
        )
        controls(root)
