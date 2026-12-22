"""Nonfatal Mac offline setup controls, not a trace of all network attempts."""

import argparse
import json
import re
import secrets
import time
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import offline_cli
from mac_egress import SANDBOX


# Observe the installer parent's real launches without replacing Popen or
# changing the profile by default. Optional tracing adds only a deny message.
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
    if "tagged" in globals():
        argv[2] = tagged[stages[-1]]
sys.addaudithook(check)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
assert stages == ["venv", "install", "check", "doctor", "doctor"]
print("Verified sandbox prefixes for all three provisioning stages")
"""


def observe(stage, home, installer, *, tagged=None):
    env = dict(
        HOME=str(home),
        PATH=str(home / ".local/bin") + ":/usr/bin:/bin",
        MAVRIS_PYTHON=sys.executable,
    )
    if stage == "install":
        driver = f"profile={SANDBOX!r}\n" + DRIVER
        if tagged:
            driver = f"tagged={tagged!r}" + chr(10) + driver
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


def check_events(messages, tag):
    """Only port-zero capability checks are expected in the tested pip build."""
    stages = []
    pids = set()
    for message in messages:
        event = re.fullmatch(
            r"Sandbox: Python\(([0-9]+)\) deny\(1\) network-(outbound remote|bind local):\*:([0-9]+)\n"
            + re.escape(tag)
            + r"(before|venv|install|check|after)",
            message,
        )
        assert event, "Unexpected tagged event; review locally"
        pid, action, port, stage = event.groups()
        if stage in ("before", "after"):
            assert action == "outbound remote" and int(port) > 0
            assert pid not in pids
            pids.add(pid)
        else:
            assert action == "bind local" and port == "0", (
                "Unexpected provisioning network use"
            )
        stages.append(stage)
    assert stages == ["before"] * 6 + ["venv", "install"] + ["after"] * 6, (
        "Incomplete controls or unexpected network events",
        stages[:20],
    )


def trace_provisioning(stage, home, installer):
    if stage != "install":
        return observe(stage, home, installer)
    tag = "mavris" + secrets.token_hex(16)

    def profile(label):
        assert SANDBOX[2] == "(version 1)(allow default)(deny network*)"
        return (
            f'(version 1)(allow default)(deny network* (with message "{tag}{label}"))'
        )

    env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
    cmd = [
        "/usr/bin/log",
        "stream",
        "--style",
        "ndjson",
        "--level",
        "debug",
        "--predicate",
        f'process == "kernel" AND eventMessage CONTAINS "{tag}"',
    ]
    # The predicate is applied by log, not by reading a system-wide trace.
    with tempfile.TemporaryFile() as output:
        stream = subprocess.Popen(cmd, stdout=output, env=env)
        try:
            time.sleep(1)
            for label in ("before", "after"):
                assert stream.poll() is None
                offline_cli.loopback_controls(
                    None, sandbox=[*SANDBOX[:2], profile(label)], env=env, cwd=home
                )
                if label == "before":
                    profiles = {k: profile(k) for k in ("venv", "install", "check")}
                    result = observe(stage, home, installer, tagged=profiles)
            time.sleep(1)
            assert stream.poll() is None
        finally:
            stream.terminate()
            stream.wait(timeout=10)
        assert output.tell() < 1 << 20
        output.seek(0)
        events = []
        for line in output:
            if line.startswith(b"Filtering the log data"):
                continue
            events.append(json.loads(line)["eventMessage"])
        check_events(events, tag)
    print(
        "12 tagged control denials; two provisioning binds to port zero; no outbound denial observed",
        flush=True,
    )
    return result


def controls(root):
    env = dict(HOME=str(root), PATH="/usr/bin:/bin")
    for prefix in ((), SANDBOX, ()):
        offline_cli.loopback_controls(None, sandbox=prefix, env=env, cwd=root)


if __name__ == "__main__":
    if (
        not __debug__
        or sys.platform != "darwin"
        or not sys.flags.isolated
        or not os.geteuid()
    ):
        raise RuntimeError("Run as a normal Mac user with python3.12 -IB")
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("archive", type=Path)
    parser.add_argument("sha256")
    parser.add_argument(
        "--observe-provisioning",
        action="store_true",
        help="Observe only tagged provisioning sandbox denials in the live Mac log",
    )
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        controls(root)
        offline_cli.exercise(
            args.archive.resolve(strict=True),
            args.sha256,
            root,
            False,
            observe=trace_provisioning if args.observe_provisioning else observe,
        )
        controls(root)
