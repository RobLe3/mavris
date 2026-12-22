"""Nonfatal Mac offline setup controls, not a trace of all network attempts."""

import argparse
from functools import partial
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
import mac_egress
from mac_egress import SANDBOX


# In the tagged run only, enter the installed module under its own interpreter
# with an audit hook. Keep the two worker profiles intact except for log tags.
DOCTOR = """
import runpy,sys
tag=sys.argv.pop()
calls=[]
sockets=[]
def guard(event,args):
    if event.startswith("socket."):
        sockets.append(event)
    if event!="subprocess.Popen":
        return
    exe,argv,_,_=args
    if exe=="/usr/bin/sandbox-exec":
        i=argv.index("-p")+1
        assert argv[i].count("(deny network*)")==1
        mode="control" if argv[-1]=="restricted" else "imports"
        calls.append(mode)
        argv[i]=argv[i].replace("(deny network*)",f'(deny network* (with message "{tag}{mode}"))')
    elif exe==sys.executable and argv[-1]=="positive":
        calls.append("positive")
    else:
        assert exe=="/bin/ps" and argv[1:4]==["-o","rss=","-p"] and argv[4].isdigit()
sys.addaudithook(guard)
sys.argv=["mavris","--doctor"]
try:
    runpy.run_module("mavris",run_name="__main__",alter_sys=True)
finally:
    assert not sockets and calls==["positive","control","imports"],(calls,sockets)
    print("Doctor stages verified",flush=True)
"""

# Preserve the original invocation in the default (untagged) rehearsal.
DRIVER = """
import os, runpy, sys
stages = []
if "tagged" in globals():
    import subprocess
    original = subprocess.Popen
    def launch(cmd, *args, **kwargs):
        if len(cmd)==2 and cmd[1]=="--doctor":
            assert cmd[0].name=="mavris"
            label = "doctor"+str(stages.count("doctor")+1)
            cmd=[str(cmd[0].with_name("python")), "-IB", "-c", doctor, tag+label]
        return original(cmd,*args,**kwargs)
    subprocess.Popen=launch
def check(event, args):
    if event != "subprocess.Popen":
        return
    exe, argv, _, _ = args
    cmd = list(map(os.fspath, argv))
    assert os.fspath(exe) == cmd[0]
    if len(cmd) == 2 and cmd[0].endswith("/bin/mavris") and cmd[1] == "--doctor":
        stages.append("doctor")
        return
    if "tagged" in globals() and len(cmd)==5 and cmd[0].endswith("/bin/python"):
        assert cmd[1:4]==["-IB","-c",doctor] and cmd[4]==tag+"doctor"+str(stages.count("doctor")+1)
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


def observe(stage, home, installer, *, tagged=None, tag=None, trace_parent=False):
    env = dict(
        HOME=str(home),
        PATH=str(home / ".local/bin") + ":/usr/bin:/bin",
        MAVRIS_PYTHON=sys.executable,
    )
    if stage == "install":
        driver = f"profile={SANDBOX!r}\n" + DRIVER
        if tagged:
            driver = f"tagged={tagged!r}\ntag={tag!r}\ndoctor={DOCTOR!r}\n" + driver
        cmd = [sys.executable, "-IB", "-c", driver, installer, "--yes"]
    else:
        assert stage == "doctor"
        cmd = ["mavris", "--doctor"]
    if trace_parent:
        if stage == "install":
            output = mac_egress.trace(
                stage, home, sys.executable, driver, installer, "--yes"
            )
        else:
            python = home / ".local/lib/mavris-wheels/current/bin/python"
            output = mac_egress.trace(stage, home, python, mac_egress.DOCTOR)
    else:
        result = subprocess.run(
            cmd, cwd=home, env=env, input=b"", capture_output=True, timeout=420
        )
        assert result.returncode == 0, (result.returncode, result.stderr[-250:])
        output = result.stdout + result.stderr
    if stage == "install":
        assert b"Verified sandbox prefixes" in output
        if tagged:
            assert output.count(b"Doctor stages verified") == 2
        print("venv, pip install and pip check used the tested profile", flush=True)
    return output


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


def check_doctors(messages, tag):
    """Both doctor runs must show both restricted helpers and no IP egress."""
    assert len(messages) == 12, "Unexpected doctor event count"
    pids = set()
    for index, stage in enumerate(
        ("doctor1control", "doctor1imports", "doctor2control", "doctor2imports")
    ):
        start = 3 * index
        match = re.fullmatch(
            r"Sandbox: python3[.]12\(([0-9]+)\) deny\(1\) network-outbound /private/var/run/syslog\n"
            + re.escape(tag + stage),
            messages[start],
        )
        assert match, "Unexpected first worker event"
        pid = match[1]
        assert pid not in pids
        pids.add(pid)
        prefix = f"Sandbox: Python({pid}) deny(1) network-"
        assert messages[start + 1 : start + 3] == [
            prefix + action + "\n" + tag + stage
            for action in ("outbound /private/var/run/syslog", "bind local:*:0")
        ], "Unexpected worker network events"


def trace_provisioning(stage, home, installer, *, trace_parent=False):
    if stage != "install":
        return observe(stage, home, installer, trace_parent=trace_parent)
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
                    result = observe(
                        stage,
                        home,
                        installer,
                        tagged=profiles,
                        tag=tag,
                        trace_parent=trace_parent,
                    )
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
        check_doctors(events[8:-6], tag)
        check_events(events[:8] + events[-6:], tag)
    print(
        "12 tagged control denials; two provisioning binds; four restricted doctor helpers; no unexpected IP events",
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
        help="Observe tagged provisioning and doctor sandbox denials in the live Mac log",
    )
    parser.add_argument(
        "--trace-parent",
        action="store_true",
        help="Combine sandbox observation with scoped Xcode installer and doctor traces",
    )
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        controls(root)
        observer = observe
        if args.trace_parent or args.observe_provisioning:
            observer = partial(trace_provisioning, trace_parent=args.trace_parent)
        if args.trace_parent:
            mac_egress.trace("before", root, sys.executable, mac_egress.CONTROL)
        offline_cli.exercise(
            args.archive.resolve(strict=True),
            args.sha256,
            root,
            False,
            observe=observer,
        )
        if args.trace_parent:
            mac_egress.trace("after", root, sys.executable, mac_egress.CONTROL)
        controls(root)
