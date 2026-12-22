"""Destructive test of disposable helper processes. Use a dedicated test Mac only.

The strict controls intentionally kill Python helpers and may trigger
multiple macOS crash dialogs. Never include this in routine desktop tests.
"""

import argparse
import errno
import select
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mac_egress import SANDBOX, offline_cli

# Test only. Make even an otherwise ignored connect_ex failure fatal.
STRICT = [
    *SANDBOX[:2],
    SANDBOX[2] + '(deny network-outbound (remote ip "*:*") (with send-signal SIGKILL))',
]

# Relay the exit status across two subprocess boundaries, like venv ->
# ensurepip -> pip. Do not rely on exception text or a generic failure.
RELAY = """
import subprocess,sys
r=subprocess.run([sys.executable,"-IB","-c",*sys.argv[1:]],timeout=8)
sys.exit(128-r.returncode if r.returncode < 0 else r.returncode)
"""


def controls(home, env):
    for host, family in (("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            tcp = kind == socket.SOCK_STREAM
            with socket.socket(family, kind) as listener:
                listener.settimeout(2)
                listener.bind((host, 0))
                if tcp:
                    listener.listen()
                probe = f"""
import socket,sys
with socket.socket({int(family)},{int(kind)}) as s:
    s.settimeout(2)
    a={listener.getsockname()!r}
    print("ready",flush=True)
    try:
        if {tcp}:
            rc=s.connect_ex(a)
            if rc: sys.exit(rc)
            s.sendall(b"fixture")
        else:
            s.sendto(b"fixture",a)
    except PermissionError as e:
        sys.exit(e.errno)
"""
                for prefix, expected in (
                    ([], 0),
                    (SANDBOX, errno.EPERM),
                    (STRICT, 128 + signal.SIGKILL),
                    ([], 0),
                ):
                    cmd = [*prefix, sys.executable, "-IB", "-c", RELAY, RELAY, probe]
                    r = subprocess.run(
                        cmd, cwd=home, env=env, capture_output=True, timeout=12
                    )
                    assert (
                        r.stdout == b"ready\n"
                        and r.returncode == expected
                        and not r.stderr
                    ), (r.returncode, r.stderr[-160:])
                    if not expected:
                        if tcp:
                            with listener.accept()[0] as peer:
                                peer.settimeout(2)
                                assert peer.recv(7, socket.MSG_WAITALL) == b"fixture"
                        else:
                            assert listener.recv(16) == b"fixture"
                    else:
                        assert not select.select([listener], [], [], 0.05)[0]
    print("Nested TCP/UDP controls on IPv4 and IPv6 passed", flush=True)


# Keep the real venv, ensurepip and pip processes. In the setup interpreter
# only, strengthen the three build profiles. Do not wrap either doctor:
# a nested sandbox would prevent worker isolation from starting.
DRIVER = """
import runpy,subprocess,sys
original=subprocess.Popen
steps=iter(["venv","install","check","doctor","doctor"])
def launch(cmd,*args,**kwargs):
    stage=next(steps)
    if stage=="doctor":
        assert len(cmd)==2 and cmd[0].name=="mavris" and cmd[1]=="--doctor"
    else:
        assert cmd[:3]==base and cmd[4:6]==["-IB","-m"]
        assert cmd[6]==("venv" if stage=="venv" else "pip")
        if stage!="venv": assert stage in cmd[7:]
        cmd=[*strict,*cmd[3:]]
    return original(cmd,*args,**kwargs)
subprocess.Popen=launch
sys.argv=sys.argv[1:]
runpy.run_path(sys.argv[0],run_name="__main__")
assert next(steps,None) is None
print("Provision tree complete")
"""


def observe(stage, home, installer):
    env = dict(
        HOME=str(home),
        PATH=str(home / ".local/bin") + ":/usr/bin:/bin",
        MAVRIS_PYTHON=sys.executable,
    )
    if stage == "install":
        controls(home, env)
        driver = f"base={SANDBOX!r}\nstrict={STRICT!r}\n" + DRIVER
        cmd = [sys.executable, "-IB", "-c", driver, installer, "--yes"]
    else:
        assert stage == "doctor"
        cmd = ["mavris", "--doctor"]
    r = subprocess.run(
        cmd, cwd=home, env=env, input=b"", capture_output=True, timeout=420
    )
    assert r.returncode == 0, (r.returncode, r.stderr[-300:])
    if stage == "install":
        assert b"Provision tree complete" in r.stdout
        print(
            "venv, pip install and pip check passed under strengthened profiles",
            flush=True,
        )
        controls(home, env)
    return r.stdout + r.stderr


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--allow-helper-crashes",
        action="store_true",
        required=True,
        help="Acknowledge deliberate sandbox kills and possible macOS crash dialogs.",
    )
    parser.add_argument("archive", type=Path)
    parser.add_argument("sha256")
    return parser.parse_args(argv)


if __name__ == "__main__":
    if not __debug__ or sys.platform != "darwin" or not sys.flags.isolated:
        raise RuntimeError("Run on Mac using python3.12 -IB with assertions enabled")
    args = parse_args(sys.argv[1:])
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        offline_cli.exercise(
            args.archive.resolve(strict=True),
            args.sha256,
            Path(tmp).resolve(),
            False,
            observe=observe,
        )
