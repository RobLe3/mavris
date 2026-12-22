"""Local Xcode check of individual offline setup processes, never system-wide."""

import argparse
from collections import Counter
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
import offline_cli

# The child inherits neither the operator's state nor the trace output path
# as its home. Refuse to run if the profiler changed the requested HOME.
START = """
import os,sys,runpy
sys.stderr=sys.stdout
from pathlib import Path
home=Path(sys.argv.pop(1))
assert __debug__ and sys.flags.isolated and Path.home()==home
os.chdir(home)
os.umask(0o077)
print("parent-pid", os.getpid(), flush=True)
"""
CONTROL = """
import errno,socket,subprocess
with socket.socket() as listener:
    listener.settimeout(4)
    listener.bind(("127.0.0.1",0))
    address=listener.getsockname()
    with socket.socket() as failed:
        failed.settimeout(0.5)
        assert failed.connect_ex(address) in (errno.ECONNREFUSED,errno.EAGAIN,errno.ETIMEDOUT)
    listener.listen(2)
    with socket.create_connection(address, timeout=2):
        listener.accept()[0].close()
    subprocess.run([sys.executable,"-IB","-c",
        "import socket,sys;socket.create_connection(('127.0.0.1',int(sys.argv[1])),2).close()",
        str(address[1])],check=True,timeout=6)
    listener.accept()[0].close()
with socket.socket(type=socket.SOCK_DGRAM) as udp:
    udp.settimeout(2)
    udp.bind(("127.0.0.1",0))
    udp.sendto(b"fixture",udp.getsockname())
    assert udp.recv(10)==b"fixture"
"""
SETUP = """
sys.argv=sys.argv[1:]
runpy.run_path(sys.argv[0],run_name="__main__")
"""
DOCTOR = """
assert Path(sys.prefix).resolve().is_relative_to(home)
sys.argv=["mavris","--doctor"]
runpy.run_module("mavris",run_name="__main__",alter_sys=True)
"""
END = """
print("parent-complete",flush=True)
"""
EVENTS = {"socket", "connect", "connectx", "sendto", "sendmsg", "sendmsg_x"}


def counts(xml, pid):
    """Resolve Instruments IDs without retaining paths, call stacks or arguments."""
    names, processes = {}, {}
    total = Counter()
    for _, item in ET.iterparse(xml):
        if item.tag == "process" and item.get("id"):
            processes[item.attrib["id"]] = int(item.findtext("pid"))
        if item.tag == "syscall" and item.get("id"):
            names[item.attrib["id"]] = item.attrib["fmt"]
        if item.tag != "row":
            continue
        assert item[2].tag == "syscall" and item[4].tag == "process"
        assert processes[item[4].get("ref") or item[4].attrib["id"]] == pid
        name = names[item[2].get("ref") or item[2].attrib["id"]]
        total[name.removeprefix("sys_").removesuffix("_nocancel")] += 1
        item.clear()
    assert total["open"] and total["read"] and total["write"]
    return total


def trace(stage, home, python, body, *args):
    with tempfile.TemporaryDirectory(dir=home.parent) as tmp:
        folder = Path(tmp)
        output = folder / "stdout"
        archive = folder / "target.trace"
        xml = folder / "calls.xml"
        env = dict(
            PATH="/usr/bin:/bin",
            HOME=str(folder),
            DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer",
        )

        def xc(*options):
            result = subprocess.run(
                ["/usr/bin/xcrun", "xctrace", *options],
                cwd=folder,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=250,
            )
            if result.returncode:
                raise RuntimeError(
                    f"{stage} xctrace {options[0]} failed: {result.returncode}"
                )

        xc(
            "record",
            "--no-prompt",
            "--instrument",
            "System Call Trace",
            "--time-limit",
            "180s",
            "--output",
            archive,
            "--target-stdout",
            output,
            "--env",
            "HOME=" + str(home),
            "--launch",
            "--",
            python,
            "-IB",
            "-c",
            START
            + "try:\n"
            + "".join("    " + s + "\n" for s in body.splitlines())
            + "except SystemExit as exc:\n    if exc.code not in (0,None):raise\n"
            + END,
            home,
            *args,
        )
        lines = output.read_bytes().splitlines(keepends=True)
        assert (
            lines[0].startswith(b"parent-pid ")
            and lines[-1].strip() == b"parent-complete"
        ), stage
        pid = int(lines[0].split()[1])
        xc(
            "export",
            "--input",
            archive,
            "--xpath",
            '/trace-toc/run[@number="1"]/data/table[@schema="syscall"]',
            "--output",
            xml,
        )
        calls = counts(xml, pid)
        observed = {key: calls[key] for key in sorted(EVENTS) if calls[key]}
        print(stage, calls.total(), "parent calls;", observed, flush=True)
        if body == CONTROL:
            assert observed == {"socket": 4, "connect": 2, "sendto": 1}
            assert calls["accept"] == 2  # child connected but was not traced
        else:
            assert not observed, "Unexpected socket or egress event: review locally"
        return b"".join(lines[1:-1])


def observe(stage, home, installer):
    if stage == "install":
        trace("before", home, sys.executable, CONTROL)
        return trace(stage, home, sys.executable, SETUP, installer, "--yes")
    assert stage == "doctor"
    python = home / ".local/lib/mavris-wheels/current/bin/python"
    result = trace(stage, home, python, DOCTOR)
    trace("after", home, sys.executable, CONTROL)
    return result


if __name__ == "__main__":
    if not __debug__ or sys.platform != "darwin" or not sys.flags.isolated:
        raise RuntimeError("Run on Mac using python3.12 -IB with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("sha256")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        offline_cli.exercise(
            args.archive.resolve(strict=True),
            args.sha256,
            Path(tmp).resolve(),
            False,
            observe=observe,
        )
