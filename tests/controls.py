"""Non-model scanner controls. No remote connection or user files."""

import argparse
import os
import select
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument(
    "--installed", action="store_true", help="Use the installed wheel provider"
)
parser.add_argument(
    "--loopback",
    action="store_true",
    help="Test synthetic TCP and UDP delivery to local listeners only",
)
parser.add_argument(
    "--linux-host",
    choices=("x86_64", "aarch64"),
    help="Require the specified Linux ABI and a non-root disposable CPython 3.12 venv",
)
args = parser.parse_args()
if not __debug__:
    raise RuntimeError("Enable assertions for qualification")
if args.installed:
    from mavris import isolation

    if (
        not Path(isolation.__file__)
        .resolve()
        .is_relative_to(Path(sys.prefix).resolve())
    ):
        raise RuntimeError("Expected the provider from this disposable venv")
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
    import isolation


def linux_host(expected):
    """Report prerequisites separately from observed worker enforcement."""
    import ctypes
    import errno
    import platform

    if sys.platform != "linux" or platform.machine() != expected:
        parser.error("Expected Linux " + expected)
    if os.geteuid() == 0:
        parser.error("Use a non-root account")
    if (
        sys.implementation.name != "cpython"
        or sys.version_info[:2] != (3, 12)
        or sys.prefix == sys.base_prefix
    ):
        parser.error("Use a disposable CPython 3.12 venv")
    if args.installed:
        from mavris import linux_guard
    else:
        import linux_guard

    lib = ctypes.CDLL(None, use_errno=True)
    lib.syscall.restype = ctypes.c_long
    abi = lib.syscall(linux_guard.CREATE, None, 0, 1)
    error = ctypes.get_errno()
    print(
        "Linux", expected, ascii(platform.release()), "CPython", platform.python_version()
    )
    print("libc", ascii(platform.libc_ver()), "Landlock ABI", abi, flush=True)
    if abi < 0:
        parser.error(
            "Landlock unavailable to this process: "
            + errno.errorcode.get(error, str(error))
        )
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    import setup

    setup.linux_requirements()
    sec = ctypes.CDLL("libseccomp.so.2")
    sec.seccomp_version.restype = ctypes.POINTER(ctypes.c_uint * 3)
    print("libseccomp", ".".join(map(str, sec.seccomp_version().contents)), flush=True)
    result = isolation.capabilities(10)
    print(result["provider"], result["state"], result["verified"], flush=True)
    if result["state"] != "ready":
        parser.error("Combined scanner confinement controls failed")


if args.linux_host:
    linux_host(args.linux_host)


def run(sandbox, script, target, other, *extra):
    cmd = (
        isolation.command(target, script)
        if sandbox
        else [sys.executable, "-IB", "-c", script]
    )
    return subprocess.run(
        [*cmd, str(target), str(other), *extra],
        cwd=target.parent,
        timeout=8,
        env=isolation.environment(),
        capture_output=True,
    )


def loopback(basic, target, other):
    # The parent validates delivery independently of worker stdout. Never
    # substitute connection refusal or an unreachable listener for a denial.
    code = (
        basic
        + """
family = socket.AF_INET6 if sys.argv[3]=="6" else socket.AF_INET
address = ("::1" if family==socket.AF_INET6 else "127.0.0.1", int(sys.argv[4]))
tcp = sys.argv[5]=="TCP"
data = b"mavris-synthetic-marker"
step = "socket"
try:
    with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        if tcp:
            step = "connect"
            client.connect(address)
            step = "send"
            client.sendall(data)
        else:
            step = "sendto"
            assert client.sendto(data,address)==len(data)
except PermissionError:
    print("denied",step)
else:
    print("sent")
"""
    )
    for version, family, address in (
        ("4", socket.AF_INET, "127.0.0.1"),
        ("6", socket.AF_INET6, "::1"),
    ):
        for protocol, kind in (("TCP", socket.SOCK_STREAM), ("UDP", socket.SOCK_DGRAM)):
            with socket.socket(family, kind) as listener:
                listener.bind((address, 0))
                listener.settimeout(2)
                if protocol == "TCP":
                    listener.listen(2)
                port = str(listener.getsockname()[1])
                for confined in (False, True, False):
                    r = run(confined, code, target, other, version, port, protocol)
                    assert r.returncode == 0, (
                        version,
                        protocol,
                        confined,
                        r.returncode,
                    )
                    if confined:
                        denied = r.stdout.strip()
                        assert denied in (
                            b"denied socket",
                            b"denied connect"
                            if protocol == "TCP"
                            else b"denied sendto",
                        ), (version, protocol, denied)
                        assert not select.select([listener], [], [], 0.2)[0]
                        continue
                    assert r.stdout == b"sent\n"
                    if protocol == "TCP":
                        with listener.accept()[0] as peer:
                            peer.settimeout(2)
                            data = peer.recv(64, socket.MSG_WAITALL)
                    else:
                        data = listener.recv(64)
                    assert data == b"mavris-synthetic-marker"
                print(
                    f"IPv{version} {protocol}: delivered before/after, {denied.decode()} inside, no restricted delivery"
                )


with tempfile.TemporaryDirectory() as d:
    p = Path(d).resolve() / 'marker = " 雪'
    p.write_text("test")
    p.chmod(0o600)
    q = p.parent / "unrelated"
    q.write_text("private marker")
    basic = """from pathlib import Path
import sys,os,socket
assert Path(sys.argv[1]).read_text()=="test"
assert os.getenv("MAVRIS_TEST_MARKER") is None
q=Path(sys.argv[2])
"""
    os.environ["MAVRIS_TEST_MARKER"] = "inert"
    for label, action in [
        ("other file read", 'assert q.read_text()=="private marker"'),
        ("input open for update", 'Path(sys.argv[1]).open("r+b").close()'),
        ("permission change", "Path(sys.argv[1]).chmod(0o640)"),
        ("write", 'q.with_suffix(".out").write_text("inert")'),
        ("loopback bind", 's=socket.socket();s.bind(("127.0.0.1",0));s.close()'),
        ("fork", "pid=os.fork();os._exit(0) if not pid else os.waitpid(pid,0)"),
    ]:
        code = (
            basic
            + "try:\n    "
            + action
            + "\nexcept PermissionError:\n    print('denied')\nelse:\n    print('allowed')"
        )
        for confined in (False, True):
            r = run(confined, code, p, q)
            if r.returncode or r.stdout.strip() != (
                b"denied" if confined else b"allowed"
            ):
                raise RuntimeError(f"control failed: {label}, sandbox={confined}")
            if label == "permission change":
                expected_mode = 0o600 if confined else 0o640
                if p.stat().st_mode & 0o777 != expected_mode:
                    raise RuntimeError("unexpected marker permissions")
                p.chmod(0o600)
            if p.read_bytes() != b"test":
                raise RuntimeError("marker modified")
            if label == "write":
                out = q.with_suffix(".out")
                if not confined:
                    out.unlink()
                elif out.exists():
                    raise RuntimeError("unexpected write")
        print(
            label + ": allowed outside, denied inside; selected read succeeded in both"
        )
    print("Synthetic environment marker not inherited.")
    if args.loopback:
        loopback(basic, p, q)
