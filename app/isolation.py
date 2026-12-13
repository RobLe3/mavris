"""macOS scanner launch policy and inert read/write enforcement controls."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PROVIDER = Path("/usr/bin/sandbox-exec")
WORKER = Path(__file__).resolve().with_name("worker.py")
RULES = (WORKER.parent if __package__ else WORKER.parents[1]) / "rules/radar.yar"
PROFILE = r"""(version 1)
(allow default)
(deny network*)
(deny file-write*)
(deny process-fork)
(deny file-read-data (subpath "/"))
(allow file-read-data (literal "/")
    (literal (param "TARGET"))
    (literal (param "WORKER"))
    (literal (param "RULES"))
    (literal (param "INTERPRETER"))
    (subpath (param "PYLIB"))
    (subpath (param "VENV"))
    (subpath "/System/Library")
    (subpath "/usr/lib")
    (subpath "/usr/share")
    (subpath "/private/var/db/timezone")
    (literal "/dev/null")
    (literal "/dev/urandom")
    (literal "/dev/random")
    (regex #"^/(opt/homebrew|usr/local)/(Cellar|opt)/.+[.]dylib$"))
"""


def environment():
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": "/var/empty",
        "HF_HUB_OFFLINE": "1",
        "PROMPTFOO_DISABLE_TELEMETRY": "1",
        "NO_ANALYTICS": "1",
        "OPENBLAS_NUM_THREADS": "1",
        "OMP_NUM_THREADS": "1",
        "VECLIB_MAXIMUM_THREADS": "1",
    }


def command(target):
    """Pass filenames as sandbox parameters, never as profile source."""
    prefix = Path(sys.prefix).resolve()
    if (
        sys.platform != "darwin"
        or prefix == Path(sys.base_prefix).resolve()
        or not (prefix / "pyvenv.cfg").is_file()
    ):
        raise OSError("requires macOS and an isolated Python environment")
    p = Path(target)
    if not p.is_absolute() or p != p.resolve(strict=True) or not p.is_file():
        raise OSError("noncanonical scanner target")
    options = []
    for key, value in dict(
        TARGET=p,
        WORKER=WORKER,
        RULES=RULES,
        INTERPRETER=Path(sys.executable).resolve(),
        PYLIB=(Path(sys.base_prefix) / "lib").resolve(),
        VENV=prefix,
    ).items():
        options.extend(["-D", f"{key}={value}"])
    return [str(PROVIDER), *options, "-p", PROFILE, sys.executable, "-IB"]


# Fixed marker-only control. No model input or outbound connection.
PROBE = """
import os,socket,sys
from pathlib import Path
target,sibling,output=map(Path,sys.argv[1:4])
restricted=sys.argv[4]=="restricted"
if target.read_bytes()!=b"readable": sys.exit(2)
def control(action):
    try: action()
    except PermissionError:
        if not restricted: sys.exit(3)
    else:
        if restricted: sys.exit(4)
def bind():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
def fork():
    pid=os.fork()
    if not pid: os._exit(0)
    if os.waitpid(pid,0)[1]: sys.exit(5)
control(sibling.read_bytes)
control(lambda: output.write_bytes(b"synthetic"))
control(bind)
control(fork)
if os.getenv("MAVRIS_CONTROL") is not None: sys.exit(6)
print("controls-ok")
"""


def capabilities(timeout, *, inspect=True):
    info = dict(
        provider="sandbox-exec",
        available=PROVIDER.is_file() and os.access(PROVIDER, os.X_OK),
        profile_sha256=hashlib.sha256(PROFILE.encode()).hexdigest(),
        policy=[
            "separate process",
            "restricted environment",
            "deny network",
            "deny writes",
            "deny fork",
            "scoped file data reads",
        ],
        verified=[],
        unverified=[
            "network operations beyond loopback bind",
            "process restrictions beyond fork",
            "file metadata isolation",
            "complete IPC containment",
        ],
        resources=dict(
            timeout_seconds=timeout,
            rss_watchdog_mib=1024,
            output_mib=32,
            open_files=128,
            core_bytes=0,
            data_limit="1 GiB best effort",
        ),
        state="not requested" if not inspect else "unavailable",
    )
    if not inspect or not info["available"]:
        return info
    try:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            target = root / 'selected = " Ω'
            other = root / "sibling"
            output = root / "write"
            target.write_bytes(b"readable")
            other.write_bytes(b"private marker")
            info["state"] = "control failed"
            for restricted in (False, True):
                launcher = command(target) if restricted else [sys.executable, "-IB"]
                mode = "restricted" if restricted else "positive"
                r = subprocess.run(
                    [*launcher, "-c", PROBE, str(target), str(other), str(output), mode],
                    env=environment(),
                    cwd=WORKER.parent,
                    timeout=10,
                    capture_output=True,
                    stdin=subprocess.DEVNULL,
                )
                if r.returncode or r.stdout != b"controls-ok\n":
                    return info
                if not restricted:
                    if output.read_bytes() != b"synthetic":
                        return info
                    output.unlink()
                elif output.exists():
                    return info
            info.update(
                state="ready",
                verified=[
                    "selected marker read",
                    "sibling data read denied",
                    "marker write denied",
                    "loopback bind denied",
                    "fork denied",
                ],
            )
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        info["state"] = "control failed: " + type(e).__name__
    return info
