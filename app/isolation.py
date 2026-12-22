"""macOS and Linux scanner launch policy and inert read/write enforcement controls."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

LINUX = sys.platform == "linux"
PROVIDER = (
    Path(__file__).with_name("linux_guard.py").resolve()
    if LINUX
    else Path("/usr/bin/sandbox-exec")
)
NAME = "landlock+seccomp" if LINUX else "sandbox-exec"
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
    (literal (param "PYTHON_RUNTIME"))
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


def mac_runtime(base, interpreter, framework):
    """Framework CPython links a file named Python, not a .dylib."""
    if framework != "Python":
        return interpreter
    root = Path(base).resolve(strict=True)
    library = root / "Python"
    if (
        root.parent.name != "Versions"
        or root.parent.parent.name != "Python.framework"
        or library.is_symlink()
        or not library.is_file()
    ):
        raise OSError("Unrecognized Python framework layout")
    return library


def command(target, probe=None):
    """Pass filenames as sandbox parameters, never as profile source."""
    prefix = Path(sys.prefix).resolve()
    if (
        sys.platform not in ("darwin", "linux")
        or prefix == Path(sys.base_prefix).resolve()
        or not (prefix / "pyvenv.cfg").is_file()
    ):
        raise OSError("requires a supported OS and isolated Python environment")
    p = Path(target)
    if not p.is_absolute() or p != p.resolve(strict=True) or not p.is_file():
        raise OSError("noncanonical scanner target")
    if LINUX:
        # Only internal, fixed probes or the installed worker. Artifacts are
        # arguments, never interpolated into Python source.
        setup = (
            "import runpy,sys\n"
            "guard=runpy.run_path(sys.argv[1])\n"
            "guard['restrict'](*sys.argv[2:5])\n"
            "del sys.argv[1:5]\n"
        )
        body = (
            probe
            if probe is not None
            else ("sys.argv.pop(0)\nrunpy.run_path(sys.argv[0],run_name='__main__')")
        )
        return [
            sys.executable,
            "-IB",
            "-c",
            setup + body,
            str(PROVIDER),
            str(p),
            str(WORKER),
            str(RULES),
        ]
    interpreter = Path(sys.executable).resolve(strict=True)
    options = []
    for key, value in dict(
        TARGET=p,
        WORKER=WORKER,
        RULES=RULES,
        INTERPRETER=interpreter,
        PYTHON_RUNTIME=mac_runtime(
            sys.base_prefix, interpreter, getattr(sys, "_framework", "")
        ),
        PYLIB=(Path(sys.base_prefix) / "lib").resolve(),
        VENV=prefix,
    ).items():
        options.extend(["-D", f"{key}={value}"])
    launch = [str(PROVIDER), *options, "-p", PROFILE, sys.executable, "-IB"]
    return launch if probe is None else [*launch, "-c", probe]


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
control(lambda: target.open("r+b").close())
control(lambda: target.chmod(0o640))
control(bind)
control(fork)
if os.getenv("MAVRIS_CONTROL") is not None: sys.exit(6)
print("controls-ok")
"""


def capabilities(timeout, *, inspect=True):
    info = dict(
        provider=NAME,
        available=PROVIDER.is_file()
        and os.access(PROVIDER, os.R_OK if LINUX else os.X_OK),
        profile_sha256=hashlib.sha256(
            PROVIDER.read_bytes() if LINUX and PROVIDER.is_file() else PROFILE.encode()
        ).hexdigest(),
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
            target.chmod(0o600)
            other.write_bytes(b"private marker")
            info["state"] = "control failed"
            for restricted in (False, True):
                launcher = (
                    command(target, PROBE)
                    if restricted
                    else [sys.executable, "-IB", "-c", PROBE]
                )
                mode = "restricted" if restricted else "positive"
                r = subprocess.run(
                    [*launcher, str(target), str(other), str(output), mode],
                    env=environment(),
                    cwd=WORKER.parent,
                    timeout=10,
                    capture_output=True,
                    stdin=subprocess.DEVNULL,
                )
                if r.returncode or r.stdout != b"controls-ok\n":
                    return info
                expected_mode = 0o600 if restricted else 0o640
                if (
                    target.stat().st_mode & 0o777
                ) != expected_mode or target.read_bytes() != b"readable":
                    return info
                if not restricted:
                    target.chmod(0o600)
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
                    "input read-write open denied",
                    "input permission change denied",
                    "loopback bind denied",
                    "fork denied",
                ],
            )
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        info["state"] = "control failed: " + type(e).__name__
    return info
