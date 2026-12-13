"""Host identity and macOS services. Recognition is not authorization to scan."""

import os
from pathlib import Path
import platform
import subprocess
import sys


def target(system, machine):
    family = {"darwin": "macos", "linux": "linux", "win32": "windows"}.get(system)
    arch = {
        "arm64": "arm64",
        "aarch64": "arm64",
        "x86_64": "x86_64",
        "amd64": "x86_64",
    }.get(machine.lower())
    if not family or not arch:
        raise ValueError("unrecognized operating system or architecture")
    return family, arch


def environment():
    family, arch = target(sys.platform, platform.machine())
    info = dict(
        platform=sys.platform,
        os=family,
        architecture=arch,
        os_version=platform.mac_ver()[0] if family == "macos" else platform.release(),
        implementation=platform.python_implementation(),
        python=platform.python_version(),
        pread=hasattr(os, "pread"),
        nofollow=hasattr(os, "O_NOFOLLOW"),
        rss_provider="ps" if family == "macos" and Path("/bin/ps").is_file() else None,
    )
    if family == "linux":
        info["libc"] = list(platform.libc_ver())
    return info


def unsupported(info):
    if info["implementation"] != "CPython" or not info["python"].startswith("3.12."):
        return "CPython 3.12 required"
    if (info["os"], info["architecture"]) != ("macos", "arm64"):
        return "no approved dependency lock and scanner isolation for this target"
    if not (info["pread"] and info["nofollow"] and info["rss_provider"]):
        return "required filesystem or resource controls unavailable"
    return None


def lock_exclusive(stream):
    import fcntl

    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)


def rss_kib(process):
    sample = subprocess.run(
        ["/bin/ps", "-o", "rss=", "-p", str(process.pid)],
        timeout=3,
        env={"PATH": "/usr/bin:/bin"},
        capture_output=True,
    )
    if process.poll() is not None:
        return None
    if sample.returncode or not sample.stdout.strip().isdigit():
        raise OSError("worker RSS unavailable")
    return int(sample.stdout)


def state_dir(code):
    # The installer binds one state root; never switch on later changes to HOME contents.
    marker = code / "state-kind"
    if not marker.exists():
        if code.parent == Path.home() / ".local/lib/mavris":
            raise RuntimeError("missing MAVRIS installation binding")
        return code  # isolated source/test trees
    kind = marker.read_text().strip()
    if kind == "legacy":
        state = Path.home() / ".local/share/model-audit"
        if not (state / "registry.sqlite3").is_file():
            raise RuntimeError("existing audit registry unavailable")
    elif kind == "macos" and sys.platform == "darwin":
        state = Path.home() / "Library/Application Support/mavris"
    else:
        raise RuntimeError("unsupported MAVRIS installation binding")
    if state.resolve() != state or Path(sys.prefix).resolve() != state / "venv":
        raise RuntimeError("unexpected MAVRIS environment")
    return state


def limits():
    import resource

    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        resource.setrlimit(
            resource.RLIMIT_DATA, (1024**3, resource.getrlimit(resource.RLIMIT_DATA)[1])
        )
    except (ValueError, OSError):
        pass
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))


def runtime_logs():
    # Only ordinary top-level inference log files. Never read conversation stores.
    H = Path.home()
    roots = [
        H / ".ollama/logs",
        H / ".lmstudio/server-logs",
        H / "Library/Logs/LM Studio",
        H / ".local/share/opencode/log",
    ]
    for root in roots:
        try:
            if root.resolve() != root:
                continue
            for path in sorted(root.glob("*.log"), reverse=True)[:5]:
                if not path.is_symlink():
                    yield str(path)
        except OSError:
            continue
