"""Host identity and resource controls. Recognition is not authorization to scan."""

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
        if Path("/proc/self/statm").is_file():
            info["rss_provider"] = "procfs"
        try:
            release = platform.freedesktop_os_release()
            info["distribution"] = [release.get(k) for k in ("ID", "VERSION_ID")]
        except OSError:
            info["distribution"] = None
    return info


def unsupported(info):
    if info["implementation"] != "CPython" or not info["python"].startswith("3.12."):
        return "CPython 3.12 required"
    if (info["os"], info["architecture"]) == ("linux", "arm64"):
        libc, version = info.get("libc", ("", ""))
        numbers = version.split(".")[:2]
        if (
            libc != "glibc"
            or not all(n.isdecimal() for n in numbers)
            or tuple(map(int, numbers)) < (2, 28)
        ):
            return "Linux requires glibc 2.28 or newer"
        if info["rss_provider"] != "procfs":
            return "Linux requires procfs supervision"
    elif (info["os"], info["architecture"]) != ("macos", "arm64"):
        return "no approved dependency lock and scanner isolation for this target"
    if not (info["pread"] and info["nofollow"] and info["rss_provider"]):
        return "required filesystem or resource controls unavailable"
    return None


def lock_exclusive(stream):
    import fcntl

    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)


def rss_kib(process):
    if sys.platform == "linux":
        try:
            pages = Path(f"/proc/{process.pid}/statm").read_text().split()
            rss = int(pages[1]) * os.sysconf("SC_PAGE_SIZE") // 1024
        except (OSError, ValueError, IndexError) as exc:
            if process.poll() is not None:
                return None
            raise OSError("worker RSS unavailable") from exc
        return rss if process.poll() is None else None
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
    ]
    if sys.platform == "linux":
        roots.append(xdg("DATA", H / ".local/share") / "opencode/log")
    else:
        roots.extend([H / "Library/Logs/LM Studio", H / ".local/share/opencode/log"])
    local = local_check()
    for root in roots:
        try:
            if not local(root) or root.resolve() != root:
                continue
            for path in sorted(root.glob("*.log"), reverse=True)[:5]:
                if local(path) and not path.is_symlink():
                    yield str(path)
        except OSError:
            continue


def check_state_files(state):
    """Reject unsafe pre-existing files before lock, SQLite or configuration access."""
    import stat

    for name in (
        "config.toml",
        "audit.lock",
        "registry.sqlite3",
        "registry.sqlite3-wal",
        "registry.sqlite3-shm",
        "registry.sqlite3-journal",
        "rules/active.json",
    ):
        try:
            info = (state / name).lstat()
        except FileNotFoundError:
            continue
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or info.st_mode & 0o077
        ):
            raise RuntimeError("unsafe application state file")


def package_state(code):
    """Separate wheel assets and user state. Never fork an existing registry."""
    from platformdirs import PlatformDirs

    if sys.prefix == sys.base_prefix:
        raise RuntimeError("an isolated application environment is required")
    legacy = Path.home() / ".local/share/model-audit"
    fresh = PlatformDirs("mavris", appauthor=False).user_data_path
    if sys.platform == "linux" and not local_check()(fresh):
        raise RuntimeError("unverified Linux state filesystem")
    if sys.platform == "darwin" and (legacy.exists() or legacy.is_symlink()):
        if (
            not (legacy / "registry.sqlite3").is_file()
            or (fresh / "registry.sqlite3").exists()
        ):
            raise RuntimeError("ambiguous or missing legacy registry")
        state = legacy
    else:
        state = fresh
    if state.resolve() != state or state.is_symlink():
        raise RuntimeError("noncanonical state path")
    if state.exists() and not (state / "registry.sqlite3").exists():
        if any(state.iterdir()):
            raise RuntimeError("existing state requires verified registry recovery")
    if (
        state.exists()
        and (state / "registry.sqlite3").exists()
        and not (state / "config.toml").is_file()
    ):
        raise RuntimeError("existing configuration missing")
    for item in (
        "audit.lock",
        "registry.sqlite3",
        "config.toml",
        "reports",
        "rules",
        "logs",
    ):
        if (state / item).is_symlink():
            raise RuntimeError("unsafe state link")
    for folder in (state, state / "reports", state / "rules", state / "logs"):
        folder.mkdir(parents=True, mode=0o700, exist_ok=True)
        if folder.stat().st_uid != os.getuid() or folder.stat().st_mode & 0o077:
            raise RuntimeError("state directory must be private")
    check_state_files(state)
    if not (state / "config.toml").exists():
        with (state / "config.toml").open("xb") as f:
            f.write((code / "config.example.toml").read_bytes())
    return state


def xdg(name, fallback):
    path = Path(os.environ.get("XDG_" + name + "_HOME", ""))
    return path if path.is_absolute() else fallback


def locations(home):
    cache = home / ".cache"
    config = home / ".config"
    roots = [home / ".lmstudio/models", home / ".ollama/models"]
    if sys.platform == "linux":
        cache = xdg("CACHE", cache)
        config = xdg("CONFIG", config)
        roots += [Path("/usr/share/ollama/.ollama/models")]
        extended = [Path("/home"), Path("/opt"), Path("/usr/local")]
    else:
        roots += [
            home / "Library/Application Support/LM Studio/models",
            Path("/Users/Shared"),
        ]
        extended = list(map(Path, ["/Users", "/opt", "/usr/local", "/Applications"]))
    for base in dict.fromkeys([home / ".cache", cache]):
        roots.extend(
            base / sub for sub in ("lm-studio/models", "huggingface/hub", "llama.cpp")
        )
    return roots, config, extended


def linux_mounts(lines):
    """Linux mountinfo fields; unknown and stacked mount types fail closed."""
    import re

    mounts = {}
    local = {
        b"ext2",
        b"ext3",
        b"ext4",
        b"xfs",
        b"btrfs",
        b"tmpfs",
        b"f2fs",
        b"exfat",
        b"vfat",
        b"ntfs3",
        b"zfs",
    }
    for line in lines:
        fields = line.split()
        try:
            kind = fields[fields.index(b"-", 6) + 1]
            name = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), fields[4])
            path = Path(os.fsdecode(name))
            if not path.is_absolute() or b"\0" in name:
                raise ValueError()
        except (IndexError, ValueError) as error:
            raise OSError("invalid mount table") from error
        mounts[path] = path not in mounts and kind in local
    if Path("/") not in mounts:
        raise OSError("mount table lacks root")
    return mounts


def local_check():
    if sys.platform != "linux":
        return lambda path: True
    with open("/proc/self/mountinfo", "rb") as stream:
        raw = stream.read((4 << 20) + 1)
    if len(raw) > 4 << 20 or not raw.endswith(b"\n"):
        raise OSError("mount coverage unavailable")
    mounts = linux_mounts(raw.splitlines())

    def allowed(path):
        if not path.is_absolute() or ".." in path.parts:
            return False
        return next((mounts[p] for p in (path, *path.parents) if p in mounts), False)

    return allowed
