"""Host identity and resource controls. Recognition is not authorization to scan."""

import contextlib
import os
import re
import stat
import signal
import tempfile
import time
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
        nonblock=hasattr(os, "O_NONBLOCK"),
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
    target_id = info["os"], info["architecture"]
    if target_id == ("macos", "arm64"):
        release = info.get("os_version", "")
        if (
            not re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,4}){0,2}", release)
            or int(release.split(".")[0]) < 15
        ):
            return "The pinned YARA wheel requires macOS 15 or newer"
    elif target_id == ("linux", "arm64"):
        libc, version = info.get("libc", ("", ""))
        numbers = version.split(".")[:2]
        if (
            libc != "glibc"
            or not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,4}(?:\.[0-9]{1,4})?", version)
            or tuple(map(int, numbers)) < (2, 28)
        ):
            return "Linux requires glibc 2.28 or newer"
        if info["rss_provider"] != "procfs":
            return "Linux requires procfs supervision"
    else:
        return "no approved dependency lock and scanner isolation for this target"
    if not (
        info["pread"] and info["nofollow"] and info["nonblock"] and info["rss_provider"]
    ):
        return "required filesystem or resource controls unavailable"
    return None


def audit_lock(state):
    """Return a held lock only if the private pathname still names our descriptor."""
    import fcntl

    path = state / "audit.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError("invalid audit lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = path.lstat()
        if (
            not os.path.samestat(info, current)
            or current.st_uid != os.getuid()
            or current.st_nlink != 1
            or current.st_mode & 0o077
        ):
            raise RuntimeError("unsafe or replaced audit lock")
        return os.fdopen(fd, "r+")
    except BaseException:
        os.close(fd)
        raise


def rss_kib(process):
    if sys.platform == "linux":
        try:
            pages = Path(f"/proc/{process.pid}/statm").read_text().split()
            rss = int(pages[1]) * os.sysconf("SC_PAGE_SIZE") // 1024
        except (OSError, ValueError, IndexError) as exc:
            raise OSError("worker RSS unavailable") from exc
        return rss
    sample = subprocess.run(
        ["/bin/ps", "-o", "rss=", "-p", str(process.pid)],
        timeout=3,
        env={"PATH": "/usr/bin:/bin"},
        capture_output=True,
    )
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


class BindingError(RuntimeError):
    """Managed installation no longer points at its enrolled audit state."""


def managed_binding(state):
    """Check managed releases before creating directories and again under lock."""
    release = Path(sys.prefix).resolve()
    marker = release / ".mavris-state"
    registry = release / ".mavris-registry"
    manifest = release / ".mavris-files.json"
    if not (
        release.parent.name == "mavris-wheels"
        and release.name.startswith("release-")
        or any(os.path.lexists(p) for p in (marker, registry, manifest))
    ):
        return False  # Unmanaged development wheel.

    def read(path, limit):
        with read_file(path) as stream:
            meta = os.fstat(stream.fileno())
            if (
                meta.st_uid != os.getuid()
                or meta.st_nlink != 1
                or meta.st_mode & 0o077
                or meta.st_size > limit
            ):
                raise BindingError()
            return stream.read(limit + 1).decode("utf-8")

    try:
        if read(marker, 16384) != str(state):
            raise BindingError()
        expected = read(registry, 128)
        database = state / "registry.sqlite3"
        if expected == "initialize":
            # The installer runs doctor on a disposable home first, then on
            # fresh user state. Never allow this mode on an activated release.
            if (
                os.path.lexists(manifest)
                or (release.parent / "current").resolve() == release
                or os.path.lexists(database)
            ):
                raise BindingError()
            return False
        info = database.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or not info.st_ino
            or info.st_size < 100
            or info.st_nlink != 1
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or expected != f"{info.st_dev}:{info.st_ino}"
        ):
            raise BindingError()
        return True
    except (OSError, UnicodeError) as exc:
        raise BindingError() from exc


class MacStateOverride(RuntimeError):
    """The unmanaged wheel would select an unexpected macOS data root."""


def package_state(code, *, existing_wheel=False):
    """Separate wheel assets and user state. Never fork an existing registry."""
    from platformdirs import PlatformDirs

    if sys.prefix == sys.base_prefix:
        raise RuntimeError("an isolated application environment is required")
    legacy = Path.home() / ".local/share/model-audit"
    selected = PlatformDirs("mavris", appauthor=False).user_data_path
    # The Mac installer always enrolls Application Support. platformdirs can
    # honor an XDG override even on Mac. Never initialize a second registry
    # or consult the alternate location to decide which history to use.
    fresh = Path.home() / "Library/Application Support/mavris" if sys.platform == "darwin" else selected
    if selected != fresh and not managed_binding(fresh):
        raise MacStateOverride()
    if existing_wheel:
        # Signature management must not initialize a new registry or use legacy data.
        if sys.platform == "darwin" and (legacy.is_symlink() or legacy.exists()):
            raise RuntimeError("legacy state: signed management unavailable")
        if not (
            local_check()(fresh)
            and fresh.resolve() == fresh
            and (fresh / "registry.sqlite3").is_file()
        ):
            raise RuntimeError("initialize a fresh wheel installation with --doctor first")
    if sys.platform == "linux" and not local_check()(fresh):
        raise RuntimeError("unverified Linux state filesystem")
    managed = managed_binding(fresh)
    if sys.platform == "darwin" and (legacy.exists() or legacy.is_symlink()):
        if (
            not (legacy / "registry.sqlite3").is_file()
            or (fresh / "registry.sqlite3").exists()
        ):
            raise RuntimeError("ambiguous or missing legacy registry")
        if managed:
            raise BindingError()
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


def cache_bases(home):
    default = home / ".cache"
    if sys.platform == "linux":
        return tuple(dict.fromkeys((default, xdg("CACHE", default))))
    return (default,)


def discovery_exclusions(home):
    excluded = {home / ".lmstudio/.internal/prompt-cache", home / ".astropy/cache"}
    excluded.update(base / tool for base in cache_bases(home) for tool in ("pip", "uv"))
    return excluded


def locations(home):
    config = home / ".config"
    roots = [home / ".lmstudio/models", home / ".ollama/models"]
    if sys.platform == "linux":
        config = xdg("CONFIG", config)
        roots += [Path("/usr/share/ollama/.ollama/models")]
        extended = [Path("/home"), Path("/opt"), Path("/usr/local")]
    elif sys.platform == "win32":
        # No drive enumeration. Include application-specific fallbacks only.
        local = type(home)(os.environ.get("LOCALAPPDATA") or home / "AppData/Local")
        roaming = type(home)(os.environ.get("APPDATA") or home / "AppData/Roaming")
        if not all(windows_path(d) and d.name for d in (home, local, roaming)):
            raise OSError("invalid Windows application directory")
        roots.extend([roaming / "LM Studio/models", local / "llama.cpp"])
        extended = []
    elif sys.platform == "darwin":
        roots += [
            home / "Library/Application Support/LM Studio/models",
            Path("/Users/Shared"),
        ]
        extended = list(map(Path, ["/Users", "/opt", "/usr/local", "/Applications"]))
    else:
        raise OSError("unsupported discovery platform")
    for base in cache_bases(home):
        roots.extend(
            base / sub for sub in ("lm-studio/models", "huggingface/hub", "llama.cpp")
        )
    return roots, config, extended


def runtime_locations(home):
    roots, config, _ = locations(home)
    for k in (
        "HF_HOME",
        "HF_HUB_CACHE",
        "HUGGINGFACE_HUB_CACHE",
        "TRANSFORMERS_CACHE",
        "OLLAMA_MODELS",
        "LLAMA_CACHE",
        "LM_STUDIO_MODELS_DIR",
        "MLX_HOME",
    ):
        if os.getenv(k):
            roots.append(Path(os.environ[k]).expanduser())
    for p in (
        home / ".lmstudio/settings.json",
        home / ".lmstudio/.internal/model-index-cache.json",
        home / ".lmstudio/.internal/settings.json",
        config / "opencode/opencode.json",
        config / "opencode/opencode.jsonc",
    ):
        yield p, False
    for p in roots:
        yield p, True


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


def mac_mounts():
    """Darwin arm64 sys/mount.h: getfsstat with MNT_NOWAIT, no mount name parsing."""
    import ctypes
    import struct

    # Darwin LP64 struct statfs: f_flags at 64; f_mntonname at 88.
    # getfsstat's byte count bounds kernel writes even if the ABI changes.
    if sys.platform != "darwin" or platform.machine() != "arm64":
        raise OSError("unsupported mount table ABI")
    getfsstat = ctypes.CDLL(None, use_errno=True).getfsstat
    getfsstat.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    stride = 2168
    capacity = 1024
    buffer = ctypes.create_string_buffer(stride * capacity)
    count = getfsstat(buffer, len(buffer), 2)
    if not 0 < count < capacity:
        raise OSError("mount table unavailable or truncated")
    entries = []
    for index in range(count):
        start = index * stride
        flags = struct.unpack_from("=I", buffer, start + 64)[0]
        name, end, _ = buffer[start + 88 : start + 1112].partition(b"\0")
        if not end or not name.startswith(b"/") or len(name) == 1023:
            raise OSError("invalid mount table record")
        entries.append((Path(os.fsdecode(name)), bool(flags & 0x1000)))
    return entries


def mac_local_check(entries):
    import unicodedata

    def key(path):
        return unicodedata.normalize("NFD", str(path)).casefold()

    mounts = {}
    data = Path("/System/Volumes/Data")
    for path, is_local in entries:
        if path.anchor != "/" or ".." in path.parts:
            raise OSError("invalid mount path")
        # A nonlocal mount below the data volume may also be reached via
        # a firmlink. Aliases can deny access, never grant it.
        mounts[key(path)] = is_local and key(path) not in mounts
        if not is_local and path != data and path.is_relative_to(data):
            mounts[key(Path("/") / path.relative_to(data))] = False
    if not mounts.get("/"):
        raise OSError("missing or ambiguous local root")

    def allowed(path):
        if path.anchor != "/" or ".." in path.parts:
            return False
        normalized = key(path)
        # Require positive mount evidence for explicitly named external disks.
        if normalized.startswith("/volumes/") and not mounts.get(
            "/volumes/" + normalized.split("/")[2]
        ):
            return False
        while normalized:
            if mounts.get(normalized) is False:
                return False
            normalized = normalized.rpartition("/")[0]
        return True

    return allowed


def windows_path(path):
    """Only ordinary absolute drive paths; no UNC/device paths, aliases or ADS."""
    from pathlib import PureWindowsPath

    path = PureWindowsPath(path)
    return (
        path.is_absolute()
        and len(path.drive) == 2
        and path.drive[0].isascii()
        and path.drive[0].isalpha()
        and len(path.parts) <= 256
        and all(
            not part.endswith((" ", "."))
            and not PureWindowsPath(part).is_reserved()
            and not any(ord(c) < 32 or c in '<>:"|?*' for c in part)
            for part in path.parts[1:]
        )
    )


# FILE_ATTRIBUTE_REPARSE_POINT, OFFLINE, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS.
WIN_UNAVAILABLE = 0x400 | 0x1000 | 0x40000 | 0x400000


def windows_local_check(drive_type, attributes):
    """Discovery filter, not an atomic open or authorization to scan."""

    def allowed(path):
        from pathlib import PureWindowsPath

        if not isinstance(path, PureWindowsPath) or not windows_path(path):
            return False
        try:
            if drive_type(path.anchor) not in (2, 3):  # removable, fixed
                return False
            for part in (*reversed(path.parents), path):
                flags = attributes(str(part))
                if flags & WIN_UNAVAILABLE or (part != path and not flags & 0x10):
                    return False
        except OSError:
            return False
        return True

    return allowed


def windows_probes():
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    drive = kernel.GetDriveTypeW
    drive.argtypes = [wintypes.LPCWSTR]
    drive.restype = wintypes.UINT
    flags = kernel.GetFileAttributesW
    flags.argtypes = [wintypes.LPCWSTR]
    flags.restype = wintypes.DWORD

    def attributes(name):
        value = flags(name)
        if value == 0xFFFFFFFF:
            raise ctypes.WinError(ctypes.get_last_error())
        return value

    return windows_local_check(drive, attributes)


def local_check():
    if sys.platform == "win32":
        return windows_probes()
    if sys.platform == "darwin":
        return mac_local_check(mac_mounts())
    if sys.platform != "linux":
        raise OSError("unsupported mount policy")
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


def placeholder(st):
    return bool(
        getattr(st, "st_flags", 0) & 0x40000000
        or getattr(st, "st_file_attributes", 0) & WIN_UNAVAILABLE
    )


def artifact_identity(s):
    if not s.st_ino or not stat.S_ISREG(s.st_mode) or placeholder(s):
        raise OSError("missing reliable file identity")
    return [
        s.st_dev,
        s.st_ino,
        s.st_size,
        s.st_mtime_ns,
        s.st_ctime_ns,
        s.st_blocks * 512 if hasattr(s, "st_blocks") else None,
        getattr(s, "st_birthtime", None),
    ]


RUNTIME_LOCKS = {
    ("macos", "arm64"): (
        "requirements.lock",
        "f7f04a394af8f261bf1b3fac7ca69a25aad4004e29f17d782d778198b877f664",
    ),
    ("linux", "arm64"): (
        "requirements/cp312-linux-arm64.lock",
        "d8728fd72a514f1803140808f9647720582d2385ac8e5aff795fae4d5d9a3ac8",
    ),
}


# Uncompressed native members from the reviewed ARM64 runtime wheels.
# These distinguish builds with identical distribution versions and tags.
YARA_NATIVE = {
    ("macos", "arm64"): (
        (
            "yara.cpython-312-darwin.so",
            631024,
            "a2549193ca14573d9c3dce9bc6d26e622c779d06ec343eddc89ca940d63f2a8e",
        ),
        (
            "yara_python.dylibs/libcrypto.3.dylib",
            4718192,
            "a751bf32228956bbfb8f5827b9748b57b51725dbeca63ef84488e97c3781829a",
        ),
    ),
    ("linux", "arm64"): (
        (
            "yara.cpython-312-aarch64-linux-gnu.so",
            2771073,
            "4747f87a1ea112ff4d36231f89d4d70113f4d26bb52dd847db4ed25911b7e474",
        ),
        (
            "yara_python.libs/libcrypto-a9ea90e2.so.1.1",
            3337881,
            "4a951ac398367b488f9e89596d80e4fe234a2e586c29ca6f62f1d1c9cbf1627a",
        ),
    ),
}


def yara_matches(target):
    """Check selected extension and bundled library without importing YARA."""
    import hashlib
    import importlib.util
    import sysconfig

    try:
        pins = YARA_NATIVE[target]
        site = Path(sysconfig.get_path("platlib")).resolve(strict=True)
        spec = importlib.util.find_spec("yara")
        if (
            not spec
            or not spec.origin
            or Path(spec.origin).resolve(strict=True) != site / pins[0][0]
        ):
            return False
        for member, size, expected in pins:
            path = site / member
            if path.resolve(strict=True) != path:
                return False
            with read_file(path) as stream:
                before = stream_identity(stream)
                if before[2] != size:
                    return False
                digest = hashlib.sha256()
                remaining = size
                while remaining:
                    block = stream.read(min(remaining, 256 << 10))
                    if not block:
                        return False
                    digest.update(block)
                    remaining -= len(block)
                if (
                    digest.hexdigest() != expected
                    or stream_identity(stream) != before
                    or artifact_identity(regular(path)) != before
                ):
                    return False
        return True
    except (OSError, KeyError, ImportError, ValueError, RuntimeError, TypeError):
        return False


@contextlib.contextmanager
def packing_input(payload, base):
    if not payload:
        yield subprocess.DEVNULL
        return
    if len(payload) > 1 << 20:
        raise ValueError("packing descriptor too large")
    with tempfile.TemporaryFile(dir=base) as data:
        data.write(payload)
        data.seek(0)
        yield data


def peak_kib(raw):
    """Normalize native getrusage peak RSS from an isolated child."""
    if sys.platform == "darwin":
        return raw // 1024
    if sys.platform == "linux":
        return raw
    raise OSError("unknown peak RSS unit")


def sample_rss(p, status):
    rss = rss_kib(p)
    if rss is not None:
        status["rss_samples"] += 1
        status["peak_observed_kib"] = max(rss, status["peak_observed_kib"] or 0)
        if rss > 1024 * 1024:
            raise MemoryError()


@contextlib.contextmanager
def supervised_output(cmd, env, base, payload, timeout, status):
    """Bound output, sampled leader RSS and lifetime, including waits after EOF."""
    # The single-threaded supervisor must be the sole reaper. An unreaped
    # leader reserves its PID while a helper can still hold the pipe open.
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise RuntimeError("Exclusive child supervision unavailable")
    with (
        packing_input(payload, base) as source,
        subprocess.Popen(
            cmd,
            stdin=source,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            cwd=base,
            preexec_fn=limits,
            start_new_session=True,
        ) as p,
    ):
        import selectors

        status.update(
            termination="started",
            rss_samples=0,
            peak_observed_kib=None,
            group_cleanup="not needed",
        )

        buf = bytearray()
        until = time.monotonic() + timeout
        next_sample = time.monotonic() + 0.5
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout, selectors.EVENT_READ)
                while True:
                    left = until - time.monotonic()
                    if left <= 0:
                        raise TimeoutError()
                    readable = sel.select(min(0.5, left))
                    # Do not poll/reap here, even if the group leader exited.
                    if time.monotonic() >= next_sample:
                        sample_rss(p, status)
                        next_sample = time.monotonic() + 0.5
                    if not readable:
                        continue
                    b = os.read(p.stdout.fileno(), 65536)
                    if not b:
                        break
                    buf.extend(b)
                    if len(buf) > 32 << 20:
                        raise ValueError("worker output limit")
            # A worker may close stdout while remaining alive. Continue supervision.
            while p.poll() is None:
                left = until - time.monotonic()
                if left <= 0:
                    raise TimeoutError()
                try:
                    p.wait(timeout=min(0.5, left))
                except subprocess.TimeoutExpired:
                    sample_rss(p, status)
            if p.returncode:
                raise ValueError("scanner exit")
            status["applied"] = True
            yield buf
            status["termination"] = "completed"
        except BaseException as e:
            status["termination"] = (
                "timeout"
                if isinstance(e, (TimeoutError, subprocess.TimeoutExpired))
                else "memory limit"
                if isinstance(e, MemoryError)
                else "interrupted"
                if isinstance(e, KeyboardInterrupt)
                else "worker or result failure"
            )
            raise
        finally:
            if p.returncode is None:
                # Never signal a group by a PID that we have already reaped.
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                    status["group_cleanup"] = "signalled"
                except ProcessLookupError:
                    status["group_cleanup"] = "absent"
                except OSError:
                    status["group_cleanup"] = "failed"
                    p.kill()
                    raise
                finally:
                    p.wait()
            status["returncode"] = p.returncode


SKIP = set(
    ".git .ssh .gnupg .aws .Trash node_modules .venv venv __pycache__ CloudStorage Mobile Documents".split()
) - {"Documents", "Mobile"}
SKIP.update(
    [
        "Mobile Documents",
        "Library",
        "Photos Library.photoslibrary",
        "System",
        "private",
        "dev",
        "proc",
        "Volumes",
        "Network",
        ".Spotlight-V100",
        "site-packages",
        "dist-packages",
        "__pypackages__",
        ".npm",
        ".cargo",
        ".rustup",
        ".pnpm-store",
        "Keychains",
        "Backups.backupdb",
        ".gradle",
        ".m2",
        ".Trashes",
    ]
)


def quick_root(path):
    return sys.platform != "darwin" or path != Path("/Users/Shared")


def excluded_root(path):
    return any(
        x in path.parts
        for x in ("CloudStorage", "Mobile Documents", "Network", "System")
    )


def lms_inventory(home, base, local):
    lms = home / ".lmstudio/bin/lms"
    if not local(lms) or not lms.is_file() or not local(lms.resolve()):
        return b"[]"
    env = {
        "HOME": str(home),
        "PATH": "/usr/bin:/bin"
        if sys.platform == "linux"
        else "/usr/bin:/bin:/opt/homebrew/bin",
        "NO_COLOR": "1",
    }
    with supervised_output([lms, "ls", "--json"], env, base, None, 25, {}) as buf:
        return bytes(buf)


def private_creation_mask():
    os.umask(0o077)


def protected_package_file(path):
    info = path.lstat()
    return stat.S_ISREG(info.st_mode) and not (info.st_mode & 0o022)


def volume(path):
    return path.stat().st_dev


def local_directory(info, device):
    return (
        stat.S_ISDIR(info.st_mode)
        and info.st_dev == device
        and not placeholder(info)
    )


def regular(path):
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or placeholder(info):
        raise OSError("not local regular file")
    return info


def stream_identity(stream):
    return artifact_identity(os.fstat(stream.fileno()))


def read_file(path):
    before = regular(path)
    stream = os.fdopen(os.open(path, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY), "rb")
    try:
        if not os.path.samestat(before, os.fstat(stream.fileno())):
            raise OSError("file replaced at open")
        return stream
    except BaseException:
        stream.close()
        raise


def read_at(stream, count, offset):
    return os.pread(stream.fileno(), count, offset)


class PackFileError(OSError):
    pass


def read_pack_files(path, limits):
    """Read an exact, bounded set of local members via a held directory handle."""

    def require(condition, detail):
        if not condition:
            raise PackFileError(detail)

    if sys.platform not in ("darwin", "linux"):
        raise PackFileError("unsupported pack filesystem provider")
    local = local_check()
    require(
        local(path) and not any(p.is_symlink() for p in reversed(path.parents)),
        "not a local pack path",
    )
    directory = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        before = os.fstat(directory)
        require(not placeholder(before), "placeholder directory")
        seen = set()
        with os.scandir(directory) as entries:
            for entry in entries:
                require(
                    entry.name in limits and entry.name not in seen,
                    "unexpected pack entry",
                )
                seen.add(entry.name)
        require(seen == limits.keys(), "incomplete pack")
        files = {}
        for name, limit in limits.items():
            require(local(path / name), "nonlocal member")
            initial = os.stat(name, dir_fd=directory, follow_symlinks=False)
            require(
                initial.st_dev == before.st_dev
                and initial.st_nlink == 1
                and 0 < initial.st_size <= limit,
                "invalid member",
            )
            identity = artifact_identity(initial)
            fd = os.open(
                name, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY, dir_fd=directory
            )
            with os.fdopen(fd, "rb") as f:
                require(artifact_identity(os.fstat(fd)) == identity, "member changed")
                files[name] = f.read(limit + 1)
                require(
                    len(files[name]) == initial.st_size
                    and artifact_identity(os.fstat(fd)) == identity,
                    "member changed",
                )
        after = path.lstat()
        require(
            os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns,
            "directory changed",
        )
        return files
    finally:
        os.close(directory)
