"""Private per-user installer. The reviewed checkout is the trust anchor."""

import argparse
import contextlib
import hashlib
import json
import http.client
import os
from pathlib import Path
import platform
import re
import signal
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BUNDLE_ONLY = False  # Set by the private offline archive builder, never a CLI option.
MANAGED = False  # Set only by the dependency-managed archive builder.
# Private build with third-party notices. Refresh only after source and wheel review.
VERSION = "1.1.0.dev40"
WHEEL = f"mavris-{VERSION}-py3-none-any.whl"
DIGEST = "87dddbbbb3a5e30516f5ab483f06e5d5a4d5d53853d7a688b7abd2907d22b22e"
BUILD = (
    "requirements/build-cp312-macos-arm64.lock",
    "6375cca9b7491204c02617b34b5cbfc6babdda07b3e79b2f2a5f98bd4870b948",
    "requirements/build-sources.tsv",
    "fa653d225086ae6dc274e88501c441ae8405e71c30fc5b1e6cddf45f2d9ee7d3",
)
LOCKS = {
    "darwin": (
        "requirements.lock",
        "f7f04a394af8f261bf1b3fac7ca69a25aad4004e29f17d782d778198b877f664",
        "sources.tsv",
        "e911df71941e52ea45543396b95dd637e335e1217e944851d3b44edcbb38a787",
    ),
    "linux": (
        "requirements/cp312-linux-arm64.lock",
        "d8728fd72a514f1803140808f9647720582d2385ac8e5aff795fae4d5d9a3ac8",
        "requirements/cp312-linux-arm64.tsv",
        "9fc0302eec7d1d8df716c465b7ac5093530f288de72b39c6e21d9bd48eb3ad09",
    ),
}


# Independently pinned supplemental texts, not a package-wide license grant.
COMMON_NOTICES = {
    "47db0792b66dd6025894c7fce39fce9e5304345230f584e167473bca62788d5e": "YARA-Bison.txt",
    "a1f30b77c01e0995fa32a00119e00749e8731ee8a3c4c3549bce74083c72b0b6": "CRC32C-1.1.2.txt",
    "7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a": "OpenSSL-3.5.0.txt",
    "f8f613eea25f7b460e4ccd867df72a75156bffb2dcb522655e9a61fcdcd0daa1": "YARA-Authors.txt",
    "aa0abcac28d9870d8b39f2e1168c44817393a55cfb3158cac3ae0fde7ee20ebe": "YARA-Avast-Authenticode.txt",
    "543a9c5ddfd5e71dd12f6ee10940c94409797733c29a20ec5df58e4e232e774a": "YARA-Lexer.txt",
    "ad18f3db3225882e03535e586402699684c744115a667dbbc240ef02b16fdbfc": "YARA-TLSH-C.txt",
    "36d9dca36f870dd3072b32d0f884ff7879b9ef7758fc7278fc9faaf74f4c502e": "YARA-dotnet.txt",
}
PLATFORM_NOTICES = {
    "darwin": {
        "32434afcc8666ba060e111d715bfdb6c2d5dd8a35fa4d3ab8ad67d8f850d2f2b": "GCC-13.4.0-libquadmath-COPYING.LIB",
        "665e5780b5f7a504cfaa024d5a028156990adad4b96907538626310c9b775185": "GCC-13.4.0-libquadmath-Sun-1993-2011.txt",
        "565eff8b979411888b4fc163ba49daf7ad9beba47ee485942f032edcefd17948": "GCC-13.4.0-libquadmath-Sun-1993.txt",
    },
    "linux": {
        "c32913b33252e71190af2066f08115c69bc9fddadf3bf29296e20c835389841c": "OpenSSL-1.1.1w.txt"
    },
}


def native_notices(system):
    verified = {}
    for checksum, filename in (COMMON_NOTICES | PLATFORM_NOTICES[system]).items():
        member = checksum + ".txt" if BUNDLE_ONLY or MANAGED else filename
        try:
            verified[filename] = pinned_bytes("LICENSES/" + member, checksum)
        except (OSError, RuntimeError) as exc:
            raise RuntimeError("Missing or altered native notice: " + filename) from exc
    return verified


def install_notices(release, notices):
    folder = release / "share/mavris/licenses"
    share = release / "share"
    share.mkdir(mode=0o700, exist_ok=True)
    safe_dir(share)
    folder.parent.mkdir(mode=0o700)
    folder.mkdir(mode=0o700)
    for name, data in notices.items():
        with (folder / name).open("xb") as stream:
            stream.write(data)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def local_chunks(path, limit):
    """Bound reads to the regular file checked at open, even if it grows."""
    before = path.lstat()
    require(
        stat.S_ISREG(before.st_mode) and before.st_size <= limit,
        "Expected a size-limited regular installer input",
    )
    identity = file_stamp(before)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        require(
            file_stamp(os.fstat(stream.fileno())) == identity,
            "Installer input changed before read",
        )
        left = before.st_size
        while left:
            chunk = stream.read(min(left, 1 << 20))
            require(chunk, "Installer input truncated")
            left -= len(chunk)
            yield chunk
        require(
            not stream.read(1)
            and file_stamp(os.fstat(stream.fileno())) == identity
            and file_stamp(path.lstat()) == identity,
            "Installer input changed during read",
        )


def stage_wheel(source, dest, limit):
    # Only the private staging copy is hashed against the pin and given to pip.
    with dest.open("xb") as target:
        for chunk in local_chunks(source, limit):
            target.write(chunk)


def pinned_bytes(name, expected):
    # Parse only the bytes we hashed. Never reopen the original as pip input.
    data = b"".join(local_chunks(ROOT / name, 128 << 10))
    require(
        hashlib.sha256(data).hexdigest() == expected,
        "Unapproved dependency lock or sources",
    )
    return data


def pins(profile):
    lock, expected, sources, source_hash = profile
    urls = dict(
        line.split("\t")
        for line in pinned_bytes(sources, source_hash).decode("ascii").splitlines()
    )
    for line in pinned_bytes(lock, expected).decode("ascii").splitlines():
        pin, checksum = line.split(" --hash=sha256:")
        name = pin.split("==")[0]
        url = urls.pop(name)
        require(
            re.fullmatch(
                r"https://files\.pythonhosted\.org/packages/[a-f0-9/]+/[A-Za-z0-9_.+-]+\.whl",
                url,
            ),
            "Invalid wheel URL",
        )
        yield url.rsplit("/", 1)[1], checksum, url
    require(not urls, "Unexpected dependency source")


class OfflineNetworkAttempt(BaseException):
    """Stop setup even if a library would suppress a failed network request."""


def guard_offline_parent():
    """Catch accidental Python socket use in this process only, not a sandbox."""
    ready = False

    def guard(event, args):
        nonlocal ready
        if event == "mavris.offline.probe":
            ready = True
        elif event.startswith("socket.") or event in (
            "http.client.connect",
            "urllib.Request",
        ):
            raise OfflineNetworkAttempt

    sys.addaudithook(guard)
    # An existing hook can silently prevent registration.
    sys.audit("mavris.offline.probe")
    require(ready, "Offline Python network guard unavailable")
    print("Offline Python network guard active (setup process only).", flush=True)


def download(url, dest, client):
    require(not BUNDLE_ONLY, "Offline installer cannot download dependencies")
    # Same approved host only. No redirect, proxy, cookies, credentials or index.
    require(
        re.fullmatch(
            r"https://files[.]pythonhosted[.]org/packages/[a-zA-Z0-9_./+-]+[.]whl", url
        ),
        "Unexpected wheel location",
    )
    path = url.removeprefix("https://files.pythonhosted.org")
    # A server may close a keep-alive connection between requests. Retry
    # only a previously connected GET that failed before response headers.
    connected = client.sock is not None
    try:
        client.request("GET", path)
        response = client.getresponse()
    except (ConnectionResetError, BrokenPipeError):
        if not connected:
            raise
        client.close()
        client.request("GET", path)
        response = client.getresponse()
    try:
        require(response.status == 200, "Wheel download failed")
        total = 0
        with dest.open("xb") as f:
            while block := response.read(1 << 20):
                total += len(block)
                require(total <= 128 << 20, "Wheel exceeds size budget")
                f.write(block)
    finally:
        response.close()


def local_wheel(folders, name):
    for base in folders:
        path = base / name
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise RuntimeError(
                "Cannot check local wheels. Check --wheelhouse directories and permissions."
            ) from exc
        return path
    return None


def check_inputs(args, required):
    # Archives already hash every member against the approved wheel set.
    # A checkout can combine multiple local directories with pinned downloads.
    if args.wheel:
        require(args.wheel.name == WHEEL, "Expected " + WHEEL)
    missing = []
    verified = 0
    for name, checksum in required.items():
        source = args.wheel if name == WHEEL else local_wheel(args.wheelhouse, name)
        if source is None:
            missing.append(name)
            continue
        limit = (4 << 20) - 1 if name == WHEEL else 128 << 20
        if not args.dry_run:
            try:
                info = source.lstat()
            except OSError as exc:
                raise RuntimeError(
                    "Missing or unreadable local wheel: " + name
                ) from exc
            require(
                stat.S_ISREG(info.st_mode) and info.st_size <= limit,
                "Invalid local wheel: " + name,
            )
        else:
            hasher = hashlib.sha256()
            try:
                for chunk in local_chunks(source, limit):
                    hasher.update(chunk)
            except (OSError, RuntimeError) as exc:
                raise RuntimeError("Missing or invalid local wheel: " + name) from exc
            require(hasher.hexdigest() == checksum, "Integrity failure: " + name)
            verified += 1
    if missing and args.offline:
        examples = ", ".join(missing[:3])
        raise RuntimeError(
            f"Offline wheels missing: {len(missing)} of {len(required)}. "
            f"Examples: {examples}. Supply the reviewed files with --wheelhouse."
        )
    if args.dry_run:
        print(f"Local wheels verified: {verified}. Downloads needed: {len(missing)}.")
        if not args.wheel:
            print("The MAVRIS wheel will be built and verified during installation.")


def collect(profile, args, folder):
    items = list(pins(profile))
    stage = "Build" if profile == BUILD else "Runtime"
    print(f"{stage} dependencies: checking {len(items)} wheels", flush=True)
    with contextlib.ExitStack() as stack:
        client = None
        for index, (name, checksum, url) in enumerate(items, 1):
            dest = folder / name
            if not dest.exists():
                source = local_wheel(args.wheelhouse, name)
                if source:
                    stage_wheel(source, dest, 128 << 20)
                else:
                    require(
                        not (BUNDLE_ONLY or args.offline),
                        "Offline wheel missing: " + name,
                    )
                    require(url is not None, "Missing local-only wheel: " + name)
                    if client is None:
                        client = stack.enter_context(
                            contextlib.closing(
                                http.client.HTTPSConnection(
                                    "files.pythonhosted.org", timeout=30
                                )
                            )
                        )
                    download(url, dest, client)
            require(digest(dest) == checksum, "Integrity failure: " + name)
            if index == 1 or index % 10 == 0 or index == len(items):
                print(f"{stage} wheels verified: {index}/{len(items)}", flush=True)


@contextlib.contextmanager
def cancellation():
    # Do not raise between spawning the leader and acquiring its Popen handle.
    # The installer CLI is single threaded. Restore the caller's signal policy.
    pending = []
    previous = {}
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(
                sig, lambda number, frame: pending.append(number)
            )
        yield pending
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    if pending:
        raise KeyboardInterrupt


def execute(cmd, cwd, home, *, timeout=600, **extra):
    import time

    env = dict(
        HOME=str(home),
        PATH="/usr/bin:/bin",
        PIP_CONFIG_FILE=os.devnull,
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONNOUSERSITE="1",
        **extra,
    )
    # Keep build helpers out of the caller's process group. On a timeout or
    # cancellation, stop the group before the staging directory is removed.
    # Do not signal a reaped leader's potentially recycled process group ID.
    with (
        cancellation() as pending,
        subprocess.Popen(
            cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, start_new_session=True
        ) as child,
    ):
        try:
            deadline = time.monotonic() + timeout
            while True:
                if pending:
                    raise KeyboardInterrupt
                left = deadline - time.monotonic()
                if left <= 0:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                try:
                    status = child.wait(timeout=min(0.25, left))
                    break
                except subprocess.TimeoutExpired:
                    continue
        except BaseException:
            if child.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)
                child.wait()
            raise
        if status:
            raise subprocess.CalledProcessError(status, cmd)


def build_step(cmd, scratch):
    """Dependency acquisition is separate. Build and install only local inputs."""
    if sys.platform == "darwin":
        # A parent sandbox around doctor would prevent its own worker sandbox.
        # Apply this restriction only to environment creation, pip and builds.
        cmd = [
            "/usr/bin/sandbox-exec",
            "-p",
            "(version 1)(allow default)(deny network*)",
            *cmd,
        ]
    execute(cmd, scratch, scratch)


def provision(env, profile, folder, scratch, application=False):
    verified = pinned_bytes(*profile[:2])
    build_step([sys.executable, "-IB", "-m", "venv", env], scratch)
    python = env / "bin/python"
    pip = [
        python,
        "-IB",
        "-m",
        "pip",
        "--isolated",
        "--disable-pip-version-check",
        "--no-cache-dir",
    ]
    cmd = [
        *pip,
        "install",
        "-q",
        "--no-index",
        "--only-binary=:all:",
        "--require-hashes",
        "--find-links",
        folder,
        "-r",
    ]
    with tempfile.NamedTemporaryFile(dir=scratch, suffix=".lock") as snapshot:
        snapshot.write(verified)
        if application:
            snapshot.write(
                f"\nmavris=={VERSION} --hash=sha256:{DIGEST}\n".encode("ascii")
            )
        snapshot.flush()
        build_step([*cmd, Path(snapshot.name)], scratch)
    build_step([*pip, "check"], scratch)
    return python


def prepare(args, scratch):
    folder = scratch / "wheels"
    folder.mkdir()
    if args.wheel:
        require(
            args.wheel.name == WHEEL
            and args.wheel.is_file()
            and args.wheel.stat().st_size < 4 << 20,
            "Expected " + WHEEL,
        )
        stage_wheel(args.wheel, folder / WHEEL, (4 << 20) - 1)
    else:
        collect(BUILD, args, folder)
        python = provision(scratch / "builder", BUILD, folder, scratch)
        # Build only from the reviewed checkout. Do not copy its state or caches.
        build_step(
            [
                python,
                "-IB",
                "-m",
                "build",
                "--no-isolation",
                "--outdir",
                scratch / "out",
                ROOT,
            ],
            scratch,
        )
        stage_wheel(scratch / "out" / WHEEL, folder / WHEEL, (4 << 20) - 1)
    require(
        digest(folder / WHEEL) == DIGEST,
        "Application wheel does not match the reviewed build",
    )
    print("Application wheel verified", flush=True)
    collect(LOCKS[sys.platform], args, folder)
    print("Runtime wheels verified", flush=True)
    return folder


def mac_requirements():
    # The approved yara-python wheel targets macosx_15_0_arm64.
    release = platform.mac_ver()[0]
    require(
        re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,4}){0,2}", release)
        and int(release.split(".")[0]) >= 15,
        "The pinned YARA wheel requires macOS 15 or newer",
    )
    for tool in ("/usr/bin/sandbox-exec", "/bin/ps"):
        require(
            Path(tool).is_file() and os.access(tool, os.X_OK),
            "Required macOS control unavailable: " + tool,
        )


def linux_requirements():
    import ctypes

    libc, version = platform.libc_ver()
    numbers = version.split(".")[:2]
    require(
        libc == "glibc"
        and re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,4}(?:\.[0-9]{1,4})?", version)
        and tuple(map(int, numbers)) >= (2, 28),
        "Use a Linux ARM64 host with glibc >= 2.28; musl wheels are not approved",
    )
    require(
        Path("/proc/self/statm").is_file() and os.access("/proc/self/statm", os.R_OK),
        "Linux requires readable procfs for scanner supervision",
    )
    try:
        sec = ctypes.CDLL("libseccomp.so.2")
        for symbol in (
            "seccomp_init",
            "seccomp_syscall_resolve_name",
            "seccomp_rule_add",
            "seccomp_load",
            "seccomp_release",
        ):
            getattr(sec, symbol)
        sec.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
        require(
            sec.seccomp_syscall_resolve_name(b"fchmodat2") >= 0,
            "Linux requires a libseccomp runtime that recognizes fchmodat2",
        )
    except (OSError, AttributeError) as exc:
        raise RuntimeError(
            "Linux requires the distribution libseccomp runtime (libseccomp.so.2)"
        ) from exc
    require(
        ctypes.CDLL(None).syscall(444, None, 0, 1) >= 3,
        "Linux requires Landlock ABI >= 3 available to the current user",
    )
    try:
        distro = platform.freedesktop_os_release()
    except OSError:
        distro = {}
    # Do not echo arbitrary os-release text to the terminal.
    print(
        "Linux distribution:",
        *(
            v if re.fullmatch(r"[a-zA-Z0-9._-]{1,48}", v) else "unknown"
            for v in (distro.get("ID", ""), distro.get("VERSION_ID", ""))
        ),
    )


def preflight(uninstall=False):
    require(
        sys.version_info[:2] == (3, 12)
        and platform.python_implementation() == "CPython",
        "CPython 3.12 required",
    )
    require(
        sys.platform in LOCKS and platform.machine().lower() in ("arm64", "aarch64"),
        "Experimental installer requires macOS or Linux ARM64",
    )
    require(os.geteuid() != 0, "Run as the intended user, not root")
    if uninstall:
        return
    try:
        import ensurepip
        import venv
        import sqlite3
        import ssl
        import ctypes
        import resource
        import fcntl

        require(
            ensurepip.version()
            and venv.EnvBuilder
            and sqlite3.sqlite_version
            and ssl.OPENSSL_VERSION
            and ctypes.CDLL
            and resource.setrlimit
            and fcntl.flock,
            "Incomplete CPython runtime",
        )
    except (ImportError, OSError, AttributeError) as exc:
        raise RuntimeError(
            "Use a complete CPython 3.12 with venv, ensurepip, SQLite, SSL, ctypes, resource and fcntl "
            "(python.org on macOS; distribution Python and matching venv package on Linux)"
        ) from exc
    require(
        hasattr(os, "pread") and hasattr(os, "O_NOFOLLOW"),
        "Missing pread or O_NOFOLLOW filesystem controls",
    )
    if sys.platform == "linux":
        linux_requirements()
    else:
        mac_requirements()
    print(
        "MAVRIS preview setup ·",
        sys.platform,
        platform.machine(),
        platform.python_version(),
        flush=True,
    )


def safe_dir(path):
    require(
        path.resolve() == path
        and path.is_dir()
        and path.stat().st_uid == os.getuid()
        and not path.stat().st_mode & 0o022,
        "Unsafe directory permissions or owner",
    )


@contextlib.contextmanager
def lock(path, *, create=True):
    import fcntl

    flags = os.O_NOFOLLOW | os.O_RDWR | os.O_NONBLOCK
    if create:
        flags |= os.O_CREAT
    with os.fdopen(
        os.open(path, flags, 0o600),
        "r+",
    ) as stream:
        info = os.fstat(stream.fileno())
        require(private_file(path)[:2] == (info.st_dev, info.st_ino), "Invalid lock")
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("Setup or audit active; retry when finished") from exc
        require(private_file(path)[:2] == (info.st_dev, info.st_ino), "Replaced lock")
        yield


def check_existing_state(state):
    """Do not initialize missing files or open SQLite during setup preflight."""
    if not os.path.lexists(state):
        return
    safe_dir(state)
    require(
        not state.stat().st_mode & 0o077, "Existing state directory must be private"
    )
    try:
        for name in ("audit.lock", "config.toml", "registry.sqlite3"):
            private_file(state / name)
        with lock(state / "audit.lock", create=False):
            pass
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"Existing state incomplete: missing {Path(exc.filename).name}. "
            "Locate the original state before setup. Do not initialize a replacement."
        ) from exc


def switch(current, release):
    with tempfile.TemporaryDirectory(dir=current.parent) as tmp:
        link = Path(tmp) / "link"
        link.symlink_to(release.name)
        os.replace(link, current)


def plan(args, *, staged=False):
    home = Path.home()
    prefix = args.prefix or home / ".local"
    require(
        prefix.is_absolute()
        and prefix.resolve() == prefix
        and prefix.is_relative_to(home)
        and not re.search(r"""['"$`\\\x00-\x1f:]""", str(prefix)),
        "Use a canonical per-user prefix without shell metacharacters",
    )
    lib = prefix / "lib/mavris-wheels"
    current = lib / "current"
    commands = {
        prefix / "bin" / name: current / "bin" / name
        for name in ("mavris", "model-audit")
    }
    for path in (home, prefix, prefix / "lib", lib, prefix / "bin"):
        if os.path.lexists(path):
            safe_dir(path)
    state = home / "Library/Application Support/mavris"
    if sys.platform == "linux":
        data = Path(os.environ.get("XDG_DATA_HOME") or home / ".local/share")
        require(data.is_absolute(), "XDG_DATA_HOME must be absolute")
        state = data / "mavris"
    else:
        require(
            not os.path.lexists(home / ".local/share/model-audit")
            and not os.path.lexists(home / ".local/lib/mavris/current"),
            "Existing source deployment protected; use a clean test home",
        )
    require(
        state.resolve() == state
        and not (prefix / "bin").is_relative_to(state)
        and not state.is_relative_to(prefix / "bin")
        and not lib.is_relative_to(state)
        and not state.is_relative_to(lib),
        "Unsafe state location",
    )
    existing = current.is_symlink()
    require(existing or not os.path.lexists(current), "Unmanaged installation")
    if existing:
        target = current.readlink()
        require(
            re.fullmatch("release-[a-zA-Z0-9_-]+", str(target))
            and current.resolve() == lib / target,
            "Invalid current release",
        )
        safe_dir(lib / target)
        marker = lib / target / ".mavris-state"
        registry = lib / target / ".mavris-registry"
        private_file(marker)
        private_file(registry)
        require(
            marker.stat().st_size <= 16384 and marker.read_text() == str(state),
            "State binding changed",
        )
        require(
            (state / "registry.sqlite3").is_file()
            and (state / "config.toml").is_file(),
            "Restore existing state before setup",
        )
        require(
            registry.stat().st_size < 128
            and registry.read_text() == registry_binding(state),
            "Registry identity binding mismatch; restore the enrolled database",
        )
    require(
        existing == (args.repair or args.upgrade or args.uninstall),
        "Use --upgrade or --repair for a managed installation, neither for a fresh one",
    )
    for path, dest in commands.items():
        if os.path.lexists(path):
            require(
                existing and path.is_symlink() and path.readlink() == dest,
                "Refusing to overwrite an existing command",
            )
        elif existing:
            require(args.repair or args.uninstall, "Missing command; use --repair")
    for path in (
        () if args.uninstall or staged else (prefix, Path(tempfile.gettempdir()))
    ):
        base = path
        while not base.exists():
            require(base.parent != base, "Cannot identify installation filesystem")
            base = base.parent
        require(
            base.is_dir() and os.access(base, os.W_OK | os.X_OK),
            "Setup directory is not writable",
        )
        require(
            shutil.disk_usage(base).free >= 700 << 20, "Need 700 MiB free for setup"
        )
    return home, lib, current, commands, state


def contents(release):
    # Never follow directory symlinks or claim ownership of later additions.
    records = {}
    for path in release.rglob("*"):
        rel = str(path.relative_to(release))
        if path.is_symlink():
            records[rel] = ["link", str(path.readlink())]
        elif path.is_dir():
            records[rel] = ["directory"]
        elif path.is_file() and rel != ".mavris-files.json":
            records[rel] = ["file", digest(path)]
    return records


def registry_binding(state):
    private_file(state / "registry.sqlite3")
    info = (state / "registry.sqlite3").lstat()
    require(info.st_ino, "Registry identity unavailable")
    return f"{info.st_dev}:{info.st_ino}"


def private_file(path):
    import stat

    info = path.lstat()
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and info.st_nlink == 1
        and not info.st_mode & 0o077,
        "Unsafe state file; retaining data",
    )
    return (info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns)


def removal_plan(state, release, mode):
    import sqlite3

    try:
        return inspect_state(state, release, mode)
    except sqlite3.Error as exc:
        raise RuntimeError("Cannot verify state database; retaining data") from exc


def inspect_state(state, release, mode):
    """Authorize only known local state, never paths from configuration or reports."""
    import sqlite3
    import tomllib

    require(
        state.is_relative_to(Path.home())
        and state != Path.home()
        and not state.is_mount(),
        "State removal requires a non-mounted user state directory inside HOME",
    )
    safe_dir(state)
    require(not state.stat().st_mode & 0o077, "State must be private")
    registry = state / "registry.sqlite3"
    private_file(registry)
    binding = release / ".mavris-registry"
    require(
        binding.is_file()
        and not binding.is_symlink()
        and binding.stat().st_size < 128
        and binding.read_text() == registry_binding(state),
        "No matching managed registry identity; retaining data",
    )
    config = state / "config.toml"
    files = {config: private_file(config)}
    require(config.stat().st_size <= 4 << 20, "Oversized configuration")
    settings = tomllib.loads(config.read_text())
    require({"timeout", "header_mib"} <= settings.keys(), "Unknown configuration")
    if mode == "reset":
        defaults = release / "lib/python3.12/site-packages/mavris/config.example.toml"
        require(
            defaults.resolve() == defaults
            and defaults.is_file()
            and defaults.stat().st_size < 65536,
            "Invalid default configuration",
        )
        raw = defaults.read_bytes()
        require(
            hashlib.sha256(raw).hexdigest()
            == "1684cac9bc7cd9c8be15fc793906919b842546ea354caeb22d93f71fbfe5e862",
            "Changed default configuration",
        )
        return files, raw
    require(mode == "purge", "Unknown removal mode")
    require(
        {p.name for p in state.iterdir()}
        == {
            "config.toml",
            "registry.sqlite3",
            "audit.lock",
            "reports",
            "rules",
            "logs",
        },
        "Unexpected or missing state entries; retaining data",
    )
    for folder in (state / "rules", state / "logs", state / "reports"):
        safe_dir(folder)
        require(
            not folder.is_mount() and not folder.stat().st_mode & 0o077,
            "Unsafe state directory",
        )
    lockfile = state / "audit.lock"
    files[lockfile] = private_file(lockfile)
    require(
        lockfile.stat().st_size == 0 and not any((state / "logs").iterdir()),
        "Unknown lock or log contents",
    )
    for rule in (state / "rules").iterdir():
        require(rule.name == "active.json", "Unrecognized rule file")
        files[rule] = private_file(rule)
        require(
            rule.stat().st_size < 4 << 20
            and digest(rule)
            == "d507eac6ba8e5c595a923864670704a7625d1dc9b9cd9bf3c926b58f876af736",
            "Changed rule file",
        )
    files[registry] = private_file(registry)
    with contextlib.closing(
        sqlite3.connect(registry.as_uri() + "?mode=ro&immutable=1", uri=True)
    ) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        # Allow only the reviewed dev12 catalog, before or after signed pack
        # enrollment. Matching table names alone misses altered columns,
        # extra views and triggers. Never import code from the installation.
        old_limit = db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 65536)
        catalog = db.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name LIMIT 19"
        ).fetchall()
        expected = {
            8: "4747f218987e4f30efe3af2699dfdb7dada2dae49e38cda09958f41a50c362b0",
            18: "b3b94d6a0185e0f802569e123d0607821a145f73b156d04a45a0060b4ae405fe",
        }
        require(
            hashlib.sha256(json.dumps(catalog).encode()).hexdigest()
            == expected.get(len(catalog)),
            "Unknown registry schema; retaining data",
        )
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, old_limit)
        require(
            db.execute("PRAGMA quick_check(1)").fetchone() == ("ok",),
            "Unknown or invalid registry",
        )
        for path in (state / "reports").iterdir():
            match = re.fullmatch(r"([1-9][0-9]{0,17})\.(json|html)", path.name)
            require(match, "Unrecognized report; retaining data")
            files[path] = private_file(path)
            run = int(match[1])
            row = db.execute(
                "SELECT started, mode FROM runs WHERE id=?", (run,)
            ).fetchone()
            require(row, "Report not bound to registry")
            with path.open("rb") as stream:
                prefix = stream.read(1024)
            if match[2] == "json":
                expected = (
                    json.dumps(dict(run=run, started=row[0], mode=row[1]), indent=2)[
                        :-2
                    ]
                    + ","
                )
                require(
                    prefix.startswith(expected.encode()), "Unrecognized JSON report"
                )
            else:
                require(
                    prefix.startswith(
                        b"<meta charset=utf-8><meta http-equiv=Content-Security-Policy"
                    )
                    and b"<title>MAVRIS</title>" in prefix
                    and b"<h1>MAVRIS</h1>" in prefix,
                    "Unrecognized HTML report",
                )
    return files, None


def confirm_removal(state, release, mode):
    plan = removal_plan(state, release, mode)
    phrase = "DELETE MAVRIS HISTORY" if mode == "purge" else "RESET MAVRIS CONFIG"
    print("State:", ascii(str(state)), flush=True)
    require(
        input(f"Irreversible. Type {phrase} to confirm: ") == phrase,
        "Cancelled; data retained",
    )
    require(plan == removal_plan(state, release, mode), "State changed; cancelled")
    return plan


def clear_state(state, files, defaults):
    for path, identity in files.items():
        require(private_file(path) == identity, "State changed; stopping removal")
    if defaults is not None:
        with tempfile.TemporaryDirectory(dir=state) as d:
            config = Path(d) / "config.toml"
            config.write_bytes(defaults)
            os.replace(config, state / "config.toml")
        print(
            "Personal configuration reset to defaults. Registry and reports retained."
        )
        return
    # No recursive removal. Keep the lock held until all data files are gone.
    for path in sorted(
        files, key=lambda p: p.name in ("registry.sqlite3", "audit.lock")
    ):
        if path.name != "audit.lock":
            require(
                private_file(path) == files[path], "State changed; stopping removal"
            )
            path.unlink()
    for name in ("reports", "rules", "logs"):
        (state / name).rmdir()
    require(
        private_file(state / "audit.lock") == files[state / "audit.lock"],
        "Lock changed",
    )
    (state / "audit.lock").unlink()
    state.rmdir()
    print("Managed configuration, registry, reports and active rules removed.")


MANIFEST_LIMIT = 16 << 20


def release_records(release, state, identities):
    """Read only bounded, private enrollment records, including older releases."""

    def read(name, limit):
        path = release / name
        before = private_file(path)
        require(before[2] <= limit, "Oversized release record")
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            require((info.st_dev, info.st_ino) == before[:2], "Release record replaced")
            data = stream.read(limit + 1)
        require(
            len(data) == before[2] and before == private_file(path),
            "Release record changed",
        )
        identities[path] = before
        return data

    def unique(pairs):
        values = dict(pairs)
        require(len(values) == len(pairs), "Duplicate release manifest key")
        return values

    marker = read(".mavris-state", 16384)
    require(
        marker == str(state).encode(), "Unknown release directory; refusing removal"
    )
    entries = json.loads(
        read(".mavris-files.json", MANIFEST_LIMIT), object_pairs_hook=unique
    )
    require(
        isinstance(entries, dict)
        and ".mavris-files.json" not in entries
        and entries.get(".mavris-state")
        == ["file", hashlib.sha256(marker).hexdigest()],
        "Invalid release manifest",
    )
    return entries


def file_stamp(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_ctime_ns,
        info.st_mtime_ns,
        info.st_nlink,
    )


def release_removal(release, entries, plan):
    """Only descend through recorded directories; never follow directory links."""

    device = release.lstat().st_dev

    def visit(root, parent, original):
        require(original == file_stamp(os.fstat(parent)), "Release directory changed")
        matched = {}
        plan[root] = (original, matched)
        for name in os.listdir(parent):
            path = root / name
            key = str(path.relative_to(release))
            manifest = key == ".mavris-files.json"
            if not manifest and key not in entries:
                continue
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            stamp = file_stamp(info)
            if stat.S_ISDIR(info.st_mode):
                if entries.get(key) == ["directory"]:
                    require(
                        info.st_dev == device and not path.is_mount(),
                        "Mounted release directory",
                    )
                    child = os.open(name, flags_dir, dir_fd=parent)
                    try:
                        visit(path, child, stamp)
                    finally:
                        os.close(child)
                continue
            if info.st_nlink != 1 or info.st_dev != device:
                continue
            if stat.S_ISLNK(info.st_mode):
                record = ["link", os.readlink(name, dir_fd=parent)]
            elif stat.S_ISREG(info.st_mode):
                flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
                with os.fdopen(os.open(name, flags, dir_fd=parent), "rb") as stream:
                    require(
                        file_stamp(os.fstat(stream.fileno())) == stamp,
                        "Release file replaced",
                    )
                    record = ["file", hashlib.file_digest(stream, "sha256").hexdigest()]
            else:
                continue
            if manifest or entries[key] == record:
                matched[name] = stamp

    flags_dir = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root_fd = os.open(release, flags_dir)
    try:
        visit(release, root_fd, file_stamp(release.lstat()))
    finally:
        os.close(root_fd)
    require(
        release in plan and ".mavris-files.json" in plan[release][1],
        "Incomplete release inspection",
    )


def check_release_files(plan, *, delete=False):
    for folder, (original, matched) in plan.items():
        parent = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            require(
                file_stamp(os.fstat(parent)) == original,
                "Release directory changed; stopping removal",
            )
            for name, stamp in matched.items():
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                require(
                    file_stamp(info) == stamp, "Release file changed; stopping removal"
                )
                if delete:
                    os.unlink(name, dir_fd=parent)
        finally:
            os.close(parent)


def remove(lib, current, commands, state, mode="keep"):
    if mode != "keep":
        private_file(state / "audit.lock")
    with lock(state / "audit.lock", create=False):
        identities = {}
        plan = {}
        active = file_stamp(current.lstat())
        for release in lib.glob("release-*"):
            safe_dir(release)
            require(not release.is_mount(), "Mounted release directory")
            manifest = release / ".mavris-files.json"
            if not os.path.lexists(manifest) and release != current.resolve():
                continue  # Unmanaged leftovers or an interrupted staging directory
            entries = release_records(release, state, identities)
            release_removal(release, entries, plan)
        if mode != "keep":
            removal = confirm_removal(state, current.resolve(strict=True), mode)
        for record, identity in identities.items():
            require(
                private_file(record) == identity, "Release record changed; cancelled"
            )
        require(
            current.is_symlink()
            and file_stamp(current.lstat()) == active
            and current.resolve() in plan,
            "Active release changed; cancelled",
        )
        check_release_files(plan)
        for path, dest in commands.items():
            if path.is_symlink() and path.readlink() == dest:
                path.unlink()
        current.unlink()
        check_release_files(plan, delete=True)
        for path in reversed(plan):
            # Removing managed children changes directory times and link counts.
            # Remove only empty directories with the original device and inode.
            if file_stamp(path.lstat())[:3] == plan[path][0][:3]:
                with contextlib.suppress(OSError):
                    path.rmdir()
            if path.parent == lib and path.exists():
                print("Modified or additional files retained in", path.name)
        if mode != "keep":
            clear_state(state, *removal)
            print("Application removed.")
            return
    print("Application removed. Configuration, registry and reports retained.")


def install(args):
    preflight(args.uninstall)
    home, lib, current, commands, state = plan(args)
    check_existing_state(state)
    if args.uninstall:
        print(
            {
                "keep": "Uninstall application only; keep all user data.",
                "reset": "Uninstall and reset config.toml. Keep signed publisher keys, rules and audit history.",
                "purge": "Uninstall and permanently remove settings, trusted references, reports, registry, rules and incident history for this user.",
            }[args.removal]
        )
        if args.dry_run and args.removal != "keep":
            removal_plan(state, current.resolve(strict=True), args.removal)
        if not args.dry_run:
            require(
                args.yes
                or input("Remove managed commands and installed files? [y/N] ").lower()
                in ("y", "yes"),
                "Cancelled",
            )
            with lock(lib / "setup.lock"):
                plan(args)
                remove(lib, current, commands, state, args.removal)
        return
    print(
        "Mode:",
        "offline" if args.offline else "pinned PyPI wheels",
        "·",
        "wheel" if args.wheel else "source",
    )
    required = {WHEEL: DIGEST} if args.wheel else {}
    for profile in (
        [LOCKS[sys.platform]] if args.wheel else [BUILD, LOCKS[sys.platform]]
    ):
        try:
            items = list(pins(profile))
            require(items, "Empty dependency profile")
            for name, checksum, _ in items:
                require(
                    required.setdefault(name, checksum) == checksum,
                    "Conflicting wheel pins",
                )
        except OSError as exc:
            raise RuntimeError(
                "Missing or unreadable dependency lock or source list; restore the reviewed checkout"
            ) from exc
    notices = native_notices(sys.platform)
    if not BUNDLE_ONLY and (
        args.dry_run or args.offline or args.wheel or args.wheelhouse
    ):
        # Diagnose missing files before asking for consent. Only dry runs
        # hash here; a real install still verifies the private staging copy.
        check_inputs(args, required)
    if args.dry_run:
        print("Prerequisites checked only. No installation or scanner verification.")
        return
    if not args.yes:
        require(
            input(
                "Install this experimental build for the current user? [y/N] "
            ).lower()
            in ("y", "yes"),
            "Cancelled",
        )
    lib.mkdir(mode=0o700, parents=True, exist_ok=True)
    with lock(lib / "setup.lock"), tempfile.TemporaryDirectory() as tmp:
        plan(args)
        check_existing_state(state)
        scratch = Path(tmp).resolve()
        folder = prepare(args, scratch)
        release = Path(tempfile.mkdtemp(prefix="release-", dir=lib))
        added = []
        try:
            print("Installing MAVRIS in an isolated environment", flush=True)
            provision(release, LOCKS[sys.platform], folder, scratch, True)
            install_notices(release, notices)
            doctor = [release / "bin/mavris", "--doctor"]
            marker = release / ".mavris-state"
            binding = release / ".mavris-registry"
            test_state = scratch / (
                "Library/Application Support/mavris"
                if sys.platform == "darwin"
                else ".local/share/mavris"
            )
            marker.write_text(str(test_state))
            binding.write_text("initialize")
            print("Checking scanner availability and isolation", flush=True)
            execute(doctor, scratch, scratch)
            print("Isolated doctor passed", flush=True)
            plan(args, staged=True)
            extra = (
                {"XDG_DATA_HOME": str(state.parent)} if sys.platform == "linux" else {}
            )
            marker.write_text(str(state))
            expected = registry_binding(state) if state.exists() else "initialize"
            binding.write_text(expected)
            execute(doctor, scratch, home, **extra)
            require(
                (state / "registry.sqlite3").is_file(), "Registry verification failed"
            )
            if expected == "initialize":
                expected = registry_binding(state)
                binding.write_text(expected)
            manifest = json.dumps(contents(release), sort_keys=True).encode()
            require(len(manifest) <= MANIFEST_LIMIT, "Oversized release record")
            (release / ".mavris-files.json").write_bytes(manifest)
            with lock(state / "audit.lock", create=False):
                require(
                    expected == registry_binding(state),
                    "Registry changed during installation",
                )
                plan(args, staged=True)
                for path, dest in commands.items():
                    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    if not os.path.lexists(path):
                        path.symlink_to(dest)
                        added.append(path)
                    else:
                        require(
                            path.is_symlink() and path.readlink() == dest,
                            "Command changed during installation",
                        )
                switch(current, release)
        except BaseException:
            if current.resolve() != release:
                for path in added:
                    if path.is_symlink() and path.readlink() == commands[path]:
                        path.unlink()
                shutil.rmtree(release)
            raise
    print("MAVRIS installed. No models scanned.")
    primary = next(iter(commands))
    print("Doctor passed. Replace /path/to/model with your model folder.")
    if shutil.which("mavris") == str(primary):
        command = "mavris"
    elif primary == Path.home() / ".local/bin/mavris":
        command = '"$HOME/.local/bin/mavris"'
    else:
        print("Use the installed command at", ascii(str(primary)))
        print('Arguments: --quick --model "/path/to/model"')
        command = None
    if command:
        print(f'First check: {command} --quick --model "/path/to/model"')
    print("Quick triage returns 30, not approval. Use --full before first use.")


def archive_profile(args):
    """An archive never falls back to checkout installation."""
    require(BUNDLE_ONLY != MANAGED, "Invalid archive mode")
    require(
        not MANAGED or not args.offline or args.uninstall,
        "For offline setup use the complete offline archive",
    )
    script = "scripts/managed_setup.py" if MANAGED else "scripts/offline_setup.py"
    require(
        not args.wheel and not args.wheelhouse,
        "Setup archive uses its own wheels only",
    )
    manifest = ROOT / "SHA256SUMS"
    require(
        manifest.is_file()
        and not manifest.is_symlink()
        and manifest.stat().st_size <= 128 << 10,
        "Missing or invalid installer manifest",
    )
    expected = {}
    for line in (
        b"".join(local_chunks(manifest, 128 << 10)).decode("ascii").splitlines()
    ):
        checksum, separator, name = line.partition("  ")
        require(
            separator
            and re.fullmatch("[0-9a-f]{64}", checksum)
            and re.fullmatch(r"[a-zA-Z0-9+._/-]+", name)
            and name not in expected,
            "Invalid installer manifest entry",
        )
        expected[name] = checksum
    actual = {}
    for path in ROOT.rglob("*"):
        require(not path.is_symlink(), "Unexpected link in installer archive")
        if path.is_dir() or path == manifest:
            continue
        name = path.relative_to(ROOT).as_posix()
        require(
            path.is_file() and name in expected and path.stat().st_size <= 128 << 20,
            "Unexpected file in installer archive",
        )
        hasher = hashlib.sha256()
        for chunk in local_chunks(path, 128 << 20):
            hasher.update(chunk)
        actual[name] = hasher.hexdigest()
    require(
        expected == actual,
        "Setup archive incomplete or changed; restore the verified archive",
    )
    require(
        sys.platform in LOCKS
        and (ROOT / "TARGET").read_text("ascii") == sys.platform + "-arm64\n",
        "Wrong installer archive for this platform",
    )
    required = {
        "install.sh",
        script,
        "LICENSE",
        "NOTICE.md",
        "THIRD_PARTY_NOTICES.md",
        "SBOM.cdx.json",
        "RELEASE_NOTES.md",
        "README.md",
        "docs/assets/mavris-logo.svg",
        "docs/assets/mavris-banner.svg",
        "docs/assets/mavris-podcast.svg",
        "docs/assets/mavris-decisions.svg",
        "docs/assets/mavris-tools.svg",
        "docs/assets/mavris-benchmark.svg",
        "docs/assets/mavris-platforms.svg",
        "docs/assets/mavris-formats.svg",
        "docs/assets/mavris-modes.svg",
        "docs/assets/mavris-workflow.svg",
        "SECURITY.md",
        "inventory.json",
        *LOCKS[sys.platform][::2],
    }
    require(required <= actual.keys(), "Installer resources incomplete")
    approved = {
        "wheels/" + name: checksum
        for name, checksum, url in pins(LOCKS[sys.platform])
        if not MANAGED or url is None
    }
    approved["wheels/" + WHEEL] = DIGEST
    require(
        approved
        == {
            name: value for name, value in actual.items() if name.startswith("wheels/")
        },
        "Unapproved or missing installer wheels",
    )
    args.offline = BUNDLE_ONLY or args.offline
    args.wheelhouse = [ROOT / "wheels"]
    args.wheel = ROOT / "wheels" / WHEEL
    if MANAGED:
        print("Managed manifest and bundled wheels verified", flush=True)
    else:
        print("Offline manifest and pinned wheel set verified", flush=True)


def main():
    os.umask(0o077)
    archive = BUNDLE_ONLY or MANAGED
    mode = (
        "Offline archive. All wheels are included."
        if BUNDLE_ONLY
        else "Managed archive. Downloads pinned wheels from files.pythonhosted.org after confirmation."
        if MANAGED
        else "Source checkout. Build locally or supply reviewed wheels."
    )
    parser = argparse.ArgumentParser(
        prog="./install.sh",
        description=f"MAVRIS {VERSION} · {mode} Setup runs doctor, not a model scan.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--prefix",
        type=Path,
        help="Installation directory under your home (default: ~/.local)",
    )
    parser.add_argument(
        "--wheel",
        type=Path,
        help=argparse.SUPPRESS
        if archive
        else "Use reviewed MAVRIS wheel instead of building from source",
    )
    parser.add_argument(
        "--wheelhouse",
        type=Path,
        action="append",
        default=[],
        help=argparse.SUPPRESS
        if archive
        else "Local directory of pinned dependency wheels (repeatable)",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help=argparse.SUPPRESS
        if archive
        else "Never download wheels; require local files",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Skip the setup prompt, not data removal confirmation",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Check prerequisites and local wheel hashes without downloads or installation",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--upgrade",
        action="store_true",
        help="Update a managed installation and keep audit history",
    )
    group.add_argument(
        "--repair",
        action="store_true",
        help="Restore managed application files and commands",
    )
    group.add_argument(
        "--uninstall",
        action="store_true",
        help="Remove managed application files; preserve data by default",
    )
    removal = parser.add_mutually_exclusive_group()
    removal.add_argument(
        "--keep-data",
        dest="removal",
        action="store_const",
        const="keep",
        help="Keep configuration and history (default uninstall)",
    )
    removal.add_argument(
        "--reset-config",
        dest="removal",
        action="store_const",
        const="reset",
        help="Reset personal settings on uninstall; typed confirmation required",
    )
    removal.add_argument(
        "--purge-data",
        dest="removal",
        action="store_const",
        const="purge",
        help="Remove all managed audit data on uninstall; typed confirmation required",
    )
    args = parser.parse_args()
    require(args.removal is None or args.uninstall, "Data options require --uninstall")
    args.removal = args.removal or "keep"
    if BUNDLE_ONLY or args.offline:
        guard_offline_parent()
    if BUNDLE_ONLY or MANAGED:
        archive_profile(args)
    else:
        require(
            Path(__file__).name == "setup.py" and not os.path.lexists(ROOT / "TARGET"),
            "Use the original setup launcher from an intact checkout",
        )
    install(args)


if __name__ == "__main__":
    try:
        main()
    except EOFError:
        print(
            "Setup stopped: confirmation required. Run again in a terminal to answer the prompt.",
            file=sys.stderr,
        )
        sys.exit(40)
    except OfflineNetworkAttempt:
        print(
            "Setup stopped: offline Python network operation refused", file=sys.stderr
        )
        sys.exit(40)
    except (
        RuntimeError,
        OSError,
        ValueError,
        ImportError,
        OverflowError,
        subprocess.SubprocessError,
        http.client.HTTPException,
        RecursionError,
        KeyboardInterrupt,
    ) as exc:
        print(
            "Setup stopped:",
            str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__,
            file=sys.stderr,
        )
        sys.exit(40)
