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
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
# Private build with third-party notices. Refresh only after source and wheel review.
VERSION = "1.1.0.dev2"
WHEEL = f"mavris-{VERSION}-py3-none-any.whl"
DIGEST = "363e85579917c0fd0ae5215c18a241db078ecac551464c33044ea68a116b8068"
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


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def pins(profile):
    lock, expected, sources, source_hash = profile
    require(
        digest(ROOT / lock) == expected and digest(ROOT / sources) == source_hash,
        "Unapproved dependency lock or sources",
    )
    urls = dict(line.split("\t") for line in (ROOT / sources).read_text().splitlines())
    for line in (ROOT / lock).read_text().splitlines():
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


def download(url, dest):
    # No redirect, proxy, cookies, credentials, index lookup or sdist.
    client = http.client.HTTPSConnection("files.pythonhosted.org", timeout=30)
    try:
        client.request("GET", url.removeprefix("https://files.pythonhosted.org"))
        response = client.getresponse()
        require(response.status == 200, "Wheel download failed")
        total = 0
        with dest.open("xb") as f:
            while block := response.read(1 << 20):
                total += len(block)
                require(total <= 128 << 20, "Wheel exceeds size budget")
                f.write(block)
    finally:
        client.close()


def collect(profile, args, folder):
    for name, checksum, url in pins(profile):
        dest = folder / name
        if not dest.exists():
            source = next(
                (base / name for base in args.wheelhouse if (base / name).is_file()),
                None,
            )
            if source:
                require(
                    not source.is_symlink() and source.stat().st_size <= 128 << 20,
                    "Invalid local wheel",
                )
                shutil.copyfile(source, dest)
            else:
                require(not args.offline, "Offline wheel missing: " + name)
                download(url, dest)
        require(digest(dest) == checksum, "Integrity failure: " + name)


def execute(cmd, cwd, home, **extra):
    env = dict(
        HOME=str(home),
        PATH="/usr/bin:/bin",
        PIP_CONFIG_FILE=os.devnull,
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONNOUSERSITE="1",
        **extra,
    )
    subprocess.run(
        cmd, cwd=cwd, env=env, check=True, timeout=600, stdin=subprocess.DEVNULL
    )


def provision(env, profile, folder, scratch, application=False):
    execute([sys.executable, "-IB", "-m", "venv", env], scratch, scratch)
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
        ROOT / profile[0],
    ]
    if application:
        app_lock = scratch / "application.lock"
        app_lock.write_text(f"mavris=={VERSION} --hash=sha256:{DIGEST}\n")
        cmd += ["-r", app_lock]
    execute(cmd, scratch, scratch)
    execute([*pip, "check"], scratch, scratch)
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
        shutil.copyfile(args.wheel, folder / WHEEL)
    else:
        collect(BUILD, args, folder)
        python = provision(scratch / "builder", BUILD, folder, scratch)
        # Build only from the reviewed checkout. Do not copy its state or caches.
        execute(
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
            scratch,
        )
        shutil.copyfile(scratch / "out" / WHEEL, folder / WHEEL)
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
    major = platform.mac_ver()[0].split(".")[0]
    require(
        major.isdecimal() and int(major) >= 15,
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
        and len(numbers) == 2
        and all(n.isdecimal() for n in numbers)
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
        "MAVRIS private setup ·",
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
def lock(path):
    import fcntl

    with os.fdopen(
        os.open(path, os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR | os.O_NONBLOCK, 0o600),
        "r+",
    ) as stream:
        require(
            path.is_file() and os.fstat(stream.fileno()).st_uid == os.getuid(),
            "Invalid lock",
        )
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("Setup or audit active; retry when finished") from exc
        yield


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
        require(
            (lib / target / ".mavris-state").read_text() == str(state),
            "State binding changed",
        )
        require(
            (state / "registry.sqlite3").is_file()
            and (state / "config.toml").is_file(),
            "Restore existing state before setup",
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


def remove(lib, current, commands, state):
    with lock(state / "audit.lock"):
        owned = []
        directories = []
        for release in lib.glob("release-*"):
            safe_dir(release)
            manifest = release / ".mavris-files.json"
            if not os.path.lexists(manifest) and release != current.resolve():
                continue  # Unmanaged leftovers or an interrupted staging directory
            directories.append(release)
            require(
                manifest.is_file()
                and not manifest.is_symlink()
                and (release / ".mavris-state").read_text() == str(state),
                "Unknown release directory; refusing removal",
            )
            entries = json.loads(manifest.read_text())
            require(isinstance(entries, dict), "Invalid release manifest")
            # Verify paths by walking the actual tree rather than accepting
            # arbitrary filesystem paths from a manifest.
            for path in release.rglob("*"):
                rel = str(path.relative_to(release))
                if rel not in entries:
                    continue
                if path.is_symlink():
                    record = ["link", str(path.readlink())]
                elif path.is_dir() and entries[rel] == ["directory"]:
                    directories.append(path)
                    continue
                elif path.is_file():
                    record = ["file", digest(path)]
                else:
                    continue
                if entries[rel] == record:
                    owned.append(path)
            owned.append(manifest)
        for path, dest in commands.items():
            if path.is_symlink() and path.readlink() == dest:
                path.unlink()
        current.unlink()
        for path in owned:
            path.unlink()
        for path in sorted(directories, key=lambda p: len(p.parts), reverse=True):
            with contextlib.suppress(OSError):
                path.rmdir()
            if path.parent == lib and path.exists():
                print("Modified or additional files retained in", path.name)
    print("Application removed. Configuration, registry and reports retained.")


def install(args):
    preflight(args.uninstall)
    home, lib, current, commands, state = plan(args)
    if args.uninstall:
        print("Uninstall application only; keep all user data.")
        if not args.dry_run:
            require(
                args.yes
                or input("Remove managed commands and installed files? [y/N] ").lower()
                in ("y", "yes"),
                "Cancelled",
            )
            with lock(lib / "setup.lock"):
                plan(args)
                remove(lib, current, commands, state)
        return
    print(
        "Mode:",
        "offline" if args.offline else "pinned PyPI wheels",
        "·",
        "wheel" if args.wheel else "source",
    )
    for profile in (
        [LOCKS[sys.platform]] if args.wheel else [BUILD, LOCKS[sys.platform]]
    ):
        try:
            require(list(pins(profile)), "Empty dependency profile")
        except OSError as exc:
            raise RuntimeError(
                "Missing or unreadable dependency lock or source list; restore the reviewed checkout"
            ) from exc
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
        if state.exists():
            safe_dir(state)
            require((state / "audit.lock").is_file(), "Existing state incomplete")
            with lock(state / "audit.lock"):
                pass
        scratch = Path(tmp).resolve()
        folder = prepare(args, scratch)
        release = Path(tempfile.mkdtemp(prefix="release-", dir=lib))
        added = []
        try:
            provision(release, LOCKS[sys.platform], folder, scratch, True)
            doctor = [release / "bin/mavris", "--doctor"]
            execute(doctor, scratch, scratch)
            print("Isolated doctor passed", flush=True)
            plan(args, staged=True)
            extra = (
                {"XDG_DATA_HOME": str(state.parent)} if sys.platform == "linux" else {}
            )
            execute(doctor, scratch, home, **extra)
            require(
                (state / "registry.sqlite3").is_file(), "Registry verification failed"
            )
            (release / ".mavris-state").write_text(str(state))
            (release / ".mavris-files.json").write_text(
                json.dumps(contents(release), sort_keys=True)
            )
            with lock(state / "audit.lock"):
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
    print(
        "Run:",
        "mavris --doctor"
        if shutil.which("mavris") == str(primary)
        else repr(str(primary)) + " --doctor",
    )


def offline_profile(args):
    """The offline archive never falls back to checkout installation."""
    require(
        not args.wheel and not args.wheelhouse,
        "Offline archive uses its own wheels only",
    )
    manifest = ROOT / "SHA256SUMS"
    require(
        manifest.is_file()
        and not manifest.is_symlink()
        and manifest.stat().st_size <= 128 << 10,
        "Missing or invalid offline manifest",
    )
    expected = {}
    for line in manifest.read_text("ascii").splitlines():
        checksum, separator, name = line.partition("  ")
        require(
            separator
            and re.fullmatch("[0-9a-f]{64}", checksum)
            and re.fullmatch(r"[a-zA-Z0-9+._/-]+", name)
            and name not in expected,
            "Invalid offline manifest entry",
        )
        expected[name] = checksum
    actual = {}
    for path in ROOT.rglob("*"):
        require(not path.is_symlink(), "Unexpected link in offline archive")
        if path.is_dir() or path == manifest:
            continue
        name = path.relative_to(ROOT).as_posix()
        require(
            path.is_file() and name in expected and path.stat().st_size <= 128 << 20,
            "Unexpected file in offline archive",
        )
        actual[name] = digest(path)
    require(
        expected == actual,
        "Offline archive incomplete or changed; restore the verified archive",
    )
    require(
        sys.platform in LOCKS
        and (ROOT / "TARGET").read_text("ascii") == sys.platform + "-arm64\n",
        "Wrong offline archive for this platform",
    )
    required = {
        "install.sh",
        "scripts/offline_setup.py",
        "NOTICE.md",
        "THIRD_PARTY_NOTICES.md",
        "SBOM.cdx.json",
        "RELEASE_NOTES.md",
        "inventory.json",
        *LOCKS[sys.platform][::2],
    }
    require(required <= actual.keys(), "Offline installer resources incomplete")
    approved = {
        "wheels/" + name: checksum for name, checksum, _ in pins(LOCKS[sys.platform])
    }
    approved["wheels/" + WHEEL] = DIGEST
    require(
        approved
        == {
            name: value for name, value in actual.items() if name.startswith("wheels/")
        },
        "Unapproved or missing offline wheels",
    )
    args.offline = True
    args.wheelhouse = [ROOT / "wheels"]
    args.wheel = ROOT / "wheels" / WHEEL
    print("Offline manifest and pinned wheel set verified", flush=True)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path)
    parser.add_argument(
        "--wheel",
        type=Path,
        help="Use reviewed MAVRIS wheel instead of building from source",
    )
    parser.add_argument(
        "--wheelhouse",
        type=Path,
        action="append",
        default=[],
        help="Local directory of pinned dependency wheels (repeatable)",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Never download wheels; require local files",
    )
    parser.add_argument("--yes", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--upgrade", action="store_true")
    group.add_argument("--repair", action="store_true")
    group.add_argument(
        "--uninstall",
        action="store_true",
        help="Remove managed files only; always keep user data",
    )
    args = parser.parse_args()
    if Path(__file__).name == "offline_setup.py":
        offline_profile(args)
    install(args)


if __name__ == "__main__":
    try:
        main()
    except (
        RuntimeError,
        OSError,
        ValueError,
        ImportError,
        subprocess.SubprocessError,
        EOFError,
        http.client.HTTPException,
        KeyboardInterrupt,
    ) as exc:
        print(
            "Setup stopped:",
            str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__,
            file=sys.stderr,
        )
        sys.exit(40)
