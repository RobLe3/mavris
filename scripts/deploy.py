"""Install one macOS source build, retaining the existing environment and data."""

import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
# Exact launcher shipped at 87b9454; no other existing command can be adopted.
PRIOR = "2a71fdba5c90e26b45cdcc382580695ae3ebf4fced9360ecf211cd7f158fbe2d"


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def switch(path, destination):
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        link = Path(tmp) / "link"
        link.symlink_to(destination)
        os.replace(link, path)


def install():
    os.umask(0o077)
    require(
        sys.platform == "darwin" and sys.version_info[:2] == (3, 12),
        "macOS Python 3.12 required",
    )
    home = Path.home()
    old = home / ".local/share/model-audit"
    fresh = home / "Library/Application Support/mavris"
    legacy = old.exists()
    state = old if legacy else fresh
    require(
        state.resolve() == state and Path(sys.prefix).resolve() == state / "venv",
        "unexpected state or interpreter",
    )
    require(
        not (legacy and (fresh / "registry.sqlite3").exists()),
        "ambiguous audit registries",
    )
    bin_dir = home / ".local/bin"
    lib = home / ".local/lib/mavris"
    for d in (bin_dir, lib):
        require(d.resolve() == d, "unexpected install symlink")
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(
            d.stat().st_uid == os.getuid() and not d.stat().st_mode & 0o022,
            "unsafe installation directory",
        )
    current = lib / "current"
    primary = bin_dir / "mavris"
    compat = bin_dir / "model-audit"
    prior = current.readlink() if current.is_symlink() else None
    if prior:
        require(
            prior == Path(prior.name)
            and prior.name.startswith("build-")
            and current.resolve() == lib / prior
            and (current / "state-kind").read_text().strip()
            == ("legacy" if legacy else "macos"),
            "invalid prior installation",
        )
    else:
        require(not current.exists(), "unmanaged MAVRIS installation")
    managed = (
        primary.is_symlink()
        and primary.readlink() == current / "mavris"
        and prior is not None
    )
    require(managed or not os.path.lexists(primary), "mavris command already exists")
    adopt = (
        legacy
        and not compat.is_symlink()
        and compat.is_file()
        and compat.stat().st_uid == os.getuid()
        and sha(compat) == PRIOR
    )
    linked = compat.is_symlink() and compat.readlink() == Path("mavris") and managed
    require(
        adopt or linked or not os.path.lexists(compat), "unmanaged model-audit command"
    )
    if legacy:
        for name in (
            "config.toml",
            "audit.lock",
            "registry.sqlite3",
            "rules/seed.json",
            "rules/radar.yar",
            "requirements.lock",
        ):
            p = state / name
            require(p.is_file() and p.resolve() == p, "incomplete legacy installation")
        for name in ("rules/seed.json", "rules/radar.yar", "requirements.lock"):
            require(
                sha(state / name) == sha(ROOT / name),
                "review changed rules or lock before deployment",
            )
    else:
        for name in ("reports", "logs", "rules"):
            (state / name).mkdir(mode=0o700, exist_ok=True)
        if not (state / "config.toml").exists():
            with (state / "config.toml").open("xb") as f:
                f.write((ROOT / "config.toml").read_bytes())
    with open(state / "audit.lock", "rb" if legacy else "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        db = state / "registry.sqlite3"
        if db.exists():
            with sqlite3.connect(db.as_uri() + "?mode=ro", uri=True) as conn:
                require(
                    conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
                    "registry integrity check failed",
                )
                conn.execute("select id from runs limit 1")
                conn.execute("select run from audits limit 1")
        release = Path(tempfile.mkdtemp(prefix="build-", dir=lib))
        files = [*ROOT.glob("app/*.py"), *ROOT.glob("tests/*.py")]
        files.extend(
            ROOT / name
            for name in (
                "mavris",
                "README.md",
                "NOTICE.md",
                "sources.tsv",
                "requirements.lock",
                "rules/radar.yar",
                "rules/README.md",
                "rules/seed.json",
            )
        )
        for src in files:
            dst = release / src.relative_to(ROOT)
            dst.parent.mkdir(exist_ok=True, mode=0o700)
            shutil.copyfile(src, dst)
            require(sha(src) == sha(dst), "staged file mismatch")
        (release / "mavris").chmod(0o700)
        (release / "state-kind").write_text("legacy" if legacy else "macos")
        if adopt:
            backup = lib / "legacy-launcher.rc9"
            if not backup.exists():
                with backup.open("xb") as f:
                    f.write(compat.read_bytes())
                backup.chmod(0o700)
            require(sha(backup) == PRIOR, "legacy launcher backup mismatch")
        # No model scan or registry write in staging. Doctor takes the same lock.
        fcntl.flock(lock, fcntl.LOCK_UN)
        with tempfile.TemporaryDirectory(dir=lib) as testdir:
            candidate = Path(testdir) / "current"
            candidate.symlink_to(release)
            subprocess.run(
                [sys.executable, "-IB", str(candidate / "app/audit.py"), "--doctor"],
                cwd="/",
                check=True,
                timeout=60,
            )
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(
            (current.readlink() if current.is_symlink() else None) == prior,
            "installation changed during staging",
        )
        if adopt:
            require(
                not compat.is_symlink() and sha(compat) == PRIOR,
                "legacy launcher changed",
            )
        created = False
        try:
            switch(current, release.name)
            if not managed:
                primary.symlink_to(current / "mavris")
                created = True
            if adopt:
                switch(compat, "mavris")
            elif not linked:
                compat.symlink_to("mavris")
        except BaseException:
            if created:
                primary.unlink()
            if prior:
                switch(current, prior)
            else:
                current.unlink()
            raise
    print(
        "MAVRIS installed. State:", "legacy, unchanged" if legacy else "macOS per-user"
    )


if __name__ == "__main__":
    try:
        install()
    except Exception as exc:
        print(
            "MAVRIS deployment stopped:",
            str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__,
            file=sys.stderr,
        )
        sys.exit(40)
