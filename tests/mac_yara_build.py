"""Reproduce the reviewed Mac-only YARA trial offline, never install or export it."""

import argparse
from collections import Counter
import csv
import hashlib
import io
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import tarfile
import tempfile
import zipfile

SOURCE = "4c682170f3d5cb3a73aa1bd0dc9ab1c0957437b937b7a83ff6d7ffd366415b9c"
TOOLS = "ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2"
WHEEL = "8137e8ea42b266798d52358e3ea514b15be25474a368d71abb20e988f408ba63"
EXTENSION = "bd55ddbd3487ac8ce367d4712517c62f2bed546f881e0aec620091028960e2e8"
NAME = "yara_python-4.5.4"
PYTHON = Path("/opt/homebrew/Cellar/python@3.12/3.12.16")
CLT = "/Library/Developer/CommandLineTools"
PROFILE = r"""
(version 1)(allow default)(deny network*)
(deny file-write*)(allow file-write* (subpath (param "ROOT")) (literal "/dev/null"))
(deny file-read-data (subpath "/"))
(allow file-read-data (literal "/") (subpath (param "ROOT"))
 (subpath "/usr/bin") (subpath "/bin") (subpath "/usr/lib") (subpath "/usr/share")
 (subpath "/System/Library") (subpath (param "CLT")) (subpath (param "PYTHON"))
 (regex #"^/opt/homebrew/Cellar/.+[.]dylib$") (literal "/dev/null")
 (literal "/dev/urandom") (literal "/dev/random")
 (literal "/private/etc/apache2/mime.types") (subpath "/private/var/db/timezone"))
(deny process-exec)
(allow process-exec (subpath (param "PYTHON")) (subpath (param "BIN"))
 (literal "/usr/bin/cc") (literal "/usr/bin/clang") (literal "/usr/bin/ld")
 (literal "/usr/bin/xcrun") (literal "/usr/bin/xcode-select"))
"""
PROBE = """
import socket, sys
from pathlib import Path
root = Path.cwd()
p = root / 'allowed'
p.write_bytes(b'local')
assert p.read_bytes() == b'local'
try: Path(sys.argv[1]).read_bytes()
except PermissionError: pass
else: raise RuntimeError('sibling visible')
try: Path(sys.argv[1]).write_bytes(b'denied')
except PermissionError: pass
else: raise RuntimeError('sibling writable')
try: socket.socket().bind(('127.0.0.1', 0))
except PermissionError: pass
else: raise RuntimeError('bind allowed')
"""


def checked(path, expected):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular file")
    with path.open("rb") as stream:
        raw = stream.read(1 << 20)
    if len(raw) >= 1 << 20 or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("Unexpected archive bytes")
    return io.BytesIO(raw)


def check_inputs(work, link):
    """Compare actual compiler dependency files with the earlier -MM replay."""
    inventory = (
        Path(__file__).resolve().parents[1] / "results/mac-yara-source-scope-dev34.tsv"
    )
    with inventory.open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    expected = {
        row["archive_path"]: int(row["trial_translation_units"]) for row in rows
    }
    assert len(rows) == len(expected) == 130
    for row in rows:
        path = (work / row["archive_path"]).resolve(strict=True)
        assert path.is_relative_to(work)
        assert hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"]
    objects = list(work.glob("build/**/*.o"))
    assert len(objects) == len([x for x in link.split() if x.endswith(b".o")]) == 55
    counts = Counter()
    for obj in objects:
        assert os.fsencode(obj.relative_to(work)) in link.split()
        text = obj.with_suffix(".d").read_text().replace("\\\n", " ")
        names = {
            str((work / token).resolve(strict=True).relative_to(work))
            for token in text.split()
            if token.startswith("yara/") or token == "yara-python.c"
        }
        assert names and names <= expected.keys()
        counts.update(names)
    assert all(counts[path] == count for path, count in expected.items())


def build(root, marker, source, tools):
    root.mkdir(mode=0o700)
    env = dict(
        HOME=str(root),
        TMPDIR=str(root),
        PATH=CLT + "/usr/bin:/usr/bin:/bin",
        LANG="en_US.UTF-8",
        SOURCE_DATE_EPOCH="1780000000",
        MACOSX_DEPLOYMENT_TARGET="15.0",
        ARCHFLAGS="-arch arm64",
        CFLAGS="-O2 -g0 -fstack-protector-strong -MMD",
        SDKROOT=CLT + "/SDKs/MacOSX.sdk",
    )

    def run(python, *args, cwd=root):
        command = [
            "/usr/bin/sandbox-exec",
            "-D",
            f"ROOT={root}",
            "-D",
            f"PYTHON={PYTHON}",
            "-D",
            f"CLT={CLT}",
            "-D",
            f"BIN={CLT}/usr/bin",
            "-p",
            PROFILE,
            python,
            "-IB",
            *args,
        ]
        with (
            tempfile.TemporaryFile() as log,
            subprocess.Popen(
                command,
                cwd=cwd,
                env=env,
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
            ) as process,
        ):
            try:
                status = process.wait(timeout=120)
            except BaseException:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                raise
            if status or log.tell() > 2 << 20:
                raise RuntimeError(f"Restricted {args[0]} step failed ({status})")
            log.seek(0)
            return log.read()

    run(sys.executable, "-c", PROBE, marker)
    run(sys.executable, "-m", "venv", "--without-pip", root / "venv")
    # Only the hash-pinned pure Python build wheel is unpacked, never a
    # dependency resolved by setup.py or a wheel selected by filename.
    with zipfile.ZipFile(tools) as wheel:
        wheel.extractall(root / "venv/lib/python3.12/site-packages")
    source.seek(0)
    with tarfile.open(fileobj=source, mode="r:gz") as archive:
        members = archive.getmembers()
        assert len(members) == len({m.name.casefold() for m in members}) == 206
        assert sum(m.size for m in members) < 10**7
        assert all(
            (m.isdir() or m.isfile())
            and Path(m.name).parts[0] == NAME
            and ".." not in Path(m.name).parts
            for m in members
        )
        archive.extractall(root, filter="data")
    work = root / NAME
    log = run(
        root / "venv/bin/python",
        "setup.py",
        "bdist_wheel",
        "--plat-name",
        "macosx-15.0-arm64",
        cwd=work,
    )
    commands = [line for line in log.splitlines() if line.startswith(b"clang ")]
    assert len(commands) == 56
    (link,) = (line for line in commands if b"-bundle" in line.split())
    check_inputs(work, link)
    for name in (b"STDBOOL_H", b"MEMMEM", b"STRLCPY", b"STRLCAT"):
        assert b"-DHAVE_" + name + b"=1" in commands[0]
    (artifact,) = (work / "dist").iterdir()
    assert artifact.name == NAME + "-cp312-cp312-macosx_15_0_arm64.whl"
    raw = checked(artifact, WHEEL)
    with zipfile.ZipFile(raw) as wheel:
        extension = wheel.read("yara.cpython-312-darwin.so")
        assert hashlib.sha256(extension).hexdigest() == EXTENSION
    return raw.getvalue()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    folder = parser.parse_args().inputs
    if not (
        __debug__
        and sys.flags.isolated
        and sys.platform == "darwin"
        and sys.version_info[:3] == (3, 12, 16)
        and platform.machine() == "arm64"
        and Path(sys.executable).resolve().is_relative_to(PYTHON)
        and os.geteuid() != 0
    ):
        parser.error("Use unprivileged Homebrew ARM64 CPython 3.12.16 -IB")
    os.umask(0o077)
    source = checked(folder / (NAME + ".tar.gz"), SOURCE)
    tools = checked(folder / "setuptools-84.2.1-py3-none-any.whl", TOOLS)
    import socket

    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp).resolve()
        marker = base / "sibling"
        marker.write_bytes(b"synthetic")
        assert marker.read_bytes() == b"synthetic"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
        first = build(base / "one", marker, source, tools)
        second = build(base / "second build", marker, source, tools)
        assert first == second
        print("Two matching local builds:", len(first), "bytes", WHEEL)
