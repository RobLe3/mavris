"""Private offline archive rehearsal. Pass the independently reviewed SHA-256."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def exercise(archive, expected, root):
    assert digest(archive) == expected
    home = root / "Private Ω"
    home.mkdir(mode=0o700)
    name = archive.name.removesuffix(".tar.gz")
    with tarfile.open(archive, mode="r:gz") as src:
        entries = src.getmembers()
        assert len(entries) == len({m.name for m in entries}) < 512
        assert all(
            m.isfile()
            and m.name.startswith(name + "/")
            and m.uid == m.gid == 0
            and not m.uname
            and not m.gname
            and not m.mode & 0o077
            for m in entries
        )
        assert sum(m.size for m in entries) < 512 << 20
        src.extractall(root, filter="data")
    base = root / name
    script = base / "install.sh"
    # Tar data extraction may normalize permissions; the file list is fixed.
    manifest = (base / "SHA256SUMS").read_text().splitlines()
    assert len(manifest) == len(entries) - 1
    assert all(
        digest(base / path) == value
        for value, path in (line.split("  ") for line in manifest)
    )
    inventory = json.loads((base / "inventory.json").read_bytes())
    wheels = {
        row["wheel"]: row["sha256"] for row in inventory.values() if "wheel" in row
    }
    assert wheels == {p.name: digest(p) for p in (base / "wheels").iterdir()}
    for row in inventory.values():
        for value in row.get("notices", {}).values():
            assert digest(base / "LICENSES" / (value + ".txt")) == value
    assert json.loads((base / "SBOM.cdx.json").read_bytes())["bomFormat"] == "CycloneDX"
    print(
        len(manifest),
        "checksums;",
        len(wheels),
        "wheels; inventory notice hashes and SBOM present",
        flush=True,
    )
    env = dict(
        HOME=str(home),
        PATH=str(home / ".local/bin") + ":/usr/bin:/bin",
        MAVRIS_PYTHON=sys.executable,
    )

    def run(cmd, code=0):
        proc = subprocess.run(
            cmd,
            cwd=home,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=420,
        )
        assert proc.returncode == code, (
            proc.returncode,
            proc.stdout[-400:],
            proc.stderr[-300:],
        )
        return proc.stdout + proc.stderr

    assert b"Offline manifest" in run([script, "--dry-run"])
    assert b"own wheels" in run([script, "--yes", "--wheelhouse", root], 40)
    wheel = next((base / "wheels").glob("gguf_radar-*.whl"))
    copy = root / "saved.whl"
    wheel.rename(copy)
    assert b"incomplete or changed" in run([script, "--yes"], 40)
    wheel.write_bytes(b"synthetic invalid wheel")
    assert b"incomplete or changed" in run([script, "--yes"], 40)
    copy.replace(wheel)
    assert not list(home.iterdir())
    print(
        "Missing, altered and external wheels rejected before installation", flush=True
    )
    assert b"MAVRIS installed" in run([script, "--yes"])
    doctor = run(["mavris", "--doctor"])
    assert b"startup OK" in doctor and b"match local wheel RECORD" in doctor
    assert run(["model-audit", "--doctor"]) == doctor
    assert not run(["mavris", "--history"]).strip()
    fixture = home / "inert.gguf"
    fixture.write_bytes(b"GGUF")
    run(["mavris", "--quick", "--model", fixture], 30)
    assert b"quick" in run(["mavris", "--history"])
    run([script, "--yes", "--uninstall"])
    assert fixture.read_bytes() == b"GGUF" and not os.path.lexists(
        home / ".local/bin/mavris"
    )
    assert len(list(home.rglob("registry.sqlite3"))) == 1
    print(
        "Offline install, two doctors, no automatic audit, inert QUICK and removal passed",
        flush=True,
    )


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("sha256")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        exercise(args.archive.resolve(strict=True), args.sha256, Path(tmp).resolve())
