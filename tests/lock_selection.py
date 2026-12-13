"""Offline pip selection rehearsal; does not execute or qualify target wheels."""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse, unquote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import release_evidence as r

if not __debug__:
    raise RuntimeError("Enable assertions")
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("dist", type=Path)
parser.add_argument("wheels", type=Path, nargs="+")
args = parser.parse_args()
src = args.wheels
app = args.dist / r.setup.WHEEL
assert not app.is_symlink() and r.digest(app) == r.setup.DIGEST
for key, profile in {**r.setup.LOCKS, "build": r.setup.BUILD, **r.CANDIDATES}.items():
    target = key.removeprefix("build-") if key != "build" else "darwin"
    with tempfile.TemporaryDirectory() as name:
        base = Path(name).resolve()
        wheels = base / "wheels"
        wheels.mkdir()
        want = {}
        for n, h, url in r.setup.pins(profile):
            path = next(d / n for d in src if (d / n).is_file())
            assert not path.is_symlink() and r.digest(path) == h
            shutil.copyfile(path, wheels / n)
            want[n] = h
        req = (r.ROOT / profile[0]).read_text()
        if not key.startswith("build"):
            shutil.copyfile(app, wheels / r.setup.WHEEL)
            want[r.setup.WHEEL] = r.setup.DIGEST
            req += (
                "\nmavris=="
                + r.setup.VERSION
                + " --hash=sha256:"
                + r.setup.DIGEST
                + "\n"
            )
        (base / "pins.txt").write_text(req)
        tags = sorted(
            {t.platform for t in r.target_tags(target) if t.platform != "any"}
        )
        cmd = [
            sys.executable,
            "-IB",
            "-m",
            "pip",
            "--isolated",
            "--disable-pip-version-check",
            "--no-cache-dir",
            "install",
            "-q",
            "--dry-run",
            "--report",
            "report.json",
            "--no-index",
            "--find-links",
            "wheels",
            "--ignore-installed",
            "--no-deps",
            "--require-hashes",
            "--only-binary=:all:",
            "--implementation",
            "cp",
            "--abi",
            "cp312",
            "--python-version",
            r.HOSTS[target][3],
            "-r",
            "pins.txt",
        ]
        for tag in tags:
            cmd += ["--platform", tag]
        subprocess.run(
            cmd,
            cwd=base,
            env={"HOME": name, "PIP_CONFIG_FILE": "/dev/null", "PATH": "/usr/bin:/bin"},
            check=True,
            timeout=90,
        )
        data = json.loads((base / "report.json").read_bytes())
        actual = {}
        for item in data["install"]:
            info = item["download_info"]
            u = urlparse(info["url"])
            path = Path(unquote(u.path))
            assert (
                u.scheme == "file"
                and not u.netloc
                and path.parent == wheels
                and path.name not in actual
            )
            actual[path.name] = info["archive_info"]["hashes"]["sha256"]
        assert actual == want
        print(
            key,
            data["pip_version"],
            len(actual),
            "exact wheel files and hashes",
            flush=True,
        )
