"""Offline pip selection rehearsal. Provisioning is opt-in, not scanner approval."""

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from importlib.metadata import distributions
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import url2pathname

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import release_evidence as r

if not __debug__:
    raise RuntimeError("Enable assertions")
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument(
    "--native",
    action="store_true",
    help="Resolve dependencies with this host's actual interpreter and ABI instead of foreign wheel selection",
)
parser.add_argument(
    "--provision",
    action="store_true",
    help="With --native, install runtime dependencies only in a temporary POSIX venv",
)
parser.add_argument("dist", type=Path)
parser.add_argument("wheels", type=Path, nargs="+")
args = parser.parse_args()
if args.provision:
    if not args.native or sys.platform not in ("darwin", "linux") or os.geteuid() == 0:
        parser.error("--provision requires --native and a non-root Mac or Linux host")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import offline_cli

    if sys.platform == "linux":
        subprocess.run(
            [
                sys.executable, "-IB", str(Path(__file__).with_name("controls.py")),
                "--linux-host", platform.machine(), "--loopback",
            ],
            check=True,
            timeout=120,
        )
        offline_cli.linux_egress_control()
src = args.wheels
app = args.dist / r.setup.WHEEL
assert not app.is_symlink() and r.digest(app) == r.setup.DIGEST
profiles = {**r.setup.LOCKS, "build": r.setup.BUILD, **r.CANDIDATES}
if args.native:
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        parser.error("Use native CPython 3.12")
    (native,) = [
        key
        for key, (system, _, cpu, _) in r.HOSTS.items()
        if system == sys.platform and cpu.lower() == platform.machine().lower()
    ] or parser.error("No reviewed target profile")
    build = "build-windows-x86_64" if sys.platform == "win32" else "build"
    profiles = {key: profiles[key] for key in (native, build)}
for key, profile in profiles.items():
    target = key.removeprefix("build-") if key != "build" else "darwin"
    with tempfile.TemporaryDirectory(prefix="MAVRIS lock Ω ") as name:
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
                "\nmavris[scanners]=="
                + r.setup.VERSION
                + " --hash=sha256:"
                + r.setup.DIGEST
                + "\n"
            )
        if args.native:
            # --no-index does not exclude direct URLs in Requires-Dist.
            # Inspect the exact staged bytes before enabling resolution.
            (base / "LICENSES").mkdir()
            inventory = {}
            for filename, checksum in want.items():
                item = r.wheel(wheels / filename, checksum, "local test", base)
                assert all(not r.Requirement(dep).url for dep in item["requires"])
                if filename != r.setup.WHEEL:
                    assert item["name"] not in inventory
                    inventory[item["name"]] = item
        (base / "pins.txt").write_text(req)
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
            "--require-hashes",
            "--only-binary=:all:",
            "-r",
            "pins.txt",
        ]
        if not args.native:
            cmd += [
                "--no-deps",
                "--implementation",
                "cp",
                "--abi",
                "cp312",
                "--python-version",
                r.HOSTS[target][3],
            ]
            for tag in sorted(
                {t.platform for t in r.target_tags(target) if t.platform != "any"}
            ):
                cmd += ["--platform", tag]
        env = {"HOME": name, "PIP_CONFIG_FILE": os.devnull, "PATH": os.defpath}
        if sys.platform == "win32":
            env.update(
                SYSTEMROOT=os.environ["SYSTEMROOT"],
                USERPROFILE=name,
                TMP=name,
                TEMP=name,
            )
        subprocess.run(
            cmd,
            cwd=base,
            env=env,
            check=True,
            timeout=90,
        )
        data = json.loads((base / "report.json").read_bytes())
        actual = {}
        for item in data["install"]:
            info = item["download_info"]
            u = urlparse(info["url"])
            path = Path(url2pathname(u.path))
            assert (
                u.scheme == "file"
                and not u.netloc
                and not u.query
                and not u.fragment
                and path.parent == wheels
                and path.name not in actual
            )
            actual[path.name] = info["archive_info"]["hashes"]["sha256"]
        assert actual == want
        if args.provision and key == native:
            release = base / "runtime"
            r.setup.provision(release, profile, wheels, base)
            site = release / "lib/python3.12/site-packages"
            installed = sorted(
                (r.canonicalize_name(dist.metadata["Name"]), dist.version)
                for dist in distributions(path=[str(site)])
                if r.canonicalize_name(dist.metadata["Name"]) != "pip"
            )
            assert installed == sorted((k, v["version"]) for k, v in inventory.items())
            counts = offline_cli.verify_environment(release, inventory)
            yara = inventory["yara-python"]
            assert yara["native"] == dict(
                mapping[yara["sha256"]][:2]
                for mapping in (r.YARA_PARSER, r.YARA_CRYPTO)
            )
            print("Provisioned", key, len(installed), counts, "YARA members matched")
        print(
            "native dependency resolution" if args.native else "foreign file selection",
            key,
            data["pip_version"],
            len(actual),
            "exact wheel files and hashes",
            flush=True,
        )
