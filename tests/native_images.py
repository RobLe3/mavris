"""Measure bundled libraries in disposable ARM64 workers. No model inputs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import sysconfig
import tempfile
from unittest.mock import patch

# Snapshot after the worker finishes, before interpreter teardown. Only the
# installed worker or fixed control imports execute, never the input file.
PROBE = """
import ctypes, json, os, runpy, sys, resource
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
lib = ctypes.CDLL(None)
"""
MAC = """
count = lib._dyld_image_count
count.restype = ctypes.c_uint32
count.argtypes = []
name = lib._dyld_get_image_name
name.restype = ctypes.c_char_p
name.argtypes = [ctypes.c_uint32]
def images():
    return {os.fsdecode(name(i)) for i in range(count())}
"""
# First two fields of dl_phdr_info, checked against callback size.
# https://man7.org/linux/man-pages/man3/dl_iterate_phdr.3.html
LINUX = """
class Info(ctypes.Structure):
    _fields_ = [("address", ctypes.c_void_p), ("name", ctypes.c_char_p)]
Callback = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.POINTER(Info), ctypes.c_size_t, ctypes.c_void_p)
iterate = lib.dl_iterate_phdr
iterate.argtypes = [Callback, ctypes.c_void_p]
iterate.restype = ctypes.c_int
def images():
    names = set()
    @Callback
    def collect(info, size, data):
        try:
            if size < ctypes.sizeof(Info) or info.contents.name is None:
                return 1
            if info.contents.name:
                names.add(os.fsdecode(info.contents.name))
            return 0
        except BaseException:
            return 1
    if iterate(collect, None) or not names:
        raise RuntimeError("incomplete image list")
    return names
"""
PRELUDE = PROBE + (LINUX if sys.platform == "linux" else MAC) + "\nbefore = images()\n"
PROBE = (
    PRELUDE
    + """
mode = sys.argv[1]
del sys.argv[:2]
if mode == "controls":
    # FIXED_CONTROL_IMPORTS
elif mode == "worker":
    runpy.run_path(sys.argv[0], run_name="__main__")
else:
    raise ValueError()
print(json.dumps([sorted(before), sorted(images())]))
"""
)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(root, expected):
    for member, fingerprint in expected.items():
        path = root / member
        if (
            not path.is_relative_to(root)
            or path.resolve(strict=True) != path
            or not path.is_file()
            or digest(path) != fingerprint
        ):
            raise ValueError("unexpected installed native member")


def companion(name):
    return name.endswith(".dylib") or ".libs/" in name


def loaded(names, root, expected):
    found = set()
    host = set()
    for name in names:
        path = Path(name)
        if path.is_relative_to(root):
            member = path.resolve(strict=True).relative_to(root).as_posix()
            if member not in expected:
                raise ValueError("unaccounted wheel image")
            found.add(member)
        elif path.name == "libcrypto.3.dylib" or path.name in {
            Path(k).name for k in expected if companion(k)
        }:
            resolved = path.resolve(strict=True)
            match = re.fullmatch(
                r"/opt/homebrew/Cellar/openssl@3/([0-9._]+)/lib/libcrypto[.]3[.]dylib",
                str(resolved),
            )
            if sys.platform != "darwin" or not match:
                raise ValueError("unexpected external companion name")
            host.add(match[1])
    return found, sorted(host)


def negative_controls():
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve() / "environment"
        root.mkdir()
        image = root / "fixture.dylib"
        outside = root.parent / image.name
        image.write_bytes(b"synthetic marker")
        outside.write_bytes(image.read_bytes())
        approved = {image.name: digest(image)}
        verify(root, approved)
        if loaded([str(image)], root, approved) != ({image.name}, []):
            raise ValueError("positive image control")
        for action in (
            lambda: verify(root, {image.name: "0" * 64}),
            lambda: loaded([str(image)], root, {}),
            lambda: loaded([str(outside)], root, approved),
        ):
            try:
                action()
            except ValueError:
                continue
            raise ValueError("unexpected image accepted")


# Standard inventory -> private wheel's package files and METADATA. A shared
# YARA lock alone cannot distinguish different MAVRIS versions.
TRIAL_PAYLOADS = {
    "a5da48f8fe24b0d3c03d8023efd79d6ee81f6737e5915bf1b16623455ef11a6a": "d0f0c9657ebbe94026e0acddb0509910b6f493aefef615cdc81976db7229d4a1",
    "daad3aac16f09b9ce0ec0bfbc0a9879cec24b9a21f32914d4abcf30dd566fece": "458e96675b417e958857ea795073f3916c0b783c41ab3bc66057ed6d1e083449",
    "074410499fbf8fa29917293666d4c3c88ce78e784e64536e4830fa279591b52b": "9e4ecee4eef7939a03701352e7968001f2ae76a7c2fab5af50379dcd6b1248a6",
}


def trial_payload(root):
    metadata = list(root.glob("mavris-*.dist-info/METADATA"))
    package = root / "mavris"
    if len(metadata) != 1 or package.resolve(strict=True) != package:
        raise ValueError("ambiguous trial installation")
    files = {}
    for path in [*metadata, *package.rglob("*")]:
        if path.resolve(strict=True) != path:
            raise ValueError("linked trial member")
        if path.is_dir() or (
            path.parent == package / "__pycache__" and path.suffix == ".pyc"
        ):
            continue
        if not path.is_file():
            raise ValueError("unexpected trial member")
        files[path.relative_to(root).as_posix()] = digest(path)
    encoded = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def compare_trial(root, expected, raw, linux):
    """Keep the release inventory unmodified and trial pairs exact."""
    fingerprint = TRIAL_PAYLOADS.get(hashlib.sha256(raw).hexdigest())
    if linux or not fingerprint or trial_payload(root) != fingerprint:
        raise ValueError("unreviewed or mismatched Mac trial payload and inventory")
    lock = root / "mavris/requirements.lock"
    if (
        lock.resolve(strict=True) != lock
        or digest(lock)
        != "55f662c122ee25276ecb6fddb826bb706ac3d764b542b7ea41da3067f76e1c14"
    ):
        raise ValueError("wrong scanner trial lock")
    for folder in ("yara_python.dylibs", "yara_python.libs"):
        if (root / folder).exists() or (root / folder).is_symlink():
            raise ValueError("unexpected YARA library directory")
    trial = expected.copy()
    del trial["yara_python.dylibs/libcrypto.3.dylib"]
    trial["yara.cpython-312-darwin.so"] = (
        "bd55ddbd3487ac8ce367d4712517c62f2bed546f881e0aec620091028960e2e8"
    )
    return trial


# Test-only glibc diagnostics. The production environment never sets LD_DEBUG.
LINKS = "2e66a860b8caf88f53fd9ee77389e0ca4014d7d3b66281eac972a34cb5a4c2bd"
CONTROL = ("scipy.odr", "google_crc32c", "yara")
EXTRA = (
    "numpy.linalg.lapack_lite",
    "scipy.integrate._odepack",
    "scipy.integrate._vode",
    "scipy.interpolate._dierckx",
    "scipy.optimize._lbfgsb",
    "scipy.optimize._slsqplib",
    "scipy.optimize._trlib._trlib",
    "scipy.sparse.linalg._propack",
    "scipy.sparse.linalg._dsolve._superlu",
    "scipy.sparse.linalg._eigen.arpack._arpacklib",
)


def routes(report, expected):
    with report.open("rb") as stream:
        raw = stream.read((2 << 20) + 1)
    if hashlib.sha256(raw).hexdigest() != LINKS:
        raise ValueError("review the static link report first")
    rows = json.loads(raw)["targets"]["linux-arm64"]
    if {r["member"]: r["sha256"] for r in rows} != expected:
        raise ValueError("static import inventory differs")
    return {
        (r["member"], e["member"])
        for r in rows
        for e in r.get("companions", {}).values()
    }


def bindings(trace, root, images, declared):
    """Count distinct cross-image bindings to private wheel providers, not calls."""
    observed = {}
    paths = {}

    def member(name):
        if name not in paths:
            path = Path(name)
            if not path.is_relative_to(root):
                raise ValueError("unexpected external binding")
            key = path.resolve(strict=True).relative_to(root).as_posix()
            if key not in images:
                raise ValueError("binding outside loaded inventory")
            paths[name] = key
        return paths[name]

    for line in trace.splitlines():
        if b"binding file " not in line or b".libs/" not in line:
            continue
        source, target = (
            line.decode("ascii").split("binding file ")[1].split(" [0] to ")
        )
        provider, detail = target.split(" [0]: ")
        if ".libs/" not in provider or source == provider:
            continue
        edge = member(source), member(provider)
        if edge[0] == edge[1]:
            continue
        if not detail.startswith("normal symbol ") or not companion(edge[1]):
            raise ValueError("unexpected private binding")
        observed.setdefault(edge, set()).add(detail)
    required = {pair for pair in declared if pair[0] in images}
    if not required or not observed or any(b not in images for a, b in required):
        raise ValueError("missing loader evidence")
    return dict(
        review_required=required != observed.keys(),
        matched=sum(pair in declared for pair in observed),
        not_observed=sorted(required - observed.keys()),
        observed=[
            dict(
                importer=a, provider=b, direct=(a, b) in declared, symbols=len(symbols)
            )
            for (a, b), symbols in sorted(observed.items())
        ],
    )


PACK_PROBE = """
import datetime, importlib.metadata
from mavris import verify
key, items = json.loads(Path(sys.argv[1]).read_bytes())
files = {k: bytes.fromhex(v) for k, v in items.items()}
params = dict(publisher="lab", pack="test", public_key=bytes.fromhex(key),
              current_version=importlib.metadata.version("mavris"),
              now=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))
result = verify.verify(files, **params)
if result["status"] != "PENDING_REVIEW" or result["indicators"] != 1:
    raise ValueError("unexpected valid pack status")
valid = images()
files["manifest.json"] += b" "
try:
    verify.verify(files, **params)
except verify.RuleError as error:
    if str(error) != "invalid publisher signature":
        raise
else:
    raise ValueError("changed manifest accepted")
print(json.dumps([sorted(before), sorted(valid), sorted(images())]))
"""


def pack_images(root, expected, checkout, isolation):
    """Keep signing in the parent so only verification is measured."""
    for member, source in (("verify.py", "signatures"), ("indicators.py", "app")):
        path = root / "mavris" / member
        if path.resolve() != path or digest(path) != digest(checkout / source / member):
            raise ValueError("installed verifier differs from checkout")
    with (
        patch.dict(os.environ, MAVRIS_TEST_WHEEL="1"),
        patch.object(sys, "path", [str(checkout / "tests"), *sys.path]),
    ):
        from test_signature_pack import PackTests

    fixture = PackTests()
    fixture.setUp()
    items = {k: v.hex() for k, v in fixture.pack().items()}
    probe = PRELUDE + PACK_PROBE
    with tempfile.TemporaryDirectory() as work:
        target = Path(work).resolve() / "fixture.json"
        target.write_text(json.dumps([fixture.key.hex(), items]))
        result = subprocess.run(
            [*isolation.command(target, probe), str(target)],
            env=isolation.environment(),
            cwd=work,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=25,
            check=True,
        )
    before, valid, rejected = json.loads(result.stdout)
    if loaded(before, root, expected) != (set(), []):
        raise ValueError("unexpected preloaded verifier dependency")
    rows = {}
    for case, snapshot in (("pending_review", valid), ("invalid_signature", rejected)):
        seen, host = loaded(snapshot, root, expected)
        if "cryptography/hazmat/bindings/_rust.abi3.so" not in seen:
            raise ValueError("missing verifier image")
        rows[case] = dict(images=sorted(seen), native_count=len(seen))
        if sys.platform == "darwin":
            rows[case]["homebrew_libcrypto"] = host
    return rows


def measure(inventory, trial=False, links=None, packs=False):
    negative_controls()
    root = Path(sysconfig.get_path("platlib")).resolve(strict=True)
    checkout = Path(__file__).resolve().parents[1]
    linux = sys.platform == "linux"
    scripts = ["worker.py", "isolation.py"]
    if linux:
        scripts.append("linux_guard.py")
    for script in scripts:
        target = root / "mavris" / script
        if target.resolve() != target or digest(target) != digest(
            checkout / "app" / script
        ):
            raise ValueError("installed scanner differs from checkout")
    raw = inventory.read_bytes()
    data = json.loads(raw)
    if (
        f'DIGEST = "{data["mavris"]["sha256"]}"'
        not in (checkout / "scripts/setup.py").read_text().splitlines()
    ):
        raise ValueError("different release inventory")
    lock = (
        (
            checkout
            / ("requirements/cp312-linux-arm64.lock" if linux else "requirements.lock")
        )
        .read_text()
        .splitlines()
    )
    expected = {}
    for package in data.values():
        members = package.get("native", {})
        if members and not any(
            line.endswith("--hash=sha256:" + package["sha256"]) for line in lock
        ):
            raise ValueError("native package outside lock")
        if expected.keys() & members.keys():
            raise ValueError("duplicate native member")
        expected.update(members)
    if trial:
        expected = compare_trial(root, expected, raw, linux)
    verify(root, expected)
    companions = {k for k in expected if companion(k)}
    crypto = "yara_python.dylibs/libcrypto.3.dylib"
    if linux:
        crypto = "yara_python.libs/libcrypto-a9ea90e2.so.1.1"
    if (len(expected), len(companions)) != (
        (160, 6) if linux else (158, 4) if trial else (159, 5)
    ) or (crypto in companions) == trial:
        raise ValueError("review changed native inventory")
    from mavris import isolation

    if isolation.WORKER != root / "mavris" / "worker.py":
        raise ValueError("unexpected worker path")
    header = b'{"x":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}'
    header += b" " * (-len(header) % 8)
    fixtures = {
        "controls": b"",
        "source": b"# inert\n",
        "safetensors": struct.pack("<Q", len(header)) + header + struct.pack("<f", 2),
        "gguf": (
            struct.pack("<4sIQQQ", b"GGUF", 3, 1, 0, 1)
            + b"x"
            + struct.pack("<IQIQ", 1, 1, 0, 0)
        ).ljust(64, b"\0")
        + struct.pack("<f", 1),
    }
    if links:
        declared = routes(links, expected)
        fixtures["controls_reverse"] = b""
    rows = {}
    with tempfile.TemporaryDirectory() as work:
        for fmt, content in fixtures.items():
            suffix = ".py" if fmt == "source" else "." + fmt
            path = Path(work).resolve() / ("fixture" + suffix)
            path.write_bytes(content)
            st = path.stat()
            identity = [
                st.st_dev,
                st.st_ino,
                st.st_size,
                st.st_mtime_ns,
                st.st_ctime_ns,
            ]
            control = fmt.startswith("controls")
            env = isolation.environment()
            modules = CONTROL + (("scipy.linalg",) if linux else ())
            if links:
                env["LD_DEBUG"] = "bindings"
                modules += EXTRA
                if fmt == "controls_reverse":
                    modules = modules[::-1]
            probe = PROBE.replace(
                "# FIXED_CONTROL_IMPORTS", "import " + ", ".join(modules)
            )
            result = subprocess.run(
                [
                    *isolation.command(path, probe),
                    "controls" if control else "worker",
                    str(isolation.WORKER),
                    str(path),
                    fmt,
                    "",
                    "32",
                    suffix,
                    json.dumps(identity),
                ],
                timeout=25,
                cwd=work,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
            )
            if result.returncode:
                raise RuntimeError(f"{fmt} probe failed ({result.returncode})")
            lines = result.stdout.splitlines()
            if len(lines) != (1 if control else 2):
                raise ValueError("unexpected worker output")
            if not control:
                out = json.loads(lines[0])
                if (
                    out["sha256"] != hashlib.sha256(content).hexdigest()
                    or out["checks"].get("YARA_prefix_bytes") != len(content)
                    or any(i[3] in ("BLOCK", "INCOMPLETE") for i in out["issues"])
                    or fmt != "source"
                    and not out["checks"].get("ModelAudit")
                    or fmt == "gguf"
                    and out["checks"].get("Radar") != "CLEAN"
                ):
                    raise ValueError(f"{fmt} worker coverage")
            before, after = json.loads(lines[-1])
            if loaded(before, root, expected) != (set(), []):
                raise ValueError("unexpected preloaded wheel image")
            seen, host = loaded(after, root, expected)
            if (
                (crypto in seen) == trial
                or control
                and not companions <= seen
                or fmt == "safetensors"
                and not any(k.startswith("safetensors/") for k in seen)
                or not any(k.startswith("yara.") for k in seen)
            ):
                raise ValueError("missing required image")
            rows[fmt] = dict(
                native_count=len(seen),
                images=sorted(seen),
                **({} if linux else {"homebrew_libcrypto": host}),
            )
            if links:
                rows[fmt]["bindings"] = bindings(result.stderr, root, seen, declared)
                if control and not {src for src, _ in declared} <= seen:
                    raise ValueError("control missed a private library importer")
                # The inventory already identifies members; retain only the binding summary.
                del rows[fmt]["images"]
    extra = (
        {"pack_verification": pack_images(root, expected, checkout, isolation)}
        if packs
        else {}
    )
    verify(root, expected)
    if trial and trial_payload(root) != TRIAL_PAYLOADS[hashlib.sha256(raw).hexdigest()]:
        raise ValueError("trial payload changed during measurement")
    print(
        json.dumps(
            dict(
                **(
                    dict(
                        profile="PRIVATE_MAC_YARA_TRIAL",
                        reference_inventory=hashlib.sha256(raw).hexdigest(),
                        trial_lock=digest(root / "mavris/requirements.lock"),
                        trial_extension=expected["yara.cpython-312-darwin.so"],
                    )
                    if trial
                    else dict(
                        wheel=data["mavris"]["sha256"],
                        inventory=hashlib.sha256(raw).hexdigest(),
                    )
                ),
                python=platform.python_version(),
                **(
                    {
                        "linux": platform.freedesktop_os_release()["PRETTY_NAME"],
                        "libc": platform.libc_ver(),
                    }
                    if linux
                    else {"macos": platform.mac_ver()[0]}
                ),
                observations=rows,
                **extra,
                **({"link_report": LINKS} if links else {}),
            ),
            sort_keys=True,
            indent=2,
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument(
        "--pack-verification",
        action="store_true",
        help="Also measure the installed signed-pack verifier with inert controls",
    )
    parser.add_argument(
        "--mac-yara-trial",
        action="store_true",
        help="Check a pinned private Mac trial against its matching standard inventory; not release verification",
    )
    parser.add_argument(
        "--linux-bindings",
        type=Path,
        help="Record glibc private bindings against the reviewed Linux ARM64 static link report",
    )
    args = parser.parse_args()
    if args.linux_bindings and (sys.platform != "linux" or args.mac_yara_trial):
        parser.error("Linux binding probe requires Linux ARM64")
    if (
        (sys.platform, platform.machine())
        not in {("darwin", "arm64"), ("linux", "aarch64")}
        or sys.prefix == sys.base_prefix
        or not sys.flags.isolated
    ):
        parser.error("use the disposable ARM64 wheel environment with -IB")
    measure(
        args.inventory, args.mac_yara_trial, args.linux_bindings, args.pack_verification
    )
