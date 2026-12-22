"""Measure bundled libraries in disposable ARM64 workers. No model inputs."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import sysconfig
import tempfile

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
PROBE += (
    (LINUX if sys.platform == "linux" else MAC)
    + """
before = images()
mode = sys.argv[1]
del sys.argv[:2]
if mode == "controls":
    import scipy.odr, google_crc32c, yara
    if sys.platform == "linux":
        import scipy.linalg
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


def compare_trial(root, expected, raw, linux):
    """One private Mac experiment. Keep the release inventory unmodified."""
    if (
        linux
        or hashlib.sha256(raw).hexdigest()
        != "daad3aac16f09b9ce0ec0bfbc0a9879cec24b9a21f32914d4abcf30dd566fece"
    ):
        raise ValueError("trial requires the dev35 Mac reference inventory")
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


def measure(inventory, trial=False):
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
            control = fmt == "controls"
            result = subprocess.run(
                [
                    *isolation.command(path, PROBE),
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
                env=isolation.environment(),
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
    verify(root, expected)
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
            ),
            sort_keys=True,
            indent=2,
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument(
        "--mac-yara-trial",
        action="store_true",
        help="Check the exact local dev35 trial against the standard Mac inventory; not release verification",
    )
    args = parser.parse_args()
    if (
        (sys.platform, platform.machine())
        not in {("darwin", "arm64"), ("linux", "aarch64")}
        or sys.prefix == sys.base_prefix
        or not sys.flags.isolated
    ):
        parser.error("use the disposable ARM64 wheel environment with -IB")
    measure(args.inventory, args.mac_yara_trial)
