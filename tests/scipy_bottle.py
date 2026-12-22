"""Offline byte comparison of the three exact arm64 SciPy libraries, not a loader."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import tarfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from release_evidence import (
    SCIPY_MAC_LIBS,
    SCIPY_MAC_WHEEL,
    QUADMATH_NOTICE,
    QUADMATH_PATH,
    QUADMATH_SUN,
    ROOT,
)
from setup import LOCKS, pins, require

BOTTLE = "f2db2c23a0aacfde2469ff19581157974a3c4dbacf9ebe4120589b50b3c7f29b"
SOURCE = "9c4ce6dbb040568fdc545588ac03c5cbc95a8dbf0c7aa490170843afb59ca8f5"
SBOM = "8f7bb209b471e4ad67a9abfc687856e6f68077d28ed32ddcec2b76fd50b1e669"
# sha256, arm64 slice start, first byte after the longer command table,
# absolute signature offset. Cross-checked with LLVM otool -l on these files.
LIBS = {
    "libgcc_s.1.1.dylib": (
        "94a72ec81f9344c6502f606ac444326e5877836e750f24e8e1e718b81c360442",
        16384,
        17840,
        163664,
    ),
    "libgfortran.5.dylib": (
        "f4db5ddbcbf03272cede69b335522709a9ad7606441d56f56ca58118ede9735c",
        0,
        1904,
        1868672,
    ),
    "libquadmath.0.dylib": (
        "64f18078a3a9c52427ea3e936047883155834be1f28c5a1f62806feb09b4c030",
        0,
        1160,
        343024,
    ),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def comparable(name, data, wheel):
    # Only the reviewed install names, two imports and one search path
    # differ. Retain all other command bytes, including UUIDs and versions.
    _, base, start, stop = LIBS[name]
    count, size = struct.unpack_from("<II", data, base + 16)
    pos = base + 32
    end = pos + size
    require(
        0 < count <= 19 and end <= start and not any(data[end:start]),
        "Unexpected table",
    )
    commands = [data[: base + 16], data[base + 24 : pos]]
    paths = {
        13: [
            (
                "/DLC/scipy/.dylibs/"
                if wheel
                else "@@HOMEBREW_PREFIX@@/opt/gcc@13/lib/gcc/13/"
            )
            + name
        ]
    }
    if name == "libgfortran.5.dylib":
        paths[12] = [
            ("@loader_path/" if wheel else "@rpath/") + n
            for n in ("libquadmath.0.dylib", "libgcc_s.1.1.dylib")
        ]
        if not wheel:
            paths[0x8000001C] = ["@loader_path"]
    for _ in range(count):
        kind, length = struct.unpack_from("<II", data, pos)
        require(8 <= length <= end - pos and length % 8 == 0, "Invalid command")
        raw = data[pos : pos + length]
        pos += length
        if paths.get(kind):
            expected = paths[kind].pop(0).encode() + b"\0"
            offset = 12 if kind == 0x8000001C else 24
            require(
                struct.unpack_from("<I", raw, 8)[0] == offset
                and raw[offset:] == expected.ljust(length - offset, b"\0"),
                "Unexpected loader path",
            )
            if kind != 0x8000001C:
                commands.append(raw[:4] + raw[8:offset])
        else:
            commands.append(raw)
    require(pos == end and not any(paths.values()), "Missing command")
    require(
        commands[-1] == struct.pack("<IIII", 29, 16, stop - base, len(data) - stop),
        "Signature boundary changed",
    )
    return commands, data[start:stop]


def review(bottle, wheels):
    require(
        not bottle.is_symlink()
        and bottle.is_file()
        and bottle.stat().st_size <= 160 << 20,
        "Unexpected bottle",
    )
    with bottle.open("rb") as stream:
        require(
            hashlib.file_digest(stream, "sha256").hexdigest() == BOTTLE, "Wrong bottle"
        )
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:gz") as archive:

            def read(key, expected):
                member = archive.getmember("gcc@13/13.4.0/" + key)
                require(member.isfile() and member.size < 3 << 20, "Unexpected member")
                raw = archive.extractfile(member).read()
                require(sha(raw) == expected, "Unexpected member bytes")
                return raw

            source = json.loads(read("sbom.spdx.json", SBOM))["packages"][0]
            require(
                source["name"] == "gcc@13"
                and source["versionInfo"] == "13.4.0"
                and source["checksums"]
                == [dict(algorithm="SHA256", checksumValue=SOURCE)],
                "Source declaration differs",
            )
            originals = {
                name: read("lib/gcc/13/" + name, spec[0]) for name, spec in LIBS.items()
            }
    (file,) = [n for n, h, _ in pins(LOCKS["darwin"]) if h == SCIPY_MAC_WHEEL]
    path = wheels / file
    require(
        not path.is_symlink() and path.is_file() and path.stat().st_size <= 64 << 20,
        "Unexpected wheel",
    )
    require(
        sha((ROOT / QUADMATH_PATH).read_bytes()) == QUADMATH_NOTICE,
        "Upstream notice changed",
    )
    results = {}
    with path.open("rb") as stream:
        require(
            hashlib.file_digest(stream, "sha256").hexdigest() == SCIPY_MAC_WHEEL,
            "Wrong wheel",
        )
        stream.seek(0)
        with zipfile.ZipFile(stream) as archive:
            require(
                {n for n in archive.namelist() if n.endswith(".dylib")}
                == set(SCIPY_MAC_LIBS),
                "Unexpected runtime set",
            )
            for name, orig in originals.items():
                member = "scipy/.dylibs/" + name
                raw = archive.read(member)
                require(sha(raw) == SCIPY_MAC_LIBS[member], "Unexpected wheel member")
                expected = comparable(name, orig, False)
                require(
                    comparable(name, raw, True) == expected,
                    "Differences outside reviewed regions",
                )
                _, base, start, stop = LIBS[name]
                for offset in (base + 4, start, stop - 1):
                    changed = bytearray(raw)
                    changed[offset] ^= 1
                    require(
                        comparable(name, changed, True) != expected,
                        "Change not detected",
                    )
                results[name] = dict(
                    bottle_member=sha(orig),
                    wheel_member=sha(raw),
                    body_range=[start, stop],
                    matched_bytes=stop - start,
                    body_sha256=sha(expected[1]),
                    whole_file_match=orig == raw,
                )
    return dict(
        bottle=BOTTLE,
        wheel=SCIPY_MAC_WHEEL,
        declared_source=SOURCE,
        signature_verified=False,
        negative_controls=9,
        libraries=results,
    )


def review_quadmath(source, patch):
    """Report source markers, not license determinations or linked membership."""
    require(
        not patch.is_symlink() and patch.is_file() and patch.stat().st_size < 1 << 20,
        "Invalid patch",
    )
    raw = patch.read_bytes()
    require(
        sha(raw) == "60b22ae7f5f78b41e12c51d8c6e99ba933a7e124454fe8cdbff7200505167949",
        "Darwin patch changed",
    )
    changed = re.findall(r"^diff --git a/libquadmath/(\S+) ", raw.decode(), re.M)
    require(
        changed == ["Makefile.am", "Makefile.in", "configure", "configure.ac"],
        "Review patched files",
    )
    require(
        not source.is_symlink()
        and source.is_file()
        and source.stat().st_size <= 100 << 20,
        "Invalid source",
    )
    notices = {}
    for label, (path, _, checksum) in QUADMATH_SUN.items():
        text = (ROOT / path).read_bytes()
        require(sha(text) == checksum, "Changed Sun notice")
        notices[label] = text
    files = {}
    with source.open("rb") as f:
        require(
            hashlib.file_digest(f, "sha256").hexdigest() == SOURCE,
            "Unexpected GCC source",
        )
        f.seek(0)
        prefix = "gcc-13.4.0/libquadmath/"
        with tarfile.open(fileobj=f, mode="r|xz", bufsize=512 << 10) as tar:
            for item in tar:
                if not item.name.startswith(prefix) or not item.isfile():
                    continue
                name = item.name[len(prefix) :]
                if not name.endswith((".c", ".h")) and name not in (
                    "Makefile.am",
                    "COPYING.LIB",
                ):
                    continue
                require(
                    name not in files and item.size <= 1 << 20 and len(files) < 130,
                    "Unreviewed member",
                )
                files[name] = tar.extractfile(item).read()
    require(
        sha(files.pop("COPYING.LIB")) == QUADMATH_NOTICE, "Unexpected component license"
    )
    make = files.pop("Makefile.am").decode()
    inputs = set(re.findall(r"[\w/-]+\.c\b", make))
    require(
        len(inputs) == 114
        and {n for n in files if n.endswith(".c")} - inputs == {"strtod/strtod_l.c"}
        and inputs <= files.keys()
        and b'#include "strtod_l.c"' in files["strtod/strtoflt128.c"],
        "Review compilation inputs",
    )
    groups = {
        key: []
        for key in (*notices, "version_2", "version_2_1", "public_domain", "no_marker")
    }
    for name, data in sorted(files.items()):
        text = b" ".join(data.split())
        hits = [key for key, notice in notices.items() if notice in data]
        require(
            bool(hits) == (b"Permission to use" in text), "Unknown permission notice"
        )
        for version in (b"2", b"2.1"):
            if (
                b"version "
                + version
                + b" of the License, or (at your option) any later version"
                in text
            ):
                hits.append("version_" + version.decode().replace(".", "_"))
        if b"Public domain." in text:
            hits.append("public_domain")
        for key in hits or ["no_marker"]:
            groups[key].append(name)
    require(
        [len(v) for v in groups.values()] == [35, 1, 7, 89, 1, 3],
        "Marker coverage changed",
    )
    return dict(source=SOURCE, patch=sha(raw), changed=changed, markers=groups)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bottle", type=Path)
    parser.add_argument("wheels", type=Path)
    parser.add_argument(
        "--quadmath", type=Path, nargs=2, metavar=("GCC_ARCHIVE", "DARWIN_PATCH")
    )
    args = parser.parse_args()
    result = review(args.bottle, args.wheels)
    if args.quadmath:
        result["source_reference_only"] = review_quadmath(*args.quadmath)
    print(json.dumps(result, indent=2, sort_keys=True))
