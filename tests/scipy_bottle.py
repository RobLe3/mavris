"""Offline byte comparison of the three exact arm64 SciPy libraries, not a loader."""

import argparse
import hashlib
import json
from pathlib import Path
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bottle", type=Path)
    parser.add_argument("wheels", type=Path)
    args = parser.parse_args()
    print(json.dumps(review(args.bottle, args.wheels), indent=2, sort_keys=True))
