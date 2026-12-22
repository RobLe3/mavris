"""Offline comparison for one pinned Mac YARA dependency. No code loading."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tarfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from release_evidence import ROOT, YARA_CRYPTO, CRYPTO_NOTICES
from setup import LOCKS, pins, require

BOTTLE = "7bbac0e84510570ec550deee1dce185569917378411263a9d1329ae395f52d70"
LIBRARY = "b95b5e06e972ef81a616a1882d271f8356630cd30363993f61694f8a346f1444"
SOURCE = "344d0a79f1a9b08029b0744e2cc401a43f9c90acd1044d09a530b4885a8e9fc0"
SPDX = "eee321309eb7c13222b597439fdf7f705b1332f5864362bf79a1f426c35215b1"
PREFIX = "openssl@3/3.5.0/"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checked(path, expected):
    require(not path.is_symlink() and path.is_file(), "Expected an archive file")
    with path.open("rb") as stream:
        raw = stream.read((24 << 20) + 1)
    require(len(raw) <= 24 << 20 and sha(raw) == expected, "Wrong archive")
    return io.BytesIO(raw)


def regions(data, name, size, command_size):
    # Fixed offsets from llvm-otool -l on these two reviewed files only.
    require(len(data) == 4718192, "Unexpected member size")
    end = 32 + size
    next_command = 1280 + command_size
    require(
        struct.unpack_from("<II", data, 16) == (16, size), "Unexpected command table"
    )
    require(
        struct.unpack_from("<III", data, 1280) == (13, command_size, 24),
        "Unexpected install name command",
    )
    require(
        data[1304:next_command] == name.ljust(command_size - 24, b"\0"),
        "Unexpected install name",
    )
    require(
        struct.unpack_from("<IIII", data, end - 16) == (29, 16, 4663520, 54672),
        "Unexpected signature region",
    )
    require(not any(data[end:1672]), "Unexpected padding")
    # Keep timestamp and library versions; exclude only the two size
    # fields, the install name and its padding from the header comparison.
    header = data[:20] + data[24:1284] + data[1288:1304] + data[next_command:end]
    return header, data[1672:4663520]


def compare(original, distributed):
    before = regions(
        original, b"@@HOMEBREW_PREFIX@@/opt/openssl@3/lib/libcrypto.3.dylib", 1640, 80
    )
    after = regions(distributed, b"/DLC/yara_python.dylibs/libcrypto.3.dylib", 1632, 72)
    require(before == after, "Unexpected header or body difference")
    return sha(before[1])


def review(bottle, wheels):
    (pin,) = [row for row in pins(LOCKS["darwin"]) if row[0].startswith("yara_python-")]
    filename, wheel_hash, _ = pin
    member, member_hash, version = YARA_CRYPTO[wheel_hash]
    require(version == "3.5.0", "Unexpected release")
    with zipfile.ZipFile(checked(wheels / filename, wheel_hash)) as z:
        dist = z.read(member)
    require(sha(dist) == member_hash, "Wrong wheel library")
    with tarfile.open(fileobj=checked(bottle, BOTTLE), mode="r:gz") as tar:

        def read(name, expected):
            entry = tar.getmember(PREFIX + name)
            require(entry.isfile() and entry.size <= 5 << 20, "Unexpected member")
            data = tar.extractfile(entry).read()
            require(sha(data) == expected, "Unexpected bottle member")
            return data

        original = read("lib/libcrypto.3.dylib", LIBRARY)
        license_text = read("LICENSE.txt", CRYPTO_NOTICES[version][2])
        require(
            license_text == (ROOT / "LICENSES/OpenSSL-3.5.0.txt").read_bytes(),
            "License mismatch",
        )
        (package,) = json.loads(read("sbom.spdx.json", SPDX))["packages"]
        require(
            package["name"] == "openssl@3"
            and package["versionInfo"] == version
            and package["checksums"]
            == [dict(algorithm="SHA256", checksumValue=SOURCE)],
            "Source declaration mismatch",
        )
    body = compare(original, dist)
    for offset in (24, 1304, 1665, 3840, 4663519):
        changed = bytearray(dist)
        changed[offset] ^= 1
        try:
            compare(original, changed)
        except RuntimeError:
            continue
        raise AssertionError("Unexpected comparison success")
    require(compare(original, dist) == body, "Repeat failed")
    return dict(
        bottle_sha256=BOTTLE,
        wheel_sha256=wheel_hash,
        homebrew_member_sha256=LIBRARY,
        wheel_member_sha256=member_hash,
        declared_source_sha256=SOURCE,
        license_sha256=sha(license_text),
        matched_range=[1672, 4663520],
        matched_bytes=4663520 - 1672,
        matched_sha256=body,
        whole_file_match=original == dist,
        signature_verified=False,
        negative_controls=5,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bottle", type=Path)
    parser.add_argument("wheels", type=Path)
    args = parser.parse_args()
    print(json.dumps(review(args.bottle, args.wheels), indent=2, sort_keys=True))
