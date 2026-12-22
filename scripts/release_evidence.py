"""Private, offline evidence for reviewed wheel sets. Never import scanned packages."""

import argparse
import base64
import configparser
import csv
import io
import stat
import unicodedata
import email
import gzip
import tarfile
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import shutil
import tempfile
import zipfile
import xml.etree.ElementTree as ET

from cyclonedx import schema
from cyclonedx.model import HashAlgorithm, HashType, Property
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.license import LicenseExpression
from cyclonedx.output.json import JsonV1Dot6
from cyclonedx.output.xml import XmlV1Dot6
from packageurl import PackageURL
from packaging.licenses import canonicalize_license_expression, InvalidLicenseExpression
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.tags import compatible_tags, cpython_tags, mac_platforms, parse_tag
from packaging.utils import canonicalize_name, parse_wheel_filename

sys.path.insert(0, str(Path(__file__).resolve().parent))
import setup
from crypto_markers import NATIVE, read_markers
from setup import ROOT, digest, require

TOOLS = {
    "cyclonedx-python-lib": "11.14.0",
    "packaging": "26.4",
    "packageurl-python": "0.17.6",
}
SDIST_HASH = "2c8cf16a149a546d45e1f24fb7af6a6c2735db481ec80fae803d9ef715c11978"
# Evidence only. Never add a target to the installer's supported LOCKS here.
CANDIDATES = {
    "linux-x86_64": (
        "requirements/cp312-linux-x86_64.lock",
        "cd9b96de16b6141252867c9cdcde5faca254d0215463a1580de872bb0092e5a3",
        "requirements/cp312-linux-x86_64.tsv",
        "dfeb2773c9d408b8cf32bf61096e30a75e2f11297dcb7e9ecf0c82225add3b61",
    ),
    "windows-x86_64": (
        "requirements/cp312-windows-x86_64.lock",
        "5eee28dd64c551ff88d815bb422375b14bbbb8dd99ddbc767768f91a1090762c",
        "requirements/cp312-windows-x86_64.tsv",
        "60f26f5651a3864bf0ce33ffae8df439544f3b3559951a2903e116d4eeb7ef56",
    ),
    "build-windows-x86_64": (
        "requirements/build-cp312-windows-x86_64.lock",
        "d7497584d73573aa52d55ff7ec3bcb0b72e66f6f5df14ad5a96a4c8755cdecb4",
        "requirements/build-cp312-windows-x86_64.tsv",
        "a65dd04bc175dde6866195197651199edcf172043ee139bd6246742a12a8421b",
    ),
}
HOSTS = {
    "darwin": ("darwin", "Darwin", "arm64", "3.12.8"),
    "linux": ("linux", "Linux", "aarch64", "3.12.13"),
    "linux-x86_64": ("linux", "Linux", "x86_64", "3.12.13"),
    "windows-x86_64": ("win32", "Windows", "AMD64", "3.12.8"),
}


def target_tags(system):
    platform, _, cpu, _ = HOSTS[system]
    if platform == "win32":
        platforms = ["win_amd64"]
    elif platform == "darwin":
        platforms = list(mac_platforms((15, 0), cpu))
    else:
        platforms = [f"manylinux_2_{n}_{cpu}" for n in range(17, 29)]
        platforms.append(f"manylinux2014_{cpu}")
        if cpu == "x86_64":
            platforms += ["manylinux1_x86_64", "manylinux2010_x86_64"]
    return set(cpython_tags((3, 12), abis=["cp312"], platforms=platforms)) | set(
        compatible_tags((3, 12), interpreter="cp312", platforms=platforms)
    )


NOTICE = re.compile(
    r"(?i)^(?:licen[cs]e[s]?|notice|copyright|copying|authors|third[-_ ]?party(?:[-_ ]?(?:notices|licenses))?)(?:[._ -].*)?$"
)
ASSETS = {
    "radar.yar": (
        "d3043062b1385ec7bc8ea78a8de8a4d23416a931",
        "https://github.com/Root0ne/gguf-radar/blob/d3043062b1385ec7bc8ea78a8de8a4d23416a931/rules/gguf_supply_chain_threats.yar",
        "CC-BY-4.0",
    ),
    "seed.json": (
        "1",
        "https://malspark.com/blog/malicious-gguf-models-hugging-face/",
        None,
    ),
}


# Reviewed notice identities, not package-wide licensing conclusions.
NOTICE_REVIEW = json.loads((ROOT / "scripts/notice_review.json").read_bytes())


def notice_evidence(name, version, notices):
    review = NOTICE_REVIEW.get(name)
    if not review:
        return None
    member = review["path"]
    checksum = notices.get(member)
    require(
        version == review["version"] and checksum and checksum in review["sha256"],
        "Notice changed; repeat source review: " + name,
    )
    ids = review["identifiers"]
    require(
        ids and all(canonicalize_license_expression(i) == i for i in ids),
        "Invalid notice identifier",
    )
    return dict(
        member=member,
        sha256=checksum,
        identifiers=ids,
        scope=review["scope"],
        attribution=review["attribution"],
    )


# Separate upstream notices shipped by MAVRIS, not dependency wheel members.
SOURCE_NOTICES = {
    "packageurl-python": (
        "0.17.6",
        "MIT",
        "packageurl-python-MIT.txt",
        "8e442c79545ac0c0a1a2cf0cf213312a45826acd6cdc6af223447dd5f708ee5d",
        "package-url/packageurl-python/blob/04b755ccc388d6a53bb5277d1f95de4baa727deb/mit.LICENSE",
        "MIT",
        "the purl authors",
        "Tagged project notice named in setup.cfg",
    ),
    "modelaudit-picklescan": (
        "0.2.0",
        "MIT",
        "Promptfoo-MIT.txt",
        "883be3f9d75f3b746d26eae419c112faf79cd17f7ca3bd5c446fd32939ee973c",
        "promptfoo/modelaudit/blob/aaad67c694abd203dc678f7b84212634da48d345/LICENSE",
        "MIT",
        "Promptfoo, Inc.",
        "Repository notice at companion tag; native dependencies unresolved",
    ),
    "yara-python": (
        "4.5.4",
        "Apache-2.0",
        "YARA-COPYING.txt",
        "efdabc1c1f655528b8c3a59b03668d446746d87273fab76f8af800b6e8891bd2",
        "VirusTotal/yara/blob/7ff39042be5c63682a037e13a75221d59393cf8b/COPYING",
        "BSD-3-Clause",
        "The YARA Authors",
        "Engine source reference only; not binding terms or proof of linkage",
    ),
}


def attach_source_notices(rows, app):
    for name, pin in SOURCE_NOTICES.items():
        version, declared, filename, checksum, ref, terms, author, scope = pin
        package = rows.get(name)
        path = "LICENSES/" + filename
        require(
            package
            and package["version"] == version
            and package["declared"] == declared,
            "Repeat source notice review: " + name,
        )
        require(
            app["notices"].get("mavris/" + path) == checksum
            and not (ROOT / path).is_symlink()
            and digest(ROOT / path) == checksum,
            "Source notice absent or changed: " + name,
        )
        package["source_notice"] = dict(
            path=path,
            sha256=checksum,
            source="https://github.com/" + ref,
            terms=terms,
            attribution=author,
            scope=scope,
            modification="unchanged",
        )


# Locked source references are not proven dependencies of the native binary.
PICKLESCAN_REFERENCE = (
    "9f270b696fcc49b354547cefe2f63cbff6d3b692e9edeaea0d5bfdb930b9fd77"
)


def attach_rust_reference(row, target):
    profile = {"darwin": "macos-arm64", "linux": "linux-arm64"}.get(target, target)
    data = json.loads(
        setup.pinned_bytes(
            "results/picklescan-notices-dev33.json", PICKLESCAN_REFERENCE
        )
    )
    wheels = data.pop("wheels")
    require(profile in wheels, "No PickleScan source review for target")
    ref = wheels[profile]
    require(
        row["name"] == "modelaudit-picklescan"
        and row["version"] == "0.2.0"
        and all(row[k] == ref[k] for k in ("wheel", "sha256", "source"))
        and row["native"] == {ref["member"]: ref["member_sha256"]},
        "Repeat PickleScan native source review",
    )
    row["rust_reference"] = dict(
        data,
        reviewed_sha256=PICKLESCAN_REFERENCE,
        member=ref["member"],
        member_sha256=ref["member_sha256"],
        version_markers=ref["version_markers"],
    )


def notice_properties(row):
    props = {}
    for key, prefix in (("notice_evidence", ""), ("source_notice", "external:")):
        for field, value in (row.get(key) or {}).items():
            if value is not None:
                props["mavris:notice:" + prefix + field] = (
                    ", ".join(value) if isinstance(value, list) else value
                )
    return props


def declaration(meta):
    raw = meta.get("License-Expression") or meta.get("License") or ""
    first = raw.splitlines()[0].strip() if raw else ""
    normalized = {
        "Apache 2.0": "Apache-2.0",
        "Apache License, Version 2.0": "Apache-2.0",
        "MIT License": "MIT",
        "PSFL": "PSF-2.0",
    }.get(first, first)
    try:
        return canonicalize_license_expression(normalized)
    except InvalidLicenseExpression:
        return None


def destination(member):
    """Conservative portable subset for the pinned wheels, not a general installer."""
    parts = unicodedata.normalize("NFD", member).casefold().split("/")
    for part in parts:
        require(
            part
            and not part.endswith((".", " "))
            and not re.search(r'[\\:*?"<>|\x00-\x1f]', part)
            and not re.fullmatch(
                r"con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³]", part.split(".")[0].rstrip()
            ),
            "Unsafe portable wheel path",
        )
    if parts[0].endswith(".data"):
        require(
            len(parts) >= 3 and parts[1] in ("scripts", "purelib", "platlib"),
            "Unreviewed wheel scheme",
        )
        if parts[1] == "scripts":
            require(len(parts) == 3, "Nested wheel script")
            return "bin/" + parts[2]
        parts = parts[2:]
    require(
        not parts[0].endswith(".pth")
        and parts[0].split(".")[0] not in ("sitecustomize", "usercustomize"),
        "Unreviewed Python startup hook",
    )
    return "site/" + "/".join(parts)


def register(layout, key):
    parts = key.split("/")
    for i in range(1, len(parts)):
        parent = "/".join(parts[:i])
        require(
            layout.setdefault(parent, "dir") == "dir", "Wheel file shadows directory"
        )
    require(key not in layout, "Colliding wheel destination: " + key)
    if key.startswith("bin/"):
        command = re.sub(r"\.(exe|com|bat|cmd)$", "", parts[-1])
        require(
            command
            not in (
                "python",
                "python3",
                "python3.12",
                "pip",
                "pip3",
                "pip3.12",
                "activate",
                "activate.ps1",
            )
            and "command/" + command not in layout,
            "Conflicting installed command",
        )
        layout["command/" + command] = "command"
    layout[key] = "file"


def verify_layout(archive, metadata, layout, application):
    folder = metadata.filename.rsplit("/", 1)[0]
    record = folder + "/RECORD"
    files = {i.filename: i for i in archive.infolist() if not i.is_dir()}
    require(
        record in files and files[record].file_size <= 4 << 20,
        "Missing or oversized RECORD",
    )
    rows = csv.reader(
        io.StringIO(archive.read(record).decode("utf-8"), newline=""), strict=True
    )
    for row in rows:
        require(
            len(row) == 3 and row[0] in files, "Unexpected or repeated RECORD entry"
        )
        name, checksum, size = row
        item = files.pop(name)
        require(
            stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG),
            "Nonregular wheel member",
        )
        key = destination(name)
        if not application:
            require(
                key.split("/")[1].split(".")[0] != "mavris", "Dependency shadows MAVRIS"
            )
        register(layout, key)
        if name == record:
            require(not checksum and not size, "Unexpected RECORD self-reference")
            continue
        with archive.open(item) as f:
            value = hashlib.file_digest(f, "sha256").digest()
        require(
            size == str(item.file_size)
            and checksum
            == "sha256=" + base64.urlsafe_b64encode(value).decode().rstrip("="),
            "Wheel RECORD mismatch",
        )
        if name == folder + "/entry_points.txt":
            require(item.file_size <= 65536, "Oversized command metadata")
            entries = configparser.ConfigParser(interpolation=None)
            entries.optionxform = str
            entries.read_string(archive.read(item).decode())
            for group in ("console_scripts", "gui_scripts"):
                if group not in entries:
                    continue
                for cmd, entry in entries[group].items():
                    require(re.fullmatch(r"[a-zA-Z0-9._+-]+", cmd), "Invalid command")
                    if application:
                        require(
                            group == "console_scripts"
                            and cmd in ("mavris", "model-audit")
                            and entry == "mavris.audit:entry",
                            "Unexpected MAVRIS entry point",
                        )
                    register(layout, destination("wheel.data/scripts/" + cmd))
    require(not files, "Wheel member missing from RECORD")


def wheel(path, expected, source, out, *, target=None, allowed=None, layout=None):
    require(
        path.is_file() and not path.is_symlink() and digest(path) == expected,
        "Missing or unapproved wheel: " + path.name,
    )
    name, v, _, tags = parse_wheel_filename(path.name)
    with zipfile.ZipFile(path) as archive:
        infos = archive.infolist()
        require(
            len(infos) == len(set(archive.namelist()))
            and sum(i.file_size for i in infos) < 512 << 20,
            "Ambiguous or oversized wheel",
        )
        (metadata,) = (i for i in infos if i.filename.endswith(".dist-info/METADATA"))
        require(metadata.file_size < 4 << 20, "Oversized wheel metadata")
        meta = email.message_from_bytes(archive.read(metadata))
        require(
            canonicalize_name(meta["Name"]) == name and str(v) == meta["Version"],
            "Wheel identity mismatch",
        )
        if target:
            (descriptor,) = (
                i for i in infos if i.filename.endswith(".dist-info/WHEEL")
            )
            require(
                descriptor.file_size <= 65536
                and descriptor.filename.rsplit("/", 1)[0]
                == metadata.filename.rsplit("/", 1)[0],
                "Invalid WHEEL descriptor",
            )
            info = email.message_from_bytes(archive.read(descriptor))
            declared_tags = {
                tag for raw in info.get_all("Tag", []) for tag in parse_tag(raw)
            }
            require(
                tags == declared_tags and bool(tags & allowed),
                "Incompatible or inconsistent tags: " + path.name,
            )
            require(
                HOSTS[target][3] in SpecifierSet(meta.get("Requires-Python", "")),
                "Unsupported Python version: " + path.name,
            )
        for item in infos:
            require(item.orig_filename == item.filename, "Ambiguous ZIP path")
            if item.is_dir():
                destination(item.filename[:-1])
        verify_layout(
            archive, metadata, layout if layout is not None else {}, name == "mavris"
        )
        native, notices, crypto = {}, {}, {}
        for i in infos:
            if i.is_dir():
                continue
            member = i.filename
            basename = member.rsplit("/", 1)[-1]
            if NATIVE.search(basename):
                with archive.open(i) as stream:
                    if name == "cryptography" or (
                        name == "yara-python" and "libcrypto" in basename.lower()
                    ):
                        crypto[member] = read_markers(stream)
                        native[member] = crypto[member][0]
                    else:
                        native[member] = hashlib.file_digest(
                            stream, "sha256"
                        ).hexdigest()
            elif (
                NOTICE.match(basename)
                or ".dist-info/licenses/" in member
                or member.startswith("mavris/LICENSES/")
            ) and not basename.endswith((".py", ".json", ".pyi")):
                require(i.file_size <= 8 << 20, "Oversized notice")
                data = archive.read(i)
                checksum = hashlib.sha256(data).hexdigest()
                # No archive-controlled output paths, and no rewritten attribution.
                (out / "LICENSES" / (checksum + ".txt")).write_bytes(data)
                notices[member] = checksum
    native_notices = {}
    if name == "yara-python":
        native_notices = crypto_evidence(expected, crypto, out)
        native_notices.update(yara_parser_evidence(expected, native, ROOT, out))
    elif name == "cryptography":
        native_notices = crypto_evidence(expected, crypto, out, package=name)
    elif name == "scipy" and target == "darwin":
        native_notices = scipy_mac_evidence(expected, native, notices)
        quadmath_notice(ROOT, out)
    elif name == "google-crc32c" and target == "darwin":
        native_notices = crc_mac_evidence(expected, native, ROOT, out)
    elif target in ("linux", "linux-x86_64") and name in (
        "numpy",
        "scipy",
        "google-crc32c",
    ):
        native_notices = linux_companion_evidence(
            target, name, expected, native, notices, ROOT, out
        )
    declared = declaration(meta)
    gaps = ["redistribution review pending"]
    if name == "scipy" and target in ("linux", "linux-x86_64"):
        gaps.append(
            "Runtime notice patterns end in .so, not the versioned filenames; scope unresolved"
        )
    if name == "scipy" and target == "darwin" and native_notices:
        gaps.append(
            "libquadmath notice names .so, not the bundled .dylib; scope unresolved"
        )
    if not declared:
        gaps.append("unresolved license expression")
    if not notices:
        gaps.append("no notice file identified inside dependency wheel")
    if native:
        gaps.append("native linkage and embedded components unverified")
    return dict(
        name=name,
        version=str(v),
        wheel=path.name,
        sha256=expected,
        source=source,
        declared=declared,
        classifiers=[
            c for c in meta.get_all("Classifier", []) if c.startswith("License ::")
        ],
        notices=notices,
        notice_evidence=notice_evidence(name, str(v), notices),
        native=native,
        native_notices=native_notices,
        modified=False,
        review=gaps,
        requires=meta.get_all("Requires-Dist", []),
    )


# Only these exact YARA wheels and members were reviewed. Empty tuple:
# Windows candidate with no separate libcrypto; no static-link conclusion.
YARA_CRYPTO = {
    "e5eae935b05a9f8dc71df55a79c38f52abd93f8840310fe4e0d75fbd78284f24": (
        "yara_python.libs/libcrypto-0ec7d250.so.1.1",
        "9e60dabfe281b78e463d0f6a0811320a0f9dcc16db927567b9fc54fa14cd4c76",
        "1.1.1w",
    ),
    "bf14a8af06b2b980a889bdc3f9e8ccd6e703d2b3fa1c98da5fd3a1c3b551eb47": (),
    "d29d0e137e0d77dd110186369276e88381f784bdc45b5932a2fb3463e2a1b1c7": (
        "yara_python.libs/libcrypto-a9ea90e2.so.1.1",
        "4a951ac398367b488f9e89596d80e4fe234a2e586c29ca6f62f1d1c9cbf1627a",
        "1.1.1w",
    ),
    "92b233aae320ee9e59728ee23f9faf4a423ae407d4768b47c8f0e472a34dbae2": (
        "yara_python.dylibs/libcrypto.3.dylib",
        "a751bf32228956bbfb8f5827b9748b57b51725dbeca63ef84488e97c3781829a",
        "3.5.0",
    ),
}
# Exact reviewed extension bytes; marker evidence, not proof of linkage.
PYCA_CRYPTO = {
    "bd30acaa76c9f3a0037cb2a9250558bf207b98b9fc97dc1322654986f8a789c2": (
        "cryptography/hazmat/bindings/_rust.abi3.so",
        "6d46b9ff26015da65d7433cb30bd0fd886ca24babd6cec147402f6f5eca31793",
        "4.1.1",
    ),
    "ebbced27e4707c8871ba65533b3375a2686592f14a5e928d8006ecce8d548c95": (
        "cryptography/hazmat/bindings/_rust.abi3.so",
        "2108c3133e235f810be6fed3428a39a7e4dc9f8c2ed9a2ddf29fba8f774e7c26",
        "4.1.1",
    ),
    "da039a0be9bf0d9f45d9993dc73335791f254049fb0acedf83b8af86d6dd99d4": (
        "cryptography/hazmat/bindings/_rust.abi3.so",
        "1d04660d43e287bafb1505f558e6d79e807a451a654c1c8a1c383a31ae4b6ba0",
        "4.1.1",
    ),
    "4cff43c6fde29acf0466adca952a9be5832e08fc4486d2e2bc500578b15c4854": (
        "cryptography/hazmat/bindings/_rust.pyd",
        "2ae1a27cbab160132751b03aea62b83a397ba1c050e17e786204c1061dc3468b",
        "4.1.1",
    ),
}
CRYPTO_NOTICES = {
    "4.1.1": (
        "OpenSSL 4.1.1 1 Dec 2026",
        "e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39/LICENSE.txt",
        "7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a",
        "Apache-2.0",
    ),
    "1.1.1w": (
        "OpenSSL 1.1.1w  11 Sep 2023",
        "e04bd3433fd84e1861bf258ea37928d9845e6a86/LICENSE",
        "c32913b33252e71190af2066f08115c69bc9fddadf3bf29296e20c835389841c",
        "OpenSSL License and original SSLeay License",
    ),
    "3.5.0": (
        "OpenSSL 3.5.0 8 Apr 2025",
        "636dfadc70ce26f2473870570bfd9ec352806b1d/LICENSE.txt",
        "7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a",
        "Apache-2.0",
    ),
}


# File patterns in the pinned macOS wheel notice, not inferred library licenses.
SCIPY_MAC_WHEEL = "7bbf207c4453ce1ad2e00b17313852b33310b83090c2311bdaf97f93c0380d12"
SCIPY_LICENSE = "scipy-1.18.1.dist-info/LICENSE.txt"
SCIPY_MAC_NOTICE = "09a1b9e19573045b0784a181cc4bef677039d4f2111631c747bf72b7f19017d4"
SCIPY_MAC_LIBS = {
    "scipy/.dylibs/libgcc_s.1.1.dylib": "76ef5f8847dbf656bc2b2cb91f8a08f47589259151e809b11fb30334485503a9",
    "scipy/.dylibs/libgfortran.5.dylib": "309aa581ea231790ecd99932f5be4b77e99e3fb820d2b127ab8ec3993160095f",
    "scipy/.dylibs/libquadmath.0.dylib": "240cd8c9bc65a7f61f8f0c69db2699eb1fdb7f5dc226ebfce01559f9a33ade6d",
}


QUADMATH_NOTICE = "32434afcc8666ba060e111d715bfdb6c2d5dd8a35fa4d3ab8ad67d8f850d2f2b"
QUADMATH_SOURCE = "https://github.com/gcc-mirror/gcc/blob/99677969d463d75a562f94460ea75e9f6a016b4f/libquadmath/COPYING.LIB"
QUADMATH_PATH = "LICENSES/GCC-13.4.0-libquadmath-COPYING.LIB"


CRC_MAC_WHEEL = "cbd73c88f95df2c78e8ed9189c70c32d9fd4660906268767ebd0937a0e4dfc6b"
CRC_MAC_MEMBER = "google_crc32c/.dylibs/libcrc32c.1.1.0.dylib"
CRC_MAC_HASH = "4b7e2d69997353becf2a7358c30d2b6ea940d2fdb943d9d0c5a61c52aba183a3"
CRC_NOTICE = "a1f30b77c01e0995fa32a00119e00749e8731ee8a3c4c3549bce74083c72b0b6"
QUADMATH_SUN = {
    "sun_1993": (
        "LICENSES/GCC-13.4.0-libquadmath-Sun-1993.txt",
        "math/acoshq.c#L5-L14",
        "565eff8b979411888b4fc163ba49daf7ad9beba47ee485942f032edcefd17948",
    ),
    "sun_1993_2011": (
        "LICENSES/GCC-13.4.0-libquadmath-Sun-1993-2011.txt",
        "math/fmodq.c#L4-L13",
        "665e5780b5f7a504cfaa024d5a028156990adad4b96907538626310c9b775185",
    ),
}
CRC_PATH = "LICENSES/CRC32C-1.1.2.txt"


def component_notice(source, checksum, out):
    require(
        not source.is_symlink() and source.is_file() and source.stat().st_size <= 65536,
        "Unsafe component notice",
    )
    data = source.read_bytes()
    require(hashlib.sha256(data).hexdigest() == checksum, "Changed component notice")
    (out / "LICENSES" / (checksum + ".txt")).write_bytes(data)


def quadmath_notice(root, out):
    """Preserve the component text without expanding the wheel's .so notice."""
    component_notice(root / QUADMATH_PATH, QUADMATH_NOTICE, out)
    for path, _, checksum in QUADMATH_SUN.values():
        component_notice(root / path, checksum, out)


# Bind exact wheel and companion bytes, not just package versions.
LINUX_COMPANIONS = {
    "3c085faa2cfa879c5141df483f836f4d691045a078224a670fa570fa01612d89": [
        "linux",
        "scipy",
        {
            "scipy.libs/libgfortran-daac5196-038a5e3c.so.5.0.0": "23ee0d91d5786961b0dfbc201a82e6bc8c832b8bf450b56e918a574269a57400",
            "scipy.libs/libgfortran-e1b7dfc8.so.5.0.0": "296e40e3d92d0c4377e1f8b40a929045fee6bc5686226faf940fc824e469a7be",
            "scipy.libs/libscipy_openblas-b7e2810b.so": "5d4ef10608de957609e27942c23e092ce27415dc8394a796d014633ae2995f82",
        },
    ],
    "a0750f2156d53446caca85663d0b65d67214e1664b9050454a731ea1418d176a": [
        "linux",
        "numpy",
        {
            "numpy.libs/libscipy_openblas64_-1b7162d6.so": "c962048ac62c54f6d3ff043ac8d1ab5cab40f47d6da5695c6845af6e2e5a3756"
        },
    ],
    "9d97071f0e4d2b148a17c090a64c613ea28b89bd29332c7c4a2233423f1ae3d2": [
        "linux",
        "google-crc32c",
        {
            "google_crc32c.libs/libcrc32c-f753397d.so.1.1.0": "fd2682bece699d22b24ba7490766b89abb74ea7d88dd7b445f1a64fe59ab9887"
        },
    ],
    "f55fa87b6c612ecd6b058f167c53231b1d14e412efe361d3d6e38b3631c73218": [
        "linux-x86_64",
        "scipy",
        {
            "scipy.libs/libgfortran-040039e1-0352e75f.so.5.0.0": "c6090048eccc763522c12ef016f81da6b627cb3a044f55cf0479a839c41c0980",
            "scipy.libs/libgfortran-83c28eba.so.5.0.0": "468e71e59e1d784821a76702e5ecd1e0dbcfc024499f74a552d1bea4b26f27ad",
            "scipy.libs/libquadmath-2284e583.so.0.0.0": "a9307bbaa353623fa014e8b682d50c4629f5e5c7d61daa9a8652f7d165cd421a",
            "scipy.libs/libquadmath-96973f99-934c22de.so.0.0.0": "6ed5137f412781ad7863439fb543613f620b43c32b63292a0029246162f5bbc6",
            "scipy.libs/libscipy_openblas-5f890258.so": "2a5b4c1a6311873c59132b2ceaaf3c26258a17350b7cd27ea8782a47e3322981",
        },
    ],
    "704d819265e5d1064d932968e9ee85fff2103ccc78c05b878c06943ba27b8507": [
        "linux-x86_64",
        "numpy",
        {
            "numpy.libs/libscipy_openblas64_-4b78795a.so": "ad494a874a8241624183202c0313c67605d648c3b3d6807d899bd6b350347472"
        },
    ],
    "b2372ace4ce7947677e4fed33d779f6453f8f924ba55091ece544048c026a02d": [
        "linux-x86_64",
        "google-crc32c",
        {
            "google_crc32c.libs/libcrc32c-7ebc40c5.so.1.1.0": "c6af5a9217f060d8414cee338944e7170611f71d6c6521e05e374fbd11466e07"
        },
    ],
}

LINUX_MATH_NOTICES = {
    "scipy": (
        SCIPY_LICENSE,
        "17e7db9ffa4913121fa2df484633a362456a482da736c99db4711a98473770ea",
    ),
    "numpy": (
        "numpy-2.5.5.dist-info/licenses/LICENSE.txt",
        "8c3433f4b8b93e30a2b54a376ef8d0576a3e1e8d14b14eb288da0a75e0c99627",
    ),
}


def linux_companion_evidence(target, name, wheel_digest, native, notices, root, out):
    """Report wheel notice declarations separately from binary provenance."""
    profile = LINUX_COMPANIONS.get(wheel_digest)
    require(
        profile and profile[:2] == [target, name], "Unreviewed Linux companion wheel"
    )
    libs = {k: v for k, v in native.items() if ".libs/" in k}
    require(libs == profile[2], "Linux companion set changed")
    if name == "google-crc32c":
        (library,) = libs
        return crc_notice(library, root, out)
    path, checksum = LINUX_MATH_NOTICES[name]
    require(notices.get(path) == checksum, "Linux math notice changed")
    records = {}
    for member in libs:
        if "/libscipy_openblas" in member:
            # The pinned NumPy notice additionally lists GCC's runtime
            # against the same pattern. Do not combine into one SPDX claim.
            records[member] = dict(
                source=path
                + (":40-44,76-80,131-135" if name == "numpy" else ":41-45,77-81"),
                notice_sha256=checksum,
                notice_pattern=name + ".libs/libscipy_openblas*.so",
                openblas_terms="BSD-3-Clause",
                lapack_terms="BSD-3-Clause-Open-MPI",
                scope="Wheel notice patterns match; build provenance and redistribution unresolved",
            )
            if name == "numpy":
                records[member]["gcc_runtime_terms"] = (
                    "GPL-3.0-or-later WITH GCC-exception-3.1"
                )
        else:
            quad = "/libquadmath" in member
            require(
                name == "scipy" and (quad or "/libgfortran" in member),
                "Unreviewed Linux runtime",
            )
            records[member] = dict(
                source=path + (":917-921" if quad else ":132-136"),
                notice_sha256=checksum,
                notice_pattern="scipy.libs/"
                + ("libquadmath*.so" if quad else "libgfortran*.so"),
                scope="UNRESOLVED: notice glob ending in .so does not match versioned filename",
            )
    return records


def crc_mac_evidence(wheel_digest, native, root, out):
    require(wheel_digest == CRC_MAC_WHEEL, "Unreviewed macOS CRC32C wheel")
    libs = {k: v for k, v in native.items() if k.endswith(".dylib")}
    require(libs == {CRC_MAC_MEMBER: CRC_MAC_HASH}, "CRC32C library set changed")
    return crc_notice(CRC_MAC_MEMBER, root, out)


def crc_notice(member, root, out):
    component_notice(root / CRC_PATH, CRC_NOTICE, out)
    return {
        member: dict(
            source="https://github.com/google/crc32c/blob/02e65f4fd3065d27b2e29324800ca6d04df16126/LICENSE",
            wrapper_source="https://github.com/googleapis/google-cloud-python/tree/bcd86daa8d18df77ecf9f05d1538a8ccc81b9b10/packages/google-crc32c",
            notice_sha256=CRC_NOTICE,
            terms="BSD-3-Clause",
            scope="Unmodified upstream submodule notice; binary provenance and redistribution unresolved",
        )
    }


def scipy_mac_evidence(wheel_digest, native, notices):
    require(wheel_digest == SCIPY_MAC_WHEEL, "Unreviewed macOS SciPy wheel")
    require(notices.get(SCIPY_LICENSE) == SCIPY_MAC_NOTICE, "SciPy notice changed")
    libs = {k: v for k, v in native.items() if k.endswith(".dylib")}
    require(libs == SCIPY_MAC_LIBS, "SciPy runtime library set changed")
    evidence = {}
    for member in libs:
        quad = member.endswith("/libquadmath.0.dylib")
        evidence[member] = dict(
            source=SCIPY_LICENSE + (":917-921" if quad else ":132-136"),
            notice_sha256=SCIPY_MAC_NOTICE,
            scope="UNRESOLVED: notice glob libquadmath*.so does not cover .dylib"
            if quad
            else "Notice glob matches; build provenance and redistribution unresolved",
            notice_pattern="scipy/.dylibs/"
            + (
                "libquadmath*.so"
                if quad
                else "libgcc*"
                if "/libgcc" in member
                else "libgfortran*"
            ),
        )
        if quad:
            evidence[member].update(
                supplemental_source=QUADMATH_SOURCE,
                supplemental_notice_sha256=QUADMATH_NOTICE,
                supplemental_scope="Upstream libquadmath source notices; binary redistribution unresolved",
            )
            for key, (_, source, checksum) in QUADMATH_SUN.items():
                evidence[member][key + "_source"] = (
                    QUADMATH_SOURCE.rsplit("/", 1)[0] + "/" + source
                )
                evidence[member][key + "_notice_sha256"] = checksum
        else:
            evidence[member]["terms"] = "GPL-3.0-or-later WITH GCC-exception-3.1"
    return evidence


# Reviewed extension members. The Windows build has no usable symbol table.
YARA_PARSER = {
    "e5eae935b05a9f8dc71df55a79c38f52abd93f8840310fe4e0d75fbd78284f24": (
        "yara.cpython-312-x86_64-linux-gnu.so",
        "b2bd1fa69b19aea3d80dea6e235eb1a767a060d27f3007839096df74a0e73ee4",
        True,
    ),
    "bf14a8af06b2b980a889bdc3f9e8ccd6e703d2b3fa1c98da5fd3a1c3b551eb47": (
        "yara.cp312-win_amd64.pyd",
        "fcebc2513a441cdc201dbdd9030778b7f787328e152cbe2955b2365390fa0895",
        False,
    ),
    "d29d0e137e0d77dd110186369276e88381f784bdc45b5932a2fb3463e2a1b1c7": (
        "yara.cpython-312-aarch64-linux-gnu.so",
        "4747f87a1ea112ff4d36231f89d4d70113f4d26bb52dd847db4ed25911b7e474",
        True,
    ),
    "92b233aae320ee9e59728ee23f9faf4a423ae407d4768b47c8f0e472a34dbae2": (
        "yara.cpython-312-darwin.so",
        "a2549193ca14573d9c3dce9bc6d26e622c779d06ec343eddc89ca940d63f2a8e",
        True,
    ),
}
YARA_PARSER_PATH = "LICENSES/YARA-Avast-Authenticode.txt"
YARA_PARSER_NOTICE = "aa0abcac28d9870d8b39f2e1168c44817393a55cfb3158cac3ae0fde7ee20ebe"


YARA_ENGINE_SOURCE = (
    "https://github.com/VirusTotal/yara/blob/7ff39042be5c63682a037e13a75221d59393cf8b/"
)
YARA_ENGINE_NOTICES = {
    "bison": (
        "LICENSES/YARA-Bison.txt",
        "47db0792b66dd6025894c7fce39fce9e5304345230f584e167473bca62788d5e",
        YARA_ENGINE_SOURCE + "libyara/grammar.c#L1-L32",
        "GPL-3.0-or-later WITH Bison-exception-2.2",
        "Free Software Foundation; generated parser skeleton only, not the engine or binding",
    ),
    "lexer_headers": (
        "LICENSES/YARA-Lexer.txt",
        "543a9c5ddfd5e71dd12f6ee10940c94409797733c29a20ec5df58e4e232e774a",
        YARA_ENGINE_SOURCE + "libyara/include/yara/lexer.h#L1-L28",
        "BSD-3-Clause",
        "Victor M. Alvarez; identical copyright and terms in lexer.h and hex_lexer.h",
    ),
    "tlshc": (
        "LICENSES/YARA-TLSH-C.txt",
        "ad18f3db3225882e03535e586402699684c744115a667dbbc240ef02b16fdbfc",
        "https://github.com/avast/tlshc/blob/c8dc45d4d61b0c1f2913e992afa819d7e8594e66/LICENSE",
        "Apache-2.0 OR BSD-3-Clause",
        "Trend Micro TLSH via Avast C port; YARA modified five files after import",
    ),
    "dotnet": (
        "LICENSES/YARA-dotnet.txt",
        "36d9dca36f870dd3072b32d0f884ff7879b9ef7758fc7278fc9faaf74f4c502e",
        YARA_ENGINE_SOURCE + "libyara/modules/dotnet/dotnet.c#L1-L15",
        "Apache-2.0",
        "The YARA Authors; dotnet.c header only",
    ),
    "engine_authors": (
        "LICENSES/YARA-Authors.txt",
        "f8f613eea25f7b460e4ccd867df72a75156bffb2dcb522655e9a61fcdcd0daa1",
        YARA_ENGINE_SOURCE + "COPYING",
        "BSD-3-Clause",
        "93 YARA Authors headers grouped by original credit; other credits not covered",
    ),
}


def yara_parser_evidence(wheel_digest, native, root, out):
    """Bind the parser notice to the extension, not to the OpenSSL library."""
    require(
        wheel_digest in YARA_PARSER and wheel_digest in YARA_CRYPTO,
        "Unknown YARA build",
    )
    member, checksum, observed = YARA_PARSER[wheel_digest]
    expected = {member: checksum}
    crypto = YARA_CRYPTO[wheel_digest]
    if crypto:
        expected[crypto[0]] = crypto[1]
    require(native == expected, "YARA native members changed")
    if not observed:
        return {}
    component_notice(root / YARA_PARSER_PATH, YARA_PARSER_NOTICE, out)
    supplemental = {}
    for key, (path, sha, url, terms, scope) in YARA_ENGINE_NOTICES.items():
        component_notice(root / path, sha, out)
        supplemental[key + "_notice_sha256"] = sha
        supplemental[key + "_source"] = url
        supplemental[key + "_terms"] = terms
        supplemental[key + "_scope"] = scope
    return {
        member: dict(
            **supplemental,
            source=YARA_ENGINE_SOURCE
            + "libyara/modules/pe/authenticode-parser/structs.h#L1-L20",
            notice_sha256=YARA_PARSER_NOTICE,
            terms="MIT",
            author="Avast Software",
            scope="Authenticode parser only; three defined symbols observed, exact source-to-binary mapping unresolved",
        )
    }


def crypto_evidence(wheel_digest, observed, out, *, package="yara-python"):
    tables = {"yara-python": YARA_CRYPTO, "cryptography": PYCA_CRYPTO}
    require(package in tables, "Unknown OpenSSL component")
    pin = tables[package].get(wheel_digest)
    require(pin is not None, f"Unreviewed {package} wheel")
    if not pin:
        require(not observed, "Unexpected libcrypto member")
        return {}
    member, checksum, release = pin
    marker, source, notice, terms = CRYPTO_NOTICES[release]
    require(observed == {member: (checksum, [marker])}, "OpenSSL evidence changed")
    # Both immutable upstream revisions have the same license Git blob.
    copy = "3.5.0" if release == "4.1.1" else release
    path = ROOT / "LICENSES" / f"OpenSSL-{copy}.txt"
    require(not path.is_symlink() and path.stat().st_size <= 32768, "Unsafe notice")
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == notice, "Changed OpenSSL notice")
    (out / "LICENSES" / (notice + ".txt")).write_bytes(data)
    return {
        member: dict(
            marker=marker,
            source="https://github.com/openssl/openssl/blob/" + source,
            notice_sha256=notice,
            terms=terms,
            scope="Unmodified source notice for observed marker only; binary provenance, patches and redistribution unresolved",
        )
    }


def check_notice_copy(name, path, notices):
    """Match the named wheel member, not just any digest in the inventory."""
    members = []
    if name in {"LICENSE", "NOTICE.md"}:
        members.append(f"mavris-{setup.VERSION}.dist-info/licenses/{name}")
    if name in {"NOTICE.md", "THIRD_PARTY_NOTICES.md"} or name.startswith("LICENSES/"):
        members.append("mavris/" + name)
    if members:
        checksum = digest(path)
        require(
            all(notices.get(member) == checksum for member in members),
            "Packaged notice mismatch: " + name,
        )


def library_properties(row, member):
    props = {
        "mavris:native:" + k: v
        for k, v in row.get("native_notices", {}).get(member, {}).items()
    }
    reference = row.get("rust_reference")
    if reference and reference["member"] == member:
        prefix = "mavris:rust:source:"
        for field in (
            "status",
            "reviewed_sha256",
            "companion_source",
            "rust_reference",
            "rust_reference_version",
        ):
            props[prefix + field] = reference[field]
        for name, checksum in reference["inputs"].items():
            props[prefix + "input:" + name] = checksum
        for key, crate in reference["crates"].items():
            props[prefix + "crate:" + key] = json.dumps(
                dict(crate, version_marker=key in reference["version_markers"]),
                sort_keys=True,
                separators=(",", ":"),
            )
    return props


def component(row):
    name = row["name"]
    return Component(
        name=name,
        components=[
            Component(
                name=member,
                type=ComponentType.FILE,
                bom_ref=name + ":" + member,
                properties=[
                    Property(name=k, value=v)
                    for k, v in library_properties(row, member).items()
                ],
                hashes=[HashType(alg=HashAlgorithm.SHA_256, content=checksum)],
            )
            for member, checksum in row.get("native", {}).items()
        ],
        version=row["version"],
        bom_ref=name,
        type=ComponentType.APPLICATION
        if name == "mavris"
        else ComponentType.FILE
        if name in ASSETS
        else ComponentType.LIBRARY,
        purl=None
        if name in ASSETS
        else PackageURL(type="pypi", name=name, version=row["version"]),
        hashes=[HashType(alg=HashAlgorithm.SHA_256, content=row["sha256"])],
        licenses=[LicenseExpression(row["declared"])] if row["declared"] else [],
        properties=[
            *(Property(name=k, value=v) for k, v in notice_properties(row).items()),
            Property(name="mavris:source", value=row["source"]),
            Property(name="mavris:review", value="; ".join(row["review"])),
        ],
    )


def edges(rows, system):
    # Evaluate dependency markers for the target, not the machine building the BOM.
    platform, family, machine, python = HOSTS[system]
    env = dict(
        sys_platform=platform,
        platform_system=family,
        platform_machine=machine,
        platform_release="",
        platform_version="",
        os_name="nt" if platform == "win32" else "posix",
        python_version="3.12",
        python_full_version=python,
        implementation_version=python,
        implementation_name="cpython",
        platform_python_implementation="CPython",
    )
    graph = {name: set() for name in rows}
    pending = [(name, "") for name in rows]
    if "mavris" in rows:
        pending.append(("mavris", "scanners"))
        graph["mavris"].update(ASSETS)
    seen = set()
    while pending:
        name, extra = pending.pop()
        if (name, extra) in seen:
            continue
        seen.add((name, extra))
        for text in rows[name]["requires"]:
            dep = Requirement(text)
            if dep.marker and not dep.marker.evaluate({**env, "extra": extra}):
                continue
            key = canonicalize_name(dep.name)
            require(
                not dep.url and key in rows and rows[key]["version"] in dep.specifier,
                "Missing or inconsistent requirement: " + key,
            )
            graph[name].add(key)
            pending.extend((key, x) for x in dep.extras)
    return graph


def check_closure(rows, system, roots):
    """Only direct or transitive dependencies of the intended roots may ship."""
    graph = edges(rows, system)
    seen = set()
    todo = list(roots)
    while todo:
        key = todo.pop()
        if key in seen:
            continue
        require(key in graph, "Absent release component: " + key)
        seen.add(key)
        todo.extend(graph[key])
    require(
        seen == set(rows),
        "Unreachable pinned components: " + ", ".join(sorted(set(rows) - seen)),
    )


def export(rows, system, target, out):
    graph = edges(rows, system)
    components = {k: component(v) for k, v in rows.items()}
    bom = Bom(components=[c for k, c in components.items() if k != "mavris"])
    if "mavris" in components:
        bom.metadata.component = components["mavris"]
    for k, deps in graph.items():
        bom.register_dependency(components[k], [components[d] for d in sorted(deps)])
    require(bom.validate(), "Invalid component graph")
    path = out / target
    path.mkdir()
    raw = JsonV1Dot6(bom).output_as_string(indent=2)
    doc = json.loads(raw)
    exported = doc["components"] + (
        [doc["metadata"]["component"]] if "mavris" in components else []
    )
    require(
        len(exported) == len(rows)
        and {c["bom-ref"]: c["hashes"][0]["content"] for c in exported}
        == {k: r["sha256"] for k, r in rows.items()},
        "Lost component or digest",
    )
    require(
        {d["ref"]: set(d.get("dependsOn", [])) for d in doc["dependencies"]} == graph,
        "Lost dependency relationship",
    )
    for item in exported:
        require(
            {
                p["name"]: p["value"]
                for p in item.get("properties", [])
                if p["name"].startswith("mavris:notice:")
            }
            == notice_properties(rows[item["bom-ref"]]),
            "Lost JSON notice evidence",
        )
        require(
            {
                child["name"]: child["hashes"][0]["content"]
                for child in item.get("components", [])
            }
            == rows[item["bom-ref"]].get("native", {}),
            "Lost native file identity",
        )
        for child in item.get("components", []):
            require(
                {p["name"]: p["value"] for p in child.get("properties", [])}
                == library_properties(rows[item["bom-ref"]], child["name"]),
                "Lost native JSON notice",
            )
    (path / "SBOM.cdx.json").write_text(raw + "\n")
    xml = path / "SBOM.cdx.xml"
    xml.write_text(XmlV1Dot6(bom).output_as_string())
    xsd = Path(schema.__file__).parent / "_res/bom-1.6.SNAPSHOT.xsd"
    subprocess.run(
        ["/usr/bin/xmllint", "--nonet", "--noout", "--schema", xsd, xml],
        check=True,
        timeout=30,
    )
    # Both serializations are generated here from verified inputs. Check
    # their identities and graph separately from structural XSD validation.
    tree = ET.parse(xml)
    namespace = {"c": "http://cyclonedx.org/schema/bom/1.6"}
    expected = {k: r["sha256"] for k, r in rows.items()}
    for key, row in rows.items():
        expected.update(
            {key + ":" + member: h for member, h in row.get("native", {}).items()}
        )
    components_xml = tree.findall(".//c:component", namespace)
    for c in components_xml:
        if c.attrib["bom-ref"] not in rows:
            key, member = c.attrib["bom-ref"].split(":", 1)
            require(
                {
                    p.attrib["name"]: p.text
                    for p in c.findall("c:properties/c:property", namespace)
                }
                == library_properties(rows[key], member),
                "Lost native XML notice",
            )
        else:
            require(
                {
                    p.attrib["name"]: p.text
                    for p in c.findall("c:properties/c:property", namespace)
                    if p.attrib["name"].startswith("mavris:notice:")
                }
                == notice_properties(rows[c.attrib["bom-ref"]]),
                "Lost XML notice evidence",
            )
    require(
        len(components_xml) == len(expected)
        and {
            c.attrib["bom-ref"]: c.findtext(
                "c:hashes/c:hash[@alg='SHA-256']", namespaces=namespace
            )
            for c in components_xml
        }
        == expected,
        "XML identity mismatch",
    )
    require(
        {
            d.attrib["ref"]: {
                i.attrib["ref"] for i in d.findall("c:dependency", namespace)
            }
            for d in tree.findall("c:dependencies/c:dependency", namespace)
        }
        == graph,
        "XML relationship mismatch",
    )
    (path / "inventory.json").write_text(
        json.dumps(rows, sort_keys=True, indent=2) + "\n"
    )
    print(
        target,
        len(rows),
        "components;",
        sum(len(v) for v in graph.values()),
        "edges;",
        sum(len(r.get("native", {})) for r in rows.values()),
        "native files",
    )


def verify_installer_notices(system, rows):
    expected = {
        value
        for row in rows.values()
        for info in row.get("native_notices", {}).values()
        for key, value in info.items()
        if key.endswith("notice_sha256") and value not in row["notices"].values()
    }
    installed = [
        hashlib.sha256(data).hexdigest()
        for data in setup.native_notices(system).values()
    ]
    require(
        sorted(expected) == sorted(installed),
        "Installer and native notice inventory differ",
    )


def bundle(system, wheels, out, *, managed=False, preview=False):
    """Construct a private installer from the same inventory and pinned artifacts."""
    target = ("macos" if system == "darwin" else system) + "-arm64"
    inventory = out / target / "inventory.json"
    rows = json.loads(inventory.read_bytes())
    verify_installer_notices(system, rows)
    name = f"mavris-{setup.VERSION}-{target}-experimental"
    if managed:
        name += "-managed"
    if preview:
        require(
            managed and system == "darwin" and setup.VERSION == "1.1.0.dev40+yara15opt",
            "Preview 1 is restricted to the managed Mac build",
        )
        name = "mavris-1.1.0.dev40-macos-arm64-managed-preview.1"
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        base = Path(tmp) / name
        base.mkdir(mode=0o700)

        def add(src, dest, checksum=None):
            path = base / dest
            require(
                src.is_file() and not src.is_symlink() and not path.exists(),
                "Invalid bundle input",
            )
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, path)
            if checksum:
                require(digest(path) == checksum, "Bundle integrity mismatch")

        for item in (
            "README.md",
            "docs/assets/mavris-logo.svg",
            "docs/assets/mavris-banner.svg",
            "docs/assets/mavris-podcast.svg",
            "docs/assets/mavris-decisions.svg",
            "docs/assets/mavris-tools.svg",
            "docs/assets/mavris-benchmark.svg",
            "docs/assets/mavris-platforms.svg",
            "docs/assets/mavris-formats.svg",
            "docs/assets/mavris-modes.svg",
            "docs/assets/mavris-workflow.svg",
            "SECURITY.md",
            "LICENSE",
            "NOTICE.md",
            "THIRD_PARTY_NOTICES.md",
            *setup.LOCKS[system][::2],
        ):
            add(out / item, item)
        for item in ("SBOM.cdx.json", "inventory.json"):
            add(out / target / item, item)
        for source in sorted((ROOT / "LICENSES").glob("*.txt")):
            # Only include individually reviewed notice files in the release evidence.
            if (out / "LICENSES" / source.name).is_file():
                add(out / "LICENSES" / source.name, "LICENSES/" + source.name)
        for value in sorted(
            {v for r in rows.values() for v in r.get("notices", {}).values()}
            | {
                v[key]
                for r in rows.values()
                for v in r.get("native_notices", {}).values()
                for key in v
                if key == "notice_sha256" or key.endswith("_notice_sha256")
            }
        ):
            item = "LICENSES/" + value + ".txt"
            add(out / item, item, value)
        add(out / setup.WHEEL, "wheels/" + setup.WHEEL, setup.DIGEST)
        for filename, checksum, url in setup.pins(setup.LOCKS[system]):
            if managed and url is not None:
                continue
            source = next(
                (d / filename for d in wheels if (d / filename).is_file()), None
            )
            require(source is not None, "Missing offline dependency")
            add(source, "wheels/" + filename, checksum)
        # A renamed or misplaced archive installer must never enter source mode.
        source = (out / "scripts/setup.py").read_text()
        flag = "MANAGED" if managed else "BUNDLE_ONLY"
        marker = f"\n{flag} = False  #"
        require(source.count(marker) == 1, "Missing or ambiguous archive build flag")
        script = "scripts/managed_setup.py" if managed else "scripts/offline_setup.py"
        installer = base / script
        installer.parent.mkdir(mode=0o700)
        installer.write_text(source.replace(marker, f"\n{flag} = True  #"))
        launcher = (out / "install.sh").read_text()
        require(
            launcher.count("scripts/setup.py") == 1, "Unexpected installer launcher"
        )
        (base / "install.sh").write_text(launcher.replace("scripts/setup.py", script))
        (base / "install.sh").chmod(0o700)
        (base / "TARGET").write_text(system + "-arm64\n")
        (base / "RELEASE_NOTES.md").write_text(
            f"# {name}\n\n"
            + (
                "Internet required for pinned dependency wheels from files.pythonhosted.org. "
                "The SBOM describes the installed environment, not just this archive.\n\n"
                if managed
                else ""
            )
            + (out / "REVIEW.txt").read_text()
            + "\nNeeds CPython 3.12 with venv and ensurepip. "
            + (
                "macOS 15+, sandbox-exec and ps."
                if system == "darwin"
                else "Linux glibc 2.28+, readable procfs, Landlock ABI 3+ and libseccomp.so.2 recognizing fchmodat2."
            )
            + " Verify archive SHA-256 against a trusted independent record before extraction. "
            "Use a clean disposable account. Keep the extracted directory unchanged. "
            "Run ./install.sh, then mavris --doctor. No model scan starts during setup. "
            "Use --upgrade or --repair for managed installations only. "
            "--uninstall retains audit history. Python is not bundled. "
            "See inventory.json for notice mappings and unresolved component reviews.\n"
        )
        files = sorted(p for p in base.rglob("*") if p.is_file())
        (base / "SHA256SUMS").write_text(
            "".join(f"{digest(p)}  {p.relative_to(base).as_posix()}\n" for p in files)
        )
        # Explicit regular files only: no workstation metadata, symlinks or ambient files.
        output = out / (name + ".tar.gz")
        with (
            output.open("xb") as dest,
            gzip.GzipFile(
                filename="", mode="wb", fileobj=dest, compresslevel=1, mtime=0
            ) as stream,
            tarfile.open(fileobj=stream, mode="w|") as archive,
        ):
            for path in [*files, base / "SHA256SUMS"]:
                info = tarfile.TarInfo(path.relative_to(base.parent).as_posix())
                info.size = path.stat().st_size
                info.mode = 0o700 if path == base / "install.sh" else 0o600
                with path.open("rb") as src:
                    archive.addfile(info, src)
        print(name, len(files), "manifest entries")


def generate(args, out):
    require(all(version(k) == v for k, v in TOOLS.items()), "Unexpected evidence tools")
    (out / "LICENSES").mkdir()
    dist = args.dist
    app_layout = {}
    app = wheel(
        dist / setup.WHEEL,
        setup.DIGEST,
        "https://github.com/RobLe3/mavris",
        out,
        layout=app_layout,
    )
    require(
        {k for k in app_layout if k.startswith("command/")}
        == {"command/mavris", "command/model-audit"},
        "Unexpected application commands",
    )
    sdist = dist / f"mavris-{setup.VERSION}.tar.gz"
    require(digest(sdist) == SDIST_HASH, "Unexpected sdist")
    with tarfile.open(sdist, "r:gz") as source:
        for relative in (
            "README.md",
            "docs/assets/mavris-decisions.svg",
            "docs/assets/mavris-tools.svg",
            "docs/assets/mavris-benchmark.svg",
            "docs/assets/mavris-platforms.svg",
            "docs/assets/mavris-formats.svg",
            "docs/assets/mavris-modes.svg",
            "docs/assets/mavris-workflow.svg",
            "docs/assets/mavris-banner.svg",
            "docs/assets/mavris-podcast.svg",
            "docs/assets/mavris-logo.svg",
        ):
            resource = source.extractfile(f"mavris-{setup.VERSION}/{relative}")
            require(
                resource and resource.read() == (ROOT / relative).read_bytes(),
                "Guide does not match pinned source",
            )
    assets = {}
    with zipfile.ZipFile(dist / setup.WHEEL) as archive:
        for name, (rev, url, lic) in ASSETS.items():
            checksum = digest(ROOT / "rules" / name)
            require(
                hashlib.sha256(archive.read("mavris/rules/" + name)).hexdigest()
                == checksum,
                "Rule drift",
            )
            assets[name] = dict(
                name=name,
                version=rev,
                source=url,
                sha256=checksum,
                declared=lic,
                requires=[],
                review=["see NOTICE.md; review pending"],
            )
    profiles = {**setup.LOCKS, "build": setup.BUILD}
    if args.review_x86:
        profiles.update(CANDIDATES)
    for system, profile in profiles.items():
        target = "darwin" if system == "build" else system.removeprefix("build-")
        allowed = target_tags(target)
        pinned = (ROOT / profile[0]).read_text().splitlines()
        rows = {}
        layout = {} if system.startswith("build") else app_layout.copy()
        for pin, (filename, checksum, url) in zip(
            pinned, setup.pins(profile), strict=True
        ):
            path = next(
                (
                    base / filename
                    for base in args.wheels
                    if (base / filename).is_file()
                ),
                None,
            )
            require(path is not None, "Missing wheel: " + filename)
            row = wheel(
                path, checksum, url, out, target=target, allowed=allowed, layout=layout
            )
            package, ver = pin.split()[0].split("==")
            require(
                (canonicalize_name(package), ver) == (row["name"], row["version"]),
                "Lock identity mismatch",
            )
            require(row["name"] not in rows, "Duplicate package")
            rows[row["name"]] = row
        print(
            system,
            "layout:",
            list(layout.values()).count("file"),
            "destinations;",
            list(layout.values()).count("command"),
            "commands",
        )
        if system.startswith("build"):
            check_closure(rows, target, ("build", "hatchling"))
        else:
            require(
                not (set(rows) & (set(assets) | {"mavris"})), "Reserved release name"
            )
            attach_source_notices(rows, app)
            attach_rust_reference(rows["modelaudit-picklescan"], target)
            check_closure(dict(rows, mavris=app, **assets), target, ("mavris",))
        if system in CANDIDATES:
            # Do not describe the application as installed on a candidate.
            export(rows, target, "candidate-" + system, out)
            continue
        if system != "build":
            asset = digest(ROOT / "LICENSES/GGUF-Radar-LICENSE-ASSETS.txt")
            require(
                asset in rows["gguf-radar"]["notices"].values()
                and asset in app["notices"].values(),
                "Asset attribution mismatch",
            )
        if system == "build":
            require(
                edges(rows, "darwin")
                == edges(rows, "linux")
                == edges(rows, "linux-x86_64"),
                "Build targets differ",
            )
            export(rows, "darwin", "build", out)
        else:
            rows.update(mavris=app, **assets)
            export(
                rows,
                system,
                ("macos" if system == "darwin" else system) + "-arm64",
                out,
            )
    for artifact in (sdist, dist / setup.WHEEL):
        shutil.copyfile(artifact, out / artifact.name)
    (out / "REVIEW.txt").write_text(
        "PRIVATE EXPERIMENTAL EVIDENCE ONLY. UNSIGNED. Redistribution blocked pending rights, vulnerability review and qualification.\n"
    )
    for name in (
        "install.sh",
        "scripts/setup.py",
        "scripts/release_evidence.py",
        "README.md",
        "docs/assets/mavris-logo.svg",
        "docs/assets/mavris-banner.svg",
        "docs/assets/mavris-podcast.svg",
        "docs/assets/mavris-decisions.svg",
        "docs/assets/mavris-tools.svg",
        "docs/assets/mavris-benchmark.svg",
        "docs/assets/mavris-platforms.svg",
        "docs/assets/mavris-formats.svg",
        "docs/assets/mavris-modes.svg",
        "docs/assets/mavris-workflow.svg",
        "SECURITY.md",
        "LICENSE",
        "NOTICE.md",
        "THIRD_PARTY_NOTICES.md",
        "LICENSES/GGUF-Radar-LICENSE-ASSETS.txt",
        "LICENSES/Promptfoo-MIT.txt",
        "LICENSES/YARA-COPYING.txt",
        "LICENSES/packageurl-python-MIT.txt",
        "scripts/advisories.py",
        "scripts/crypto_markers.py",
        *(p for profile in profiles.values() for p in profile[::2]),
    ):
        dst = out / name
        dst.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(ROOT / name, dst)
        check_notice_copy(name, dst, app["notices"])
    require(
        digest(out / setup.WHEEL) == setup.DIGEST
        and digest(out / sdist.name) == SDIST_HASH,
        "Distribution changed while collecting evidence",
    )
    if args.offline_bundles:
        for system in setup.LOCKS:
            bundle(system, args.wheels, out)
    files = {
        p.relative_to(out).as_posix(): digest(p) for p in out.rglob("*") if p.is_file()
    }
    (out / "SHA256SUMS").write_text(
        "".join(f"{h}  {n}\n" for n, h in sorted(files.items()))
    )


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--offline-bundles",
        action="store_true",
        help="Include private experimental offline installers; not for redistribution",
    )
    parser.add_argument(
        "--review-x86",
        action="store_true",
        help="Include dependency-only evidence for unqualified x86-64 targets; no x86 installers",
    )
    parser.add_argument("dist", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("wheels", type=Path, nargs="+")
    args = parser.parse_args()
    require(not os.path.lexists(args.output), "Select a new evidence directory")
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        staged = Path(tmp) / "candidate"
        staged.mkdir()
        generate(args, staged)
        staged.rename(args.output)
