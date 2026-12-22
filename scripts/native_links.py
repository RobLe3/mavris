"""Private packaging review: read imports and archive headers without loading binaries."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import setup
from crypto_markers import NATIVE
from release_evidence import CANDIDATES

PROFILES = {
    "macos-arm64": (setup.LOCKS["darwin"], "Mach-O arm64", "aarch64"),
    "linux-arm64": (setup.LOCKS["linux"], "elf64-littleaarch64", "aarch64"),
    "linux-x86_64": (CANDIDATES["linux-x86_64"], "elf64-x86-64", "x86_64"),
    "windows-x86_64": (CANDIDATES["windows-x86_64"], "COFF-x86-64", "x86_64"),
}


def imports(data, fmt, arch):
    # Reject unexpected output, including a partial slice of a universal binary.
    lines = data.decode("ascii").strip().splitlines()
    setup.require(
        lines[:4]
        == ["File: <stdin>", "Format: " + fmt, "Arch: " + arch, "AddressSize: 64bit"],
        "Unexpected native format or architecture",
    )
    lines = lines[4:]
    if fmt.startswith("elf") and lines and lines[0].startswith("LoadName: "):
        lines = lines[1:]
    setup.require(
        lines[:1] == ["NeededLibraries ["] and lines[-1:] == ["]"],
        "Missing import table",
    )
    names = []
    for line in lines[1:-1]:
        setup.require(re.fullmatch(r"  [@a-zA-Z0-9_./+:-]+", line), "Malformed import")
        names.append(line[2:])
    return names


def mac_requirements(data, *, cpu="arm64"):
    setup.require(cpu in ("arm64", "x86_64"), "Unsupported Mach-O CPU")
    # llvm-readobj also lists LC_ID_DYLIB (the library itself) on Mach-O.
    blocks = re.split(r"(?m)^Load command (\d+)\n", data.decode("ascii"))
    header = re.findall(
        rf"(?m)^MH_MAGIC_64\s+{cpu.upper()}\s+\S+\s+\S+\s+(?:BUNDLE|DYLIB)\s+(\d+)\s",
        blocks[0],
    )
    setup.require(
        len(header) == 1
        and 0 < int(header[0]) <= 4096
        and blocks[1::2] == [str(i) for i in range(int(header[0]))],
        "Incomplete Mach-O commands",
    )
    names = []
    minimum = None
    for block in blocks[2::2]:
        cmd = re.findall(r"(?m)^\s*cmd (LC_\w+)$", block)
        setup.require(len(cmd) == 1, "Ambiguous load command")
        if cmd[0].startswith(("LC_BUILD_VERSION", "LC_VERSION_MIN_")):
            setup.require(
                cmd[0] == "LC_BUILD_VERSION"
                and minimum is None
                and re.findall(r"(?m)^[ \t]*platform\b(.*)$", block) == [" macos"],
                "Unexpected or ambiguous Mach-O platform",
            )
            values = re.findall(r"(?m)^[ \t]*minos\b(.*)$", block)
            setup.require(
                len(values) == 1
                and re.fullmatch(
                    r" [1-9][0-9]{0,2}\.[0-9]{1,3}(?:\.[0-9]{1,3})?", values[0]
                ),
                "Invalid Mach-O deployment target",
            )
            minimum = values[0].strip()
        if cmd[0].endswith("_DYLIB") and cmd[0] != "LC_ID_DYLIB":
            name = re.findall(
                r"(?m)^\s*name ([@a-zA-Z0-9_./+:-]+) \(offset \d+\)$", block
            )
            setup.require(len(name) == 1, "Missing library name")
            names.extend(name)
    setup.require(minimum is not None, "Missing Mach-O deployment target")
    version = tuple(map(int, minimum.split(".")))
    return dict(
        imports=names, minimum_macos=minimum, above_macos_15=version > (15, 0, 0)
    )


# Exact external install names in the reviewed ARM64 wheels. A new name
# requires review even if it is under a familiar system directory.
MAC_EXTERNAL = {
    "/usr/lib/" + name
    for name in (
        "libSystem.B.dylib",
        "libc++.1.dylib",
        "libiconv.2.dylib",
        "libobjc.A.dylib",
        "libffi.dylib",
    )
} | {
    f"/System/Library/Frameworks/{name}.framework/Versions/{version}/{name}"
    for name, version in (
        ("Accelerate", "A"),
        ("CoreFoundation", "A"),
        ("Foundation", "C"),
        ("Metal", "A"),
        ("SystemConfiguration", "A"),
        ("Security", "A"),
        ("IOKit", "A"),
        ("OpenDirectory", "A"),
    )
}


# llvm-nm abbreviates Mach-O install names. Bind only the reviewed labels;
# don't guess where a dotted name or version suffix ends.
MAC_LABELS = {
    "@loader_path/../.dylibs/libgfortran.5.dylib": "libgfortran",
    "@loader_path/libquadmath.0.dylib": "libquadmath",
    "@loader_path/libgcc_s.1.1.dylib": "libgcc_s",
    "@loader_path/.dylibs/libcrc32c.1.1.0.dylib": "libcrc32c.1",
    "@loader_path/yara_python.dylibs/libcrypto.3.dylib": "libcrypto",
    "/usr/lib/libSystem.B.dylib": "libSystem",
    "/System/Library/Frameworks/Accelerate.framework/Versions/A/Accelerate": "Accelerate",
}


def mac_symbols(data, deps):
    labels = {MAC_LABELS.get(dep): dep for dep in deps}
    setup.require(
        None not in labels and len(labels) == len(deps),
        "Unknown or ambiguous Mac provider",
    )
    required = {dep: set() for dep in deps if dep not in MAC_EXTERNAL}
    seen = set()
    for line in data.decode("ascii").splitlines():
        match = re.fullmatch(
            r" +\(undefined\) external (\S+) \((?:from ([\w.]+)|dynamically looked up)\)",
            line,
        )
        setup.require(match and match[1] not in seen, "Unexpected Mac undefined symbol")
        symbol, label = match.groups()
        seen.add(symbol)
        if label is None:
            setup.require(
                symbol.startswith(("_Py", "__Py")), "Unexpected dynamic lookup"
            )
            continue
        setup.require(label in labels, "Unexpected Mac symbol provider")
        dep = labels[label]
        if dep in required:
            required[dep].add(symbol)
    setup.require(
        required and all(required.values()), "Missing private symbol requirements"
    )
    return required


def mac_exports(data):
    lines = data.decode("ascii").splitlines()
    setup.require(
        len(lines) > 3
        and lines[0] in ("-:", "<stdin>:")
        and lines[1:3] == ["", "Exports trie:"],
        "Missing Mac export trie",
    )
    exports = set()
    for line in lines[3:]:
        match = re.fullmatch(r"0x[0-9A-Fa-f]+ +([^\s\[\]]+)(?: \[weak_def\])?", line)
        setup.require(match and match[1] not in exports, "Unexpected Mac export")
        exports.add(match[1])
    return exports


def match_mac_symbols(rows):
    by_name = {r["member"]: r for r in rows}
    for row in rows:
        edges = row.get("companions", {})
        needs = row.get("required_symbols", {})
        setup.require(edges.keys() == needs.keys(), "Incomplete Mac symbol evidence")
        for dep, edge in edges.items():
            exports = by_name[edge["member"]].get("exports", set())
            setup.require(
                needs[dep] and needs[dep] <= exports, "Missing Mac companion symbol"
            )


def bind_macos(rows):
    """Match direct loader-relative names to pinned bytes, never the host."""
    members = {}
    for row in rows:
        path = row["member"]
        setup.require(
            re.fullmatch(r"[a-zA-Z0-9_./+-]+", path)
            and not {"", ".", ".."}.intersection(path.split("/"))
            and path.casefold() not in members,
            "Ambiguous ARM64 native member",
        )
        members[path.casefold()] = row

    for row in rows:
        if "imports" not in row:
            continue
        bindings = {}
        for dep in row["imports"]:
            if dep in MAC_EXTERNAL:
                continue
            setup.require(dep.startswith("@loader_path/"), "Unreviewed Mac import")
            parts = row["member"].split("/")[:-1]
            descending = False
            for part in dep.split("/")[1:]:
                if part == "..":
                    setup.require(
                        parts and not descending, "Unsupported Mac parent path"
                    )
                    parts.pop()
                else:
                    setup.require(part not in ("", "."), "Malformed Mac import")
                    descending = True
                    parts.append(part)
            path = "/".join(parts)
            target = members.get(path.casefold())
            setup.require(
                target
                and target is not row
                and target["member"] == path
                and path.endswith(".dylib")
                and target["status"] == "DIRECT_IMPORTS"
                and target["wheel"] == row["wheel"]
                and target["wheel_sha256"] == row["wheel_sha256"]
                and dep not in bindings,
                "Unverified Mac companion library",
            )
            bindings[dep] = dict(member=path, sha256=target["sha256"])
        row["companions"] = bindings

    # An unreferenced library (including a detached cycle) needs separate review.
    pending = [r for r in rows if r["member"].endswith(".so")]
    visited = set()
    while pending:
        row = pending.pop()
        if row["member"] in visited:
            continue
        visited.add(row["member"])
        for edge in row.get("companions", {}).values():
            pending.append(members[edge["member"].casefold()])
    setup.require(
        all(r["member"] in visited for r in rows if r["member"].endswith(".dylib")),
        "Mac library not linked from an extension",
    )


# External names observed in the pinned Windows CPython 3.12 profile.
# These are obligations for native qualification, not evidence of availability.
WINDOWS_EXTERNAL = frozenset(
    """
advapi32.dll api-ms-win-core-synch-l1-2-0.dll bcrypt.dll bcryptprimitives.dll
combase.dll crypt32.dll dbghelp.dll iphlpapi.dll kernel32.dll msvcrt.dll
ntdll.dll oleaut32.dll pdh.dll powrprof.dll psapi.dll python3.dll python312.dll
shell32.dll user32.dll vcruntime140.dll vcruntime140_1.dll ws2_32.dll
""".split()
) | frozenset(
    f"api-ms-win-crt-{part}-l1-1-0.dll"
    for part in "conio convert environment filesystem heap locale math private runtime stdio string time utility".split()
)


def windows_requirements(data, deps, wheel, member):
    """Review PE declarations only. Do not resolve DLLs against the review host."""
    text = data.decode("ascii").lstrip()
    setup.require(
        text.startswith(
            "File: <stdin>\nFormat: COFF-x86-64\nArch: x86_64\nAddressSize: 64bit\nImageFileHeader {\n"
        ),
        "Wrong PE target",
    )
    for key, value in (
        ("Machine", "IMAGE_FILE_MACHINE_AMD64 (0x8664)"),
        ("DelayImportDescriptorRVA", "0x0"),
        ("DelayImportDescriptorSize", "0x0"),
        ("BoundImportRVA", "0x0"),
        ("BoundImportSize", "0x0"),
    ):
        setup.require(
            re.findall(r"(?m)^[ \t]+" + key + ": (.*)$", text) == [value],
            "Unexpected PE architecture, bound or delayed imports",
        )
    names = re.findall(r"(?m)^Import \{\n  Name: ([A-Za-z0-9._+-]+)$", text)
    setup.require(
        names
        and sorted(names) == sorted(deps)
        and text.count("\nImport {") == len(names)
        and "DelayImport {" not in text,
        "PE import disagreement",
    )
    python = [n.lower() for n in names if n.lower().startswith("python")]
    if member.lower().endswith(".pyd"):
        expected = "python3.dll" if "-abi3-" in wheel else "python312.dll"
        setup.require(python == [expected], "Unexpected Python DLL")
    else:
        setup.require(
            member.lower().endswith(".dll") and not python,
            "Unexpected Windows companion",
        )
    symbols = {}
    for name, block in zip(names, text.split("\nImport {")[1:], strict=True):
        if name.lower() in WINDOWS_EXTERNAL:
            continue
        required = re.findall(r"(?m)^  Symbol: (\S+) \(\d+\)$", block)
        setup.require(
            required
            and len(required) == block.count("  Symbol:")
            and name.lower() not in symbols,
            "Unsupported or ambiguous companion imports",
        )
        symbols[name.lower()] = required
    return dict(
        required_symbols=symbols,
        python_dll=python[0] if python else None,
        delay_imports=False,
        bound_imports=False,
    )


def windows_exports(data):
    text = data.decode("ascii").lstrip()
    names = re.findall(r"(?m)^  Name: (\S+)$", text)
    setup.require(
        text.startswith(
            "File: <stdin>\nFormat: COFF-x86-64\nArch: x86_64\nAddressSize: 64bit\n"
        )
        and names
        and len(names) == len(set(names)) == text.count("\nExport {"),
        "Incomplete companion exports",
    )
    return set(names)


def bind_windows(rows):
    """Match DLLs within the importing wheel, not just anywhere in the lock."""
    bundled = {}
    seen = {}
    for row in rows:
        name = Path(row["member"]).name.lower()
        if not name.endswith(".dll"):
            continue
        key = (row["wheel"], name)
        setup.require(
            name not in WINDOWS_EXTERNAL
            and key not in bundled
            and seen.setdefault(name, row["sha256"]) == row["sha256"],
            "Ambiguous Windows DLL",
        )
        bundled[key] = row
    for row in rows:
        if row["status"] != "DIRECT_IMPORTS":
            continue
        local = {}
        external = []
        for dep in row["imports"]:
            name = dep.lower()
            if name in WINDOWS_EXTERNAL:
                external.append(name)
            else:
                target = bundled.get((row["wheel"], name))
                setup.require(
                    target and target["status"] == "DIRECT_IMPORTS",
                    "Missing or unverified companion DLL",
                )
                needed = row["required_symbols"].get(name)
                setup.require(
                    needed and set(needed) <= target.get("exports", set()),
                    "Missing companion exports",
                )
                local[name] = target["sha256"]
        row.update(companion_digests=local, external_names=sorted(external))


def archive_headers(listing, headers, fmt, arch):
    """Reconcile archive order, including repeated Windows import names."""
    names = listing.decode("ascii").splitlines()
    blocks = headers.decode("ascii").strip().split("\n\n")
    setup.require(0 < len(names) == len(blocks) <= 4096, "Archive entry count mismatch")
    members = []
    for name, block in zip(names, blocks, strict=True):
        setup.require(
            re.fullmatch(r"[a-zA-Z0-9_./\\+-]{1,512}", name),
            "Unexpected archive member",
        )
        lines = block.splitlines()
        if fmt == "COFF-x86-64" and lines[:2] == [
            "File: " + name,
            "Format: COFF-import-file-x86-64",
        ]:
            setup.require(
                len(lines) == 7
                and lines[2:4] == ["Type: code", "Name type: name"]
                and re.fullmatch(r"Export name: [A-Za-z_]\w{0,255}", lines[4]),
                "Unexpected short import record",
            )
            symbol = lines[4].split(": ")[1]
            setup.require(
                lines[5:] == ["Symbol: __imp_" + symbol, "Symbol: " + symbol],
                "Unexpected short import symbols",
            )
            members.append(
                dict(name=name, format="COFF-import-file-x86-64", symbol=symbol)
            )
        else:
            expected = [
                f"File: <stdin>({name})",
                "Format: " + fmt,
                "Arch: " + arch,
                "AddressSize: 64bit",
            ]
            if fmt.startswith("elf"):
                expected.append("LoadName: <Not found>")
            setup.require(lines == expected, "Missing or unexpected archive object")
            members.append(dict(name=name, format=fmt))
    return members


def check_exports(data, members, filename):
    """Require a one-to-one pairing with the adjacent extension's named exports."""
    header = "File: <stdin>\nFormat: COFF-x86-64\nArch: x86_64\nAddressSize: 64bit\n"
    text = data.decode("ascii").lstrip()
    setup.require(text.startswith(header), "Wrong export target")
    pattern = re.compile(
        r"Export \{\n  Ordinal: \d+\n  Name: ([A-Za-z_]\w{0,255})\n  RVA: 0x[0-9A-Fa-f]+\n\}\n"
    )
    body = text[len(header) :]
    exports = pattern.findall(body)
    symbols = [m["symbol"] for m in members if "symbol" in m]
    setup.require(
        exports
        and not pattern.sub("", body)
        and len(exports) == len(set(exports))
        and all(m["name"] == filename for m in members)
        and sorted(exports) == sorted(symbols),
        "Mismatched COFF exports",
    )
    return len(symbols)


# Declared system dependencies in the two reviewed glibc profiles. These
# names are not proof that any host supplies an appropriate library.
ELF_EXTERNAL = frozenset(
    "libc.so.6 libdl.so.2 libgcc_s.so.1 libm.so.6 libpthread.so.0 "
    "librt.so.1 libstdc++.so.6 libz.so.1".split()
)


def elf_search(data, deps):
    """Read the reviewed LLVM dynamic table format, not host loader state."""
    header, sep, body = data.decode("ascii").partition("DynamicSection [ (")
    count, _, body = body.partition(" entries)\n")
    lines = body.splitlines()
    setup.require(
        sep
        and header.startswith("\nFile: <stdin>\nFormat: elf64-")
        and re.fullmatch(r"[0-9]{1,4}", count)
        and len(lines) == int(count) + 2
        and lines[-1] == "]"
        and lines[0].split() == ["Tag", "Type", "Name/Value"],
        "Incomplete ELF dynamic section",
    )
    needed = []
    fields = {}
    for line in lines[1:-1]:
        parts = line.split(maxsplit=2)
        setup.require(len(parts) == 3, "Missing ELF dynamic value")
        _, key, value = parts
        setup.require(key != "RUNPATH", "Unreviewed ELF RUNPATH")
        if key == "NEEDED":
            match = re.fullmatch(r"Shared library: \[([a-zA-Z0-9._+-]+)\]", value)
            setup.require(match, "Unexpected ELF import")
            needed.append(match[1])
        elif key in ("RPATH", "SONAME"):
            match = re.fullmatch(r"Library " + key.lower() + r": \[([^\]]+)\]", value)
            setup.require(match and key not in fields, "Ambiguous ELF search entries")
            fields[key] = match[1]
    setup.require(sorted(needed) == sorted(deps), "ELF import mismatch")
    return fields


def bind_linux(rows, arch):
    """Require a single explicit same-wheel $ORIGIN route for each private import."""
    loader = {"aarch64": "ld-linux-aarch64.so.1", "x86_64": "ld-linux-x86-64.so.2"}[
        arch
    ]
    external = ELF_EXTERNAL | {loader}
    members = {}
    sonames = set()
    for row in rows:
        path = row["member"]
        setup.require(
            path not in members
            and all(
                re.fullmatch(r"[a-zA-Z0-9_+-][a-zA-Z0-9_+.-]*", p)
                for p in path.split("/")
            ),
            "Ambiguous ELF member",
        )
        members[path] = row
        if ".libs/" in path:
            setup.require(
                row["status"] == "DIRECT_IMPORTS"
                and path.count("/") == 1
                and row["dynamic"].get("SONAME") == Path(path).name
                and Path(path).name not in sonames
                and Path(path).name not in external,
                "Unexpected ELF companion identity",
            )
            sonames.add(Path(path).name)

    pending = []
    for path, row in members.items():
        if "imports" not in row:
            continue
        if ".libs/" not in path:
            setup.require("SONAME" not in row["dynamic"], "Unexpected extension SONAME")
            pending.append(path)
        bindings = {}
        for dep in row["imports"]:
            if dep in external:
                continue
            folder = row["wheel"].split("-")[0] + ".libs"
            target = members.get(folder + "/" + dep)
            expected = (
                "$ORIGIN"
                if path.startswith(folder + "/")
                else ("$ORIGIN/" + "../" * path.count("/") + folder)
            )
            setup.require(
                target
                and target is not row
                and dep not in bindings
                and target["wheel"] == row["wheel"]
                and target["wheel_sha256"] == row["wheel_sha256"]
                and row["dynamic"].get("RPATH") == expected,
                "Unverified Linux companion library",
            )
            bindings[dep] = dict(member=target["member"], sha256=target["sha256"])
        setup.require(
            bindings or "RPATH" not in row["dynamic"], "Unused ELF search path"
        )
        row["companions"] = bindings
    seen = set()
    while pending:
        path = pending.pop()
        if path not in seen:
            seen.add(path)
            pending.extend(
                edge["member"] for edge in members[path]["companions"].values()
            )
    setup.require(
        all(k in seen for k in members if ".libs/" in k),
        "Linux library not linked from an extension",
    )


def elf_requirements(data, deps, fmt, arch):
    """Read the LLVM text table. LLVM 23 emits invalid JSON for some definitions."""
    text = data.decode("ascii").strip()
    setup.require(
        text.startswith(
            f"File: <stdin>\nFormat: {fmt}\nArch: {arch}\nAddressSize: 64bit\n"
        )
        and text.count("\nVersionRequirements [\n") == 1,
        "Missing ELF version table",
    )
    lines = iter(text.split("\nVersionRequirements [\n")[1].splitlines())

    def field(pattern):
        line = next(lines, None)
        match = re.fullmatch(pattern, line or "")
        setup.require(match is not None, "Unexpected version record")
        return match[1] if match.lastindex else None

    needs = {}
    glibc = []
    weak = {}
    while field(r"(  Dependency \{|\])") != "]":
        field("    Version: 1")
        count = int(field(r"    Count: ([0-9]{1,5})"))
        name = field(r"    FileName: ([@a-zA-Z0-9_./+:-]+)")
        setup.require(
            name in deps and name not in needs and count > 0,
            "Invalid version dependency",
        )
        field(r"    Entries \[")
        needs[name] = []
        for _ in range(count):
            field(r"      Entry \{")
            field(r"        Hash: [0-9]+")
            flag = field(r"        Flags \[ \(0x([02])\)")
            if flag == "2":
                field(r"          Weak \(0x2\)")
            field(r"        \]")
            field(r"        Index: [0-9]+")
            version = field(r"        Name: ([a-zA-Z0-9_.+-]{1,128})")
            field(r"      \}")
            setup.require(version not in needs[name], "Duplicate version")
            needs[name].append(version)
            if flag == "2":
                weak.setdefault(name, []).append(version)
            if version.startswith("GLIBC_"):
                setup.require(
                    re.fullmatch(r"GLIBC_[0-9]+(?:\.[0-9]+){1,2}", version),
                    "Unknown glibc requirement",
                )
                glibc.append(tuple(map(int, version[6:].split("."))))
        field(r"    \]")
        field(r"  \}")
    setup.require(next(lines, None) is None, "Trailing version data")
    highest = max(glibc, default=None)
    return dict(
        version_needs=needs,
        weak_version_needs=weak,
        highest_glibc=".".join(map(str, highest)) if highest else None,
        above_glibc_2_28=bool(highest and highest > (2, 28, 0)),
    )


def elf_versioned_symbols(data):
    """Only the explicit versioned imports and default exports in these wheels."""
    lines = data.decode("ascii").strip().splitlines()
    header = (
        re.fullmatch(
            r"Symbol table '\.dynsym' contains ([1-9][0-9]{0,5}) entries:", lines[0]
        )
        if lines
        else None
    )
    setup.require(
        header
        and len(lines) == int(header[1]) + 2
        and lines[1].split() == "Num: Value Size Type Bind Vis Ndx Name".split(),
        "Incomplete ELF dynamic symbols",
    )
    needs, provides = set(), set()
    for index, line in enumerate(lines[2:]):
        fields = line.split()
        setup.require(
            len(fields) == (8 if index else 7) and fields[0] == f"{index}:",
            "Unexpected ELF symbol record",
        )
        if not index:
            setup.require(
                fields[3:] == ["NOTYPE", "LOCAL", "DEFAULT", "UND"],
                "Missing ELF null symbol",
            )
            continue
        if "@" not in fields[7]:
            continue
        kind, binding, visibility, section, name = fields[3:]
        match = re.fullmatch(r"([a-zA-Z0-9_.$]+)(@@?)([a-zA-Z0-9_.+-]+)", name)
        imported = section == "UND"
        setup.require(
            match
            and match[2] == ("@" if imported else "@@")
            and visibility == "DEFAULT"
            and kind in ("FUNC", "OBJECT")
            and (binding == "GLOBAL" or (imported and binding == "WEAK"))
            and (imported or section == "ABS" or section.isdecimal()),
            "Unexpected versioned ELF symbol",
        )
        if section == "ABS":
            continue  # Version definition labels are not addressable objects.
        item = (match[3], match[1], kind)
        target = needs if imported else provides
        setup.require(item not in target, "Duplicate versioned ELF symbol")
        target.add(item)
    return needs, provides


def match_linux_versions(rows):
    """Require the named same-wheel provider, not an export elsewhere in the set."""
    members = {row["member"]: row for row in rows}
    for row in rows:
        versions = row.get("version_needs", {})
        for dep, edge in row.get("companions", {}).items():
            if dep not in versions:
                continue  # No provider attribution for unversioned references.
            labels = set(versions[dep])
            setup.require(
                labels
                and all(labels.isdisjoint(v) for k, v in versions.items() if k != dep),
                "Ambiguous private ELF version",
            )
            needs = {s for s in row.get("_needs", ()) if s[0] in labels}
            exports = members[edge["member"]].get("_provides", set())
            setup.require(
                {s[0] for s in needs} == labels and needs <= exports,
                "Missing versioned ELF companion symbol",
            )
            edge["versioned_symbols"] = len(needs)


def invoke(tool, args, data, limit=1 << 20):
    result = subprocess.run(
        [tool, *args], input=data, capture_output=True, env={"LC_ALL": "C"}, timeout=15
    )
    setup.require(
        not result.returncode and not result.stderr and len(result.stdout) <= limit,
        "LLVM inspection failed",
    )
    return result.stdout


def inspect(tool, wheels, target):
    profile, fmt, arch = PROFILES[target]
    rows = []
    for name, checksum, _ in setup.pins(profile):
        path = next((base / name for base in wheels if (base / name).is_file()), None)
        setup.require(path and not path.is_symlink(), "Missing pinned wheel")
        with path.open("rb") as file:
            setup.require(
                hashlib.file_digest(file, "sha256").hexdigest() == checksum,
                "Wheel digest mismatch",
            )
            file.seek(0)
            with zipfile.ZipFile(file) as z:
                setup.require(
                    sum(i.file_size for i in z.infolist()) <= 512 << 20
                    and len(set(z.namelist())) == len(z.namelist()),
                    "Oversized or ambiguous wheel",
                )
                for i in z.infolist():
                    if not NATIVE.search(i.filename):
                        continue
                    setup.require(i.file_size <= 128 << 20, "Oversized native member")
                    data = z.read(i)
                    setup.require(
                        not data.startswith(b"!<thin>\n"), "Thin archive refused"
                    )
                    row = dict(
                        wheel=name,
                        wheel_sha256=checksum,
                        member=i.filename,
                        sha256=hashlib.sha256(data).hexdigest(),
                    )
                    if i.filename.lower().endswith((".a", ".lib")):
                        # Never let LLVM resolve a thin archive's external files.
                        setup.require(
                            data.startswith(b"!<arch>\n"), "Not a regular archive"
                        )
                        try:
                            members = archive_headers(
                                invoke(
                                    tool.with_name("llvm-ar"), ["t", "/dev/stdin"], data
                                ),
                                invoke(tool, ["-"], data),
                                fmt,
                                arch,
                            )
                            if any("symbol" in m for m in members):
                                sibling = i.filename.removesuffix(".lib") + ".pyd"
                                setup.require(
                                    sibling in z.namelist()
                                    and z.getinfo(sibling).file_size <= 128 << 20,
                                    "Missing or oversized extension",
                                )
                                library = z.read(sibling)
                                setup.require(
                                    library.startswith(b"MZ"), "Not a PE extension"
                                )
                                row["paired_exports"] = check_exports(
                                    invoke(tool, ["--coff-exports", "-"], library),
                                    members,
                                    Path(sibling).name,
                                )
                                del library
                        except (RuntimeError, UnicodeError, subprocess.TimeoutExpired):
                            row.update(status="UNRESOLVED")
                        else:
                            row.update(status="ARCHIVE_HEADERS", members=members)
                    else:
                        try:
                            if target == "macos-arm64":
                                requirements = mac_requirements(
                                    invoke(
                                        tool.with_name("llvm-objdump"),
                                        [
                                            "--macho",
                                            "--arch=arm64",
                                            "--private-headers",
                                            "-",
                                        ],
                                        data,
                                    )
                                )
                                deps = requirements.pop("imports")
                                row.update(requirements)
                                if any(d not in MAC_EXTERNAL for d in deps):
                                    row["required_symbols"] = mac_symbols(
                                        invoke(
                                            tool.with_name("llvm-nm"),
                                            ["--arch=arm64", "-m", "-u", "-"],
                                            data,
                                        ),
                                        deps,
                                    )
                                if i.filename.endswith(".dylib"):
                                    row["exports"] = mac_exports(
                                        invoke(
                                            tool.with_name("llvm-objdump"),
                                            [
                                                "--macho",
                                                "--arch=arm64",
                                                "--exports-trie",
                                                "-",
                                            ],
                                            data,
                                        )
                                    )
                            else:
                                deps = imports(
                                    invoke(tool, ["--needed-libs", "-"], data),
                                    fmt,
                                    arch,
                                )
                            if target == "windows-x86_64":
                                row.update(
                                    windows_requirements(
                                        invoke(
                                            tool,
                                            ["--file-headers", "--coff-imports", "-"],
                                            data,
                                            16 << 20,
                                        ),
                                        deps,
                                        name,
                                        i.filename,
                                    )
                                )
                                if i.filename.lower().endswith(".dll"):
                                    row["exports"] = windows_exports(
                                        invoke(
                                            tool,
                                            ["--coff-exports", "-"],
                                            data,
                                            16 << 20,
                                        )
                                    )
                            if fmt.startswith("elf"):
                                row["dynamic"] = elf_search(
                                    invoke(tool, ["--dynamic-table", "-"], data), deps
                                )
                                row.update(
                                    elf_requirements(
                                        invoke(
                                            tool,
                                            ["--version-info", "-"],
                                            data,
                                            16 << 20,
                                        ),
                                        deps,
                                        fmt,
                                        arch,
                                    )
                                )
                                if ".libs/" in i.filename or any(
                                    dep not in ELF_EXTERNAL
                                    and not dep.startswith("ld-linux-")
                                    for dep in row["version_needs"]
                                ):
                                    row["_needs"], row["_provides"] = (
                                        elf_versioned_symbols(
                                            invoke(
                                                tool,
                                                [
                                                    "--dyn-symbols",
                                                    "--elf-output-style=GNU",
                                                    "-",
                                                ],
                                                data,
                                                8 << 20,
                                            )
                                        )
                                    )
                        except (RuntimeError, UnicodeError, subprocess.TimeoutExpired):
                            row.update(status="UNRESOLVED")
                        else:
                            row.update(status="DIRECT_IMPORTS", imports=deps)
                    rows.append(row)
                    del data
    if target in PROFILES:
        try:
            if target == "macos-arm64":
                bind_macos(rows)
                match_mac_symbols(rows)
            elif fmt.startswith("elf"):
                bind_linux(rows, arch)
                match_linux_versions(rows)
            else:
                bind_windows(rows)
        except RuntimeError as err:
            for row in rows:
                if "imports" in row:
                    row.pop("companions", None)
                    row.update(status="UNRESOLVED", binding_error=str(err))
    for row in rows:
        row.pop("_needs", None)
        row.pop("_provides", None)
    if target in ("windows-x86_64", "macos-arm64"):
        for row in rows:
            if "exports" in row:
                row["export_count"] = len(row.pop("exports"))
            if "required_symbols" in row:
                row["companion_symbol_counts"] = {
                    k: len(v) for k, v in row.pop("required_symbols").items()
                }
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-readobj", required=True, type=Path)
    parser.add_argument("wheels", type=Path, nargs="+")
    args = parser.parse_args()
    tool = args.llvm_readobj
    setup.require(
        tool.is_absolute() and tool.name == "llvm-readobj" and tool.is_file(),
        "Supply a trusted absolute LLVM tool path",
    )
    version = invoke(tool, ["--version"], b"").decode("ascii").splitlines()[0]
    objdump = tool.with_name("llvm-objdump")
    ar = tool.with_name("llvm-ar")
    nm = tool.with_name("llvm-nm")
    setup.require(
        version in invoke(nm, ["--version"], b"").decode("ascii").splitlines(),
        "LLVM symbol tool must match",
    )
    setup.require(
        version in invoke(ar, ["--version"], b"").decode("ascii").splitlines(),
        "LLVM archive tool must match",
    )
    setup.require(
        invoke(objdump, ["--version"], b"").decode("ascii").splitlines()[0] == version,
        "LLVM tools must match",
    )
    results = {target: inspect(tool, args.wheels, target) for target in PROFILES}
    print(
        json.dumps(
            dict(
                tool=version,
                tool_sha256=setup.digest(tool),
                objdump_sha256=setup.digest(objdump),
                ar_sha256=setup.digest(ar),
                nm_sha256=setup.digest(nm),
                targets=results,
            ),
            indent=2,
        )
    )
    if any(
        row["status"] == "UNRESOLVED"
        or row.get("above_glibc_2_28")
        or row.get("above_macos_15")
        for rows in results.values()
        for row in rows
    ):
        sys.exit(30)
