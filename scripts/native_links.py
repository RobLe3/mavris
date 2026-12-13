"""Private packaging review: read direct imports, never load wheel binaries."""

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


def mac_imports(data):
    # llvm-readobj also lists LC_ID_DYLIB (the library itself) on Mach-O.
    blocks = re.split(r"(?m)^Load command (\d+)\n", data.decode("ascii"))
    header = re.findall(
        r"(?m)^MH_MAGIC_64\s+ARM64\s+\S+\s+\S+\s+(?:BUNDLE|DYLIB)\s+(\d+)\s", blocks[0]
    )
    setup.require(
        len(header) == 1
        and 0 < int(header[0]) <= 4096
        and blocks[1::2] == [str(i) for i in range(int(header[0]))],
        "Incomplete ARM64 commands",
    )
    names = []
    for block in blocks[2::2]:
        cmd = re.findall(r"(?m)^\s*cmd (LC_\w+)$", block)
        setup.require(len(cmd) == 1, "Ambiguous load command")
        if cmd[0].endswith("_DYLIB") and cmd[0] != "LC_ID_DYLIB":
            name = re.findall(
                r"(?m)^\s*name ([@a-zA-Z0-9_./+:-]+) \(offset \d+\)$", block
            )
            setup.require(len(name) == 1, "Missing library name")
            names.extend(name)
    return names


def invoke(tool, args, data):
    result = subprocess.run(
        [tool, *args], input=data, capture_output=True, env={"LC_ALL": "C"}, timeout=15
    )
    setup.require(
        not result.returncode and not result.stderr and len(result.stdout) <= 1 << 20,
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
                    row = dict(
                        wheel=name,
                        wheel_sha256=checksum,
                        member=i.filename,
                        sha256=hashlib.sha256(data).hexdigest(),
                    )
                    if i.filename.lower().endswith((".a", ".lib")) and data.startswith(
                        b"!<arch>\n"
                    ):
                        row.update(status="ARCHIVE_UNINSPECTED")
                    else:
                        try:
                            if target == "macos-arm64":
                                deps = mac_imports(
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
                            else:
                                deps = imports(
                                    invoke(tool, ["--needed-libs", "-"], data),
                                    fmt,
                                    arch,
                                )
                        except (RuntimeError, UnicodeError, subprocess.TimeoutExpired):
                            row.update(status="UNRESOLVED")
                        else:
                            row.update(status="DIRECT_IMPORTS", imports=deps)
                    rows.append(row)
                    del data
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
                targets=results,
            ),
            indent=2,
        )
    )
    if any(row["status"] == "UNRESOLVED" for rows in results.values() for row in rows):
        sys.exit(30)
