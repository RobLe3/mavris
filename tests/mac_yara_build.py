"""Reproduce the Mac YARA trial offline. Optional setup uses a temporary HOME only."""

import argparse
from collections import Counter
import csv
import hashlib
import io
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import zipfile

SOURCE = "4c682170f3d5cb3a73aa1bd0dc9ab1c0957437b937b7a83ff6d7ffd366415b9c"
TOOLS = "ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2"
WHEEL = "8137e8ea42b266798d52358e3ea514b15be25474a368d71abb20e988f408ba63"
EXTENSION = "bd55ddbd3487ac8ce367d4712517c62f2bed546f881e0aec620091028960e2e8"
NAME = "yara_python-4.5.4"
PYTHON = Path("/opt/homebrew/Cellar/python@3.12/3.12.16")
CLT = "/Library/Developer/CommandLineTools"
PROFILE = r"""
(version 1)(allow default)(deny network*)
(deny file-write*)(allow file-write* (subpath (param "ROOT")) (literal "/dev/null"))
(deny file-read-data (subpath "/"))
(allow file-read-data (literal "/") (subpath (param "ROOT"))
 (subpath "/usr/bin") (subpath "/bin") (subpath "/usr/lib") (subpath "/usr/share")
 (subpath "/System/Library") (subpath (param "CLT")) (subpath (param "PYTHON"))
 (regex #"^/opt/homebrew/Cellar/.+[.]dylib$") (literal "/dev/null")
 (literal "/dev/urandom") (literal "/dev/random")
 (literal "/private/etc/apache2/mime.types") (subpath "/private/var/db/timezone"))
(deny process-exec)
(allow process-exec (subpath (param "PYTHON")) (subpath (param "BIN"))
 (literal "/usr/bin/cc") (literal "/usr/bin/clang") (literal "/usr/bin/ld")
 (literal "/usr/bin/xcrun") (literal "/usr/bin/xcode-select"))
"""
PROBE = """
import socket, sys
from pathlib import Path
root = Path.cwd()
p = root / 'allowed'
p.write_bytes(b'local')
assert p.read_bytes() == b'local'
try: Path(sys.argv[1]).read_bytes()
except PermissionError: pass
else: raise RuntimeError('sibling visible')
try: Path(sys.argv[1]).write_bytes(b'denied')
except PermissionError: pass
else: raise RuntimeError('sibling writable')
try: socket.socket().bind(('127.0.0.1', 0))
except PermissionError: pass
else: raise RuntimeError('bind allowed')
"""


def checked(path, expected):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular file")
    with path.open("rb") as stream:
        raw = stream.read(1 << 20)
    if len(raw) >= 1 << 20 or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("Unexpected archive bytes")
    return io.BytesIO(raw)


# Only these compiler inputs use the project notice without a file-level header.
PROJECT_BSD = (
    "include/yara/dotnet.h",
    "include/yara/elf_utils.h",
    "include/yara/notebook.h",
    "include/yara/pe_utils.h",
    "include/yara/simple_str.h",
    "modules/module_list",
)


def check_inputs(work, link):
    """Compare actual compiler dependency files with the earlier -MM replay."""
    inventory = (
        Path(__file__).resolve().parents[1] / "results/mac-yara-source-scope-dev34.tsv"
    )
    # Reviewed against the exact upstream engine tree, including header-only inputs.
    raw = checked(
        inventory, "4ffd9770463d62e7d434c5ed89cf8593a02a814f449a48df1726945634e5f8a4"
    )
    with io.TextIOWrapper(raw, encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    expected = {
        row["archive_path"]: int(row["trial_translation_units"]) for row in rows
    }
    assert len(rows) == len(expected) == 130
    assert {
        row["archive_path"]
        for row in rows
        if row["source_notice"] == "no-matched-header" and expected[row["archive_path"]]
    } == {"yara/libyara/" + path for path in PROJECT_BSD}
    for row in rows:
        path = (work / row["archive_path"]).resolve(strict=True)
        assert path.is_relative_to(work)
        assert hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"]
    notice = (inventory.parents[1] / "LICENSES/YARA-Bison.txt").read_bytes()
    parsers = [
        row["archive_path"] for row in rows if row["source_notice"] == "bison-exception"
    ]
    assert len(parsers) == 6
    for name in parsers:
        assert expected[name] > 0
        prefix = b"".join((work / name).read_bytes().splitlines(True)[:32])
        if name.endswith(".h"):
            prefix = prefix.replace(b"Bison interface", b"Bison implementation", 1)
        assert prefix == notice
    objects = list(work.glob("build/**/*.o"))
    assert len(objects) == len([x for x in link.split() if x.endswith(b".o")]) == 55
    counts = Counter()
    for obj in objects:
        assert os.fsencode(obj.relative_to(work)) in link.split()
        text = obj.with_suffix(".d").read_text().replace("\\\n", " ")
        names = {
            str((work / token).resolve(strict=True).relative_to(work))
            for token in text.split()
            if token.startswith("yara/") or token == "yara-python.c"
        }
        assert names and names <= expected.keys()
        counts.update(names)
    assert all(counts[path] == count for path, count in expected.items())


def restricted_runner(root, marker, *, epoch="1780000000"):
    root.mkdir(mode=0o700)
    env = dict(
        HOME=str(root),
        TMPDIR=str(root),
        PATH=CLT + "/usr/bin:/usr/bin:/bin",
        LANG="en_US.UTF-8",
        SOURCE_DATE_EPOCH=epoch,
        MACOSX_DEPLOYMENT_TARGET="15.0",
        ARCHFLAGS="-arch arm64",
        CFLAGS="-O2 -g0 -fstack-protector-strong -MMD",
        SDKROOT=CLT + "/SDKs/MacOSX.sdk",
    )

    def run(python, *args, cwd=root):
        command = [
            "/usr/bin/sandbox-exec",
            "-D",
            f"ROOT={root}",
            "-D",
            f"PYTHON={PYTHON}",
            "-D",
            f"CLT={CLT}",
            "-D",
            f"BIN={CLT}/usr/bin",
            "-p",
            PROFILE,
            python,
            "-IB",
            *args,
        ]
        with (
            tempfile.TemporaryFile() as log,
            subprocess.Popen(
                command,
                cwd=cwd,
                env=env,
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
            ) as process,
        ):
            try:
                status = process.wait(timeout=120)
            except BaseException:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                raise
            if status or log.tell() > 2 << 20:
                raise RuntimeError(f"Restricted {args[0]} step failed ({status})")
            log.seek(0)
            return log.read()

    run(Path(sys.executable).resolve(), "-c", PROBE, marker)
    run(Path(sys.executable).resolve(), "-m", "venv", "--without-pip", root / "venv")
    return run


def build(root, marker, source, tools):
    run = restricted_runner(root, marker)
    # Only the hash-pinned pure Python build wheel is unpacked, never a
    # dependency resolved by setup.py or a wheel selected by filename.
    with zipfile.ZipFile(tools) as wheel:
        wheel.extractall(root / "venv/lib/python3.12/site-packages")
    source.seek(0)
    with tarfile.open(fileobj=source, mode="r:gz") as archive:
        members = archive.getmembers()
        assert len(members) == len({m.name.casefold() for m in members}) == 206
        assert sum(m.size for m in members) < 10**7
        assert all(
            (m.isdir() or m.isfile())
            and Path(m.name).parts[0] == NAME
            and ".." not in Path(m.name).parts
            for m in members
        )
        archive.extractall(root, filter="data")
    work = root / NAME
    log = run(
        root / "venv/bin/python",
        "setup.py",
        "bdist_wheel",
        "--plat-name",
        "macosx-15.0-arm64",
        cwd=work,
    )
    commands = [line for line in log.splitlines() if line.startswith(b"clang ")]
    assert len(commands) == 56
    (link,) = (line for line in commands if b"-bundle" in line.split())
    check_inputs(work, link)
    for name in (b"STDBOOL_H", b"MEMMEM", b"STRLCPY", b"STRLCAT"):
        assert b"-DHAVE_" + name + b"=1" in commands[0]
    (artifact,) = (work / "dist").iterdir()
    assert artifact.name == NAME + "-cp312-cp312-macosx_15_0_arm64.whl"
    raw = checked(artifact, WHEEL)
    with zipfile.ZipFile(raw) as wheel:
        extension = wheel.read("yara.cpython-312-darwin.so")
        assert hashlib.sha256(extension).hexdigest() == EXTENSION
    # Inspect the pinned Mach-O as data, not through an import.
    native = root / "extension.so"
    native.write_bytes(extension)
    libraries = subprocess.check_output(
        ["/usr/bin/otool", "-L", native], env={"PATH": "/usr/bin:/bin"}, timeout=15
    ).splitlines()[1:]
    assert [row.split()[0] for row in libraries] == [b"/usr/lib/libSystem.B.dylib"]
    return raw.getvalue()


SDIST = "2c8cf16a149a546d45e1f24fb7af6a6c2735db481ec80fae803d9ef715c11978"
STANDARD = "d08072023bf442d5b0ce333d39a2cce8f9056dc0140ef6c51ca98158736a3458"
TRIAL = "97c02b4dc56b3a5092c606692ec477fdf6371c15bae2abcfb4015c296aa22550"


def application(root, marker, sdist, wheelhouse, scanner):
    """Rebuild both Mac comparison inputs. Nothing leaves temporary storage."""
    if hashlib.sha256(scanner).hexdigest() != WHEEL:
        raise ValueError("unapproved scanner input")
    with zipfile.ZipFile(io.BytesIO(scanner)) as wheel:
        extension = wheel.read("yara.cpython-312-darwin.so")
    source = checked(sdist, SDIST)
    # Hatchling used its default 2020-02-02 UTC timestamp in both reference wheels.
    run = restricted_runner(root, marker, epoch="1580601600")
    with tarfile.open(fileobj=source, mode="r:gz") as archive:
        archive.extractall(root, filter="data")
    work = root / "mavris-1.1.0.dev40"
    locks = work / "requirements"
    names = dict(
        csv.reader(
            (locks / "build-sources.tsv").read_text().splitlines(), delimiter="\t"
        )
    )
    lines = (locks / "build-cp312-macos-arm64.lock").read_text().splitlines()
    assert len(lines) == len(names) == 8
    for line in lines:
        key, checksum = line.split(" --hash=sha256:")
        filename = Path(names.pop(key.split("==")[0])).name
        assert filename.endswith("-py3-none-any.whl")
        with zipfile.ZipFile(checked(wheelhouse / filename, checksum)) as wheel:
            wheel.extractall(root / "venv/lib/python3.12/site-packages")

    def reproduce(tag, expected):
        run(
            root / "venv/bin/python",
            "-c",
            "from hatchling.build import build_wheel; build_wheel('dist')",
            cwd=work,
        )
        checked(work / "dist" / f"mavris-1.1.0.dev40{tag}-py3-none-any.whl", expected)

    (work / "dist").mkdir()
    reproduce("", STANDARD)
    lock = work / "requirements.lock"
    old = hashlib.sha256(lock.read_bytes()).hexdigest()
    lock.write_text(
        lock.read_text().replace(
            "92b233aae320ee9e59728ee23f9faf4a423ae407d4768b47c8f0e472a34dbae2", WHEEL
        )
    )
    new = hashlib.sha256(lock.read_bytes()).hexdigest()
    assert old != new
    host = work / "app/host.py"
    text = host.read_text().replace(old, new)
    start = text.index("            631024,")
    end = text.index('    ("linux", "arm64"):', start)
    host.write_text(
        text[:start] + f"            {len(extension)},\n"
        f'            "{hashlib.sha256(extension).hexdigest()}",\n'
        "        ),\n    ),\n" + text[end:]
    )
    sources = work / "sources.tsv"
    sources.write_text(
        "".join(
            f"yara-python\tlocal-review-only:{NAME}-cp312-cp312-macosx_15_0_arm64.whl\n"
            if line.startswith("yara-python\t")
            else line
            for line in sources.read_text().splitlines(True)
        )
    )
    for path in (work / "app/audit.py", work / "pyproject.toml"):
        path.write_text(
            path.read_text().replace("1.1.0.dev40", "1.1.0.dev40+yara15opt")
        )
    reproduce("+yara15opt", TRIAL)
    return work


def stage_trial(work, scanner):
    """Only the disposable dev40 copy accepts the independently pinned trial."""
    checkout = Path(__file__).resolve().parents[1]
    script = (
        checked(
            checkout / "scripts/setup.py",
            "1c26a7870fb6fe22e4e268f15ddc49c6958951ea1d78c9019a69224a620e48e4",
        )
        .read()
        .decode()
    )
    script = script.replace("1.1.0.dev40", "1.1.0.dev40+yara15opt").replace(
        "87dddbbbb3a5e30516f5ab483f06e5d5a4d5d53853d7a688b7abd2907d22b22e", TRIAL
    )
    for name in ("sources.tsv", "requirements.lock"):
        previous = hashlib.sha256((checkout / name).read_bytes()).hexdigest()
        current = hashlib.sha256((work / name).read_bytes()).hexdigest()
        script = script.replace(previous, current)
    filename = NAME + "-cp312-cp312-macosx_15_0_arm64.whl"
    script = (
        script.replace(
            "        url = urls.pop(name)",
            f'''        url = urls.pop(name)
        if name == "yara-python" and profile == LOCKS["darwin"]:
            local = "{filename}"
            require(url == "local-review-only:" + local, "Unknown review source")
            yield local, checksum, None
            continue''',
        )
        .replace(
            "    if BUNDLE_ONLY or args.offline:",
            '    require(MANAGED or args.offline, "Disposable review only: offline required")\n'
            "    if BUNDLE_ONLY or args.offline:",
        )
        .replace(
            '    require(not BUNDLE_ONLY, "Offline installer cannot download dependencies")',
            '    require(MANAGED and not BUNDLE_ONLY, "Reviewer installer cannot download")',
        )
    )
    (work / "scripts").mkdir()
    installer = work / "scripts/setup.py"
    installer.write_bytes(script.encode())
    checked(
        installer, "101a3bf9a8e0c6d225b8bfb73c989fdcad786bc425b3d9123b8a2a568e5f86e2"
    )
    shutil.copy2(checkout / "install.sh", work)
    shutil.copytree(checkout / "LICENSES", work / "LICENSES", dirs_exist_ok=True)
    (work / "tests").mkdir()
    test = work / "tests/setup_cli.py"
    shutil.copy2(checkout / "tests/setup_cli.py", test)
    wheels = work / "dist"
    (wheels / filename).write_bytes(scanner)
    checked(wheels / filename, WHEEL)


def restore_test(work, runtime):
    checkout = Path(__file__).resolve().parents[1]
    test = work / "tests/setup_cli.py"
    wheels = work / "dist"
    filename = NAME + "-cp312-cp312-macosx_15_0_arm64.whl"
    subprocess.run(
        [
            sys.executable,
            "-IB",
            test,
            "--restore-previous",
            "--previous",
            checkout,
            wheels / "mavris-1.1.0.dev40-py3-none-any.whl",
            "--previous-yara",
            runtime / filename,
            wheels / "mavris-1.1.0.dev40+yara15opt-py3-none-any.whl",
            wheels,
            runtime,
        ],
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=1200,
    )


def archive_guide(out, setup, managed, filename):
    """Keep the CLI reference, replace the source-only setup instructions."""
    guide = out / "README.md"
    text = guide.read_text()
    assert (
        hashlib.sha256(text.encode()).hexdigest()
        == "70c5031835e74bb8677b93a096331128e02835e609451ce8d85b29cce5062f72"
    )
    mode = "Managed" if managed else "Offline"
    network = (
        "After confirmation, setup downloads 88 pinned wheels from files.pythonhosted.org. "
        "Allow about 89 MB of downloads for installation or repair. For a disconnected Mac, use the separate offline archive."
        if managed
        else "All 90 wheels are included. Setup needs no dependency downloads."
    )
    setup_text = f"""## Install

**{mode} installer · Apple Silicon · {setup.VERSION}**

Use a disposable, non-administrator account with macOS 15 or later,
CPython 3.12 with venv and ensurepip, sandbox-exec, /bin/ps and at least
700 MiB free. No Git checkout, manual scanner setup or environment activation
is needed. {network}

Before extraction, compare the following result with an independently
trusted SHA-256. Stop if it differs or you cannot verify it.

    shasum -a 256 {filename}

In Terminal, change to the extracted folder. Keep its contents unchanged.
Run the installer, then follow the confirmation prompt:

    ./install.sh

Setup runs Doctor but never scans your models. After it succeeds, replace
the example path with your model directory:

    "$HOME/.local/bin/mavris" --quick --model "/path/to/model"

Quick returns 30 by design. It prioritizes review, not approval.
[Run Full before use](#check-one-model). To use the shorter commands
below, run this in the current terminal:

    export PATH="$HOME/.local/bin:$PATH"

<details>
<summary>Check prerequisites, upgrade, repair or remove</summary>

Run only the command you need in the extracted folder. Use a newly
verified archive for upgrades. These commands apply to managed installations,
not the legacy source installation.

    ./install.sh --dry-run
    ./install.sh --upgrade
    ./install.sh --repair
    ./install.sh --uninstall

Removal keeps your configuration, reports and audit history by default.
Run `./install.sh --help` for other options. For a custom installation,
repeat the same `--prefix` and use its bin directory instead of ~/.local/bin.
If setup fails, see [troubleshooting](docs/experimental-setup.md#troubleshooting-and-recovery).
Do not disable the security checks.

</details>

Included application wheel: `{setup.WHEEL}`. See [release notes](RELEASE_NOTES.md)
and [third-party notices](THIRD_PARTY_NOTICES.md). Links to additional
documentation on GitHub require Internet access.

"""
    text = (
        text[: text.index("## Install\n")]
        + setup_text
        + text[text.index("## Everyday commands") :]
    )
    text = (
        text[: text.index("> **Source preview")]
        + (
            f"> **Private {mode.lower()} preview · {setup.VERSION}** — Apple Silicon only. "
            "Unsigned, not for redistribution. The optional YARA hash module and PE Authenticode parser are absent. "
            "[Start with the included installer](#install).\n\n"
        )
        + text[text.index("> **Have a model with a shard index?") :]
    )
    repo = "https://github.com/RobLe3/mavris/blob/ffef5f47127b80aabbed15f4f3d2bec162ea6b76/"
    guide.write_text(
        re.sub(
            r"\]\((?=(?:docs/(?!assets/)|results/|rules/|signatures/|tests/))",
            "](" + repo,
            text,
        )
    )


def archive_notices(out, release, managed):
    """Distinguish archive contents from the complete installed inventory."""
    file = out / "THIRD_PARTY_NOTICES.md"
    content = file.read_text()
    scope = (
        "Only MAVRIS and the locally built yara-python wheel are bundled. "
        "Setup retrieves 88 pinned dependency wheels from files.pythonhosted.org."
        if managed
        else "All 90 wheels are bundled."
    )
    content = (
        content.replace(
            "(docs/licensing.md)",
            "(https://github.com/RobLe3/mavris/blob/main/docs/licensing.md)",
        )
        .replace(
            "(LICENSES/OpenSSL-3.5.0.txt)",
            f"(LICENSES/{release.CRYPTO_NOTICES['4.1.1'][2]}.txt)",
        )
        .replace(
            "Binary linkage and crypto provenance remain open",
            "See the Apple Silicon build below",
        )
    )
    content += (
        "\n## Apple Silicon build\n\n"
        + scope
        + " The inventory covers both MAVRIS and all its runtime dependencies.\n\n"
        "The [yara-python 4.5.4 binding](https://github.com/VirusTotal/yara-python/tree/74920b6da9a70a162b3bdc41b30e4af02e5c7dff) "
        "is copyright (c) 2007-2022, The YARA Authors. Its Apache-2.0 license is included in the wheel. "
        "MAVRIS built this wheel from unmodified source without the optional hash module or PE Authenticode parser. "
        "The extension links directly to libSystem only. This does not describe the stock PyPI wheel.\n\n"
        "The [YARA project notice](LICENSES/YARA-COPYING.txt) (BSD-3-Clause) covers these "
        "libyara inputs without individual headers: "
        + ", ".join(f"`{path}`" for path in PROJECT_BSD)
        + ". Other components retain their own notices:\n\n"
    )
    for path, digest, _, terms, scope in release.YARA_ENGINE_NOTICES.values():
        content += f"* [{Path(path).name}](LICENSES/{digest}.txt) — {terms}. {scope}.\n"
    file.write_text(content)


def preview_scope(out, rows):
    """Apply the notice review only to the exact two wheels and embedded assets."""
    expected = {
        "mavris": TRIAL,
        "yara-python": WHEEL,
        "radar.yar": "21d1e5a53994d0402a3f4c271eccb12ef09cfebf7f7c5518ebc2e19de4753e87",
        "seed.json": "d507eac6ba8e5c595a923864670704a7625d1dc9b9cd9bf3c926b58f876af736",
    }
    assert len(rows) == 92
    for key, row in rows.items():
        if key in expected:
            assert row["sha256"] == expected[key]
            row["review"] = []
            row["distribution"] = "Included in managed preview 1; see NOTICE.md and THIRD_PARTY_NOTICES.md"
        else:
            row["distribution"] = "Downloaded at setup; not bundled"
    rows["yara-python"]["source"] = "local-build:" + rows["yara-python"]["wheel"]
    guide = out / "README.md"
    guide.write_text(
        guide.read_text()
        .replace("Private managed preview", "Experimental managed preview 1")
        .replace("Unsigned, not for redistribution.", "Unsigned. Not a stable release.")
        .replace("For a disconnected Mac, use the separate offline archive.",
                 "No offline installer is published with this preview.")
    )
    scope = (
        "Experimental managed preview 1 for Apple Silicon. Unsigned. "
        "Only the MAVRIS and yara-python wheels ship in this archive. "
        "The source snapshot and embedded wheel metadata predate this preview. "
        "Redistribution of the other 88 dependency wheels remains under review. "
        "The optional YARA hash module and PE Authenticode parser are absent."
    )
    (out / "REVIEW.txt").write_text(scope + "\n")
    notices = out / "THIRD_PARTY_NOTICES.md"
    notices.write_text(
        notices.read_text().replace(
            "**Source preview. Binary redistribution review is incomplete.**",
            scope + "\n\nThe following dependency table describes the source snapshot.",
        )
    )


def bundle(work, review, runtime, output, managed=False, preview=False):
    """Reuse the release builder on a private copy. Never change the installer's pins."""
    import email
    import json

    checkout = Path(__file__).resolve().parents[1]
    assert output.parent.resolve(strict=True).is_relative_to(checkout / "evidence")
    manifest = checked(
        review / "SHA256SUMS",
        "3c51de972434c1d95896fe4927368203fadc77c8d601883e8692a3a035a721b4",
    )
    scripts = work / "scripts"
    shutil.copyfile(
        checkout / "scripts/notice_review.json", scripts / "notice_review.json"
    )
    # Local, hash-checked installer from stage_trial, not a module from the archive.
    sys.path.insert(0, str(scripts))
    import setup

    sys.path.insert(0, str(checkout / "scripts"))
    import release_evidence as release

    assert release.setup is setup and setup.ROOT == work
    assert all(release.version(k) == v for k, v in release.TOOLS.items())

    out = work / "review"
    out.mkdir()
    for line in manifest.read().decode().splitlines():
        digest, name = line.split("  ")
        if name.startswith(("docs/assets/", "LICENSES/")) or name in (
            "README.md",
            "install.sh",
            "SECURITY.md",
            "LICENSE",
            "NOTICE.md",
            "THIRD_PARTY_NOTICES.md",
            "REVIEW.txt",
            "macos-arm64/inventory.json",
        ):
            target = out / name
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_bytes(checked(review / name, digest).read())
    rows = json.loads((out / "macos-arm64/inventory.json").read_bytes())
    # Export into a fresh path, leaving the reviewed inventory untouched.
    (out / "macos-arm64").rename(out / "baseline")
    archive_guide(out, setup, managed, output.name)
    for name in ("sources.tsv", "requirements.lock"):
        shutil.copyfile(work / name, out / name)
    (out / "scripts").mkdir()
    script = (
        (scripts / "setup.py")
        .read_text()
        .replace(
            'require(MANAGED or args.offline, "Disposable',
            'require(BUNDLE_ONLY or MANAGED or args.offline, "Disposable',
        )
    )
    parser = setup.COMMON_NOTICES.pop(release.YARA_PARSER_NOTICE)
    installer = out / "scripts/setup.py"
    installer.write_text("".join(i for i in script.splitlines(True) if parser not in i))
    checked(
        installer, "8a53e6d97b0c5bc01f1ab3aa56ecf54ed13888c40cb3b1185d2a1692dd174b60"
    )
    wheels = work / "dist"
    dst = out / setup.WHEEL
    shutil.copyfile(wheels / setup.WHEEL, dst)
    app = release.wheel(
        dst,
        TRIAL,
        rows["mavris"]["source"],
        out,
        target="darwin",
        allowed=release.target_tags("darwin"),
    )
    assert app["requires"] == rows["mavris"]["requires"]
    rows["mavris"] = app
    y = rows["yara-python"]
    member = "yara.cpython-312-darwin.so"
    with zipfile.ZipFile(checked(wheels / y["wheel"], WHEEL)) as z:
        md = email.message_from_bytes(z.read("yara_python-4.5.4.dist-info/METADATA"))
        assert (
            md["Name"] == y["name"]
            and md["Version"] == y["version"]
            and release.declaration(md) == y["declared"]
        )
        assert not md.get_all("Requires-Dist") and not y["requires"]
        assert all(
            hashlib.sha256(z.read(m)).hexdigest() == v for m, v in y["notices"].items()
        )
        assert [m for m in z.namelist() if release.NATIVE.search(m)] == [member]
        assert hashlib.sha256(z.read(member)).hexdigest() == EXTENSION
    # Keep shared engine credits, not the omitted parser or libcrypto attribution.
    attrs = {
        k: v
        for k, v in y["native_notices"][member].items()
        if any(k.startswith(key + "_") for key in release.YARA_ENGINE_NOTICES)
    }
    attrs["engine_authors_scope"] = (
        "87 engine headers in trial build inputs; credits include six other files"
    )
    attrs["source_sha256"] = SOURCE
    attrs["binding_revision"] = "74920b6da9a70a162b3bdc41b30e4af02e5c7dff"
    attrs["engine_revision"] = "7ff39042be5c63682a037e13a75221d59393cf8b"
    attrs["direct_dylib"] = "/usr/lib/libSystem.B.dylib"
    assert list(y["notices"].values()) == [
        "c6596eb7be8581c18be736c846fb9173b69eccf6ef94c5135893ec56bd92ba08"
    ]
    assert "native linkage and embedded components unverified" in y["review"]
    y["review"].remove("native linkage and embedded components unverified")
    attrs["project_terms"] = "BSD-3-Clause"
    attrs["project_scope"] = ", ".join("libyara/" + path for path in PROJECT_BSD)
    attrs["project_source"] = release.YARA_ENGINE_SOURCE + "COPYING"
    attrs["scope"] = "macOS ARM64 trial without optional YARA OpenSSL features"
    y.update(
        source="local-review-only:" + y["wheel"],
        sha256=WHEEL,
        native={member: EXTENSION},
        native_notices={member: attrs},
        modified=True,
    )
    release.attach_source_notices(rows, app)
    y["source_notice"]["scope"] = (
        "Pinned engine source; 108 compiler inputs matched the upstream tree. Component exceptions listed separately."
    )
    archive_notices(out, release, managed)
    if preview:
        assert managed and sys.platform == "darwin" and platform.machine() == "arm64"
        preview_scope(out, rows)
    release.export(rows, "darwin", "macos-arm64", out)
    release.bundle("darwin", [wheels, runtime], out, managed=managed, preview=preview)
    (archive,) = out.glob("*.tar.gz")
    assert output.name == archive.name
    with archive.open("rb") as src, output.open("xb") as dest:
        shutil.copyfileobj(src, dest)
    print("Archive SHA-256:", release.digest(output))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument(
        "--application",
        nargs=2,
        type=Path,
        metavar=("SDIST", "BUILD_WHEELS"),
        help="Also reproduce the two pinned dev40 MAVRIS wheels",
    )
    parser.add_argument(
        "--restore-test",
        type=Path,
        metavar="MAC_RUNTIME_WHEELS",
        help="With --application, install, replace and restore in a disposable home",
    )
    parser.add_argument(
        "--bundle",
        nargs=3,
        type=Path,
        metavar=("REVIEW", "MAC_RUNTIME_WHEELS", "OUTPUT"),
        help="Create a private offline trial with the reviewed dev40 inputs",
    )
    parser.add_argument(
        "--managed",
        action="store_true",
        help="Bundle only MAVRIS and the local scanner; fetch remaining pinned dependencies at setup",
    )
    parser.add_argument(
        "--prerelease", action="store_true", help="Build managed Mac preview 1 locally"
    )
    args = parser.parse_args()
    if args.prerelease and not args.managed:
        parser.error("--prerelease requires --managed")
    if args.managed and not args.bundle:
        parser.error("--managed requires --bundle")
    if args.bundle and not args.application:
        parser.error("--bundle requires --application")
    if args.restore_test and not args.application:
        parser.error("--restore-test requires --application")
    folder = args.inputs
    if not (
        __debug__
        and sys.flags.isolated
        and sys.platform == "darwin"
        and sys.version_info[:3] == (3, 12, 16)
        and platform.machine() == "arm64"
        and Path(sys.executable).resolve().is_relative_to(PYTHON)
        and os.geteuid() != 0
    ):
        parser.error("Use unprivileged Homebrew ARM64 CPython 3.12.16 -IB")
    os.umask(0o077)
    source = checked(folder / (NAME + ".tar.gz"), SOURCE)
    tools = checked(folder / "setuptools-84.2.1-py3-none-any.whl", TOOLS)
    import socket

    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp).resolve()
        marker = base / "sibling"
        marker.write_bytes(b"synthetic")
        assert marker.read_bytes() == b"synthetic"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
        first = build(base / "one", marker, source, tools)
        second = build(base / "second build", marker, source, tools)
        assert first == second
        print("Two matching local builds:", len(first), "bytes", WHEEL)
        if args.application:
            work = application(base / "app build", marker, *args.application, first)
            print("Matched dev40 standard and trial wheels:", STANDARD, TRIAL)
            if args.restore_test or args.bundle:
                stage_trial(work, first)
            if args.restore_test:
                restore_test(work, args.restore_test.resolve(strict=True))
            if args.bundle:
                bundle(work, *args.bundle, managed=args.managed, preview=args.prerelease)
