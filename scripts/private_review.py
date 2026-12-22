"""Review Git history and index, or one explicitly supplied local release set."""

import argparse
import contextlib
import tarfile
import zipfile
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import io

ROOT = Path(__file__).resolve().parents[1]
DENY = re.compile(
    rb"(?i)(?:^|/)(?:reports|evidence|logs|wheelhouse|venv|\.venv|\.ssh|\.aws)(?:/|$)"
    rb"|(?:^|/)(?:\.env(?:\..*)?|id_rsa|id_ed25519|\.zsh_history|\.bash_history)$"
    rb"|\.(?:gguf|safetensors|ckpt|pt|pth|bin|pkl|pickle|onnx|npy|npz|db|sqlite\d*(?:-\w+)?|log|whl|zip|gz|pem|key|p12)$"
)
DEFAULTS = {b"config.toml", b"config.example.toml"}


def git(*args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args],
        cwd=ROOT,
        timeout=60,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1"},
        stderr=subprocess.DEVNULL,
    )


def inspect(path, mode, data, *, historical=False):
    if DENY.search(path) or b"\x00" in data or len(data) > 2 << 20:
        raise ValueError("unexpected path or content")
    if mode not in (b"100644", b"100755") and not (
        historical
        and mode == b"120000"
        and path == b"model-audit"
        and data == b"mavris"
    ):
        raise ValueError("unexpected mode")
    data.decode("utf-8")
    if not historical and re.search(
        rb"(?i)\broble3/" rb"model-audit(?![a-z0-9_-])", data
    ):
        raise ValueError("obsolete MAVRIS repository reference")
    if not historical and path.lower() == b"model-audit":
        raise ValueError("obsolete checkout launcher")
    if not historical and path.lower().endswith((b".md", b".svg", b".html", b".rst")):
        # Keep upstream URLs, historical IDs and mentions of the compatibility
        # command. Reject directions that would send a new user to the old CLI.
        if re.search(
            rb"(?im)(?:^[ \t]*(?:[$>]\s*)?|`|<code>)(?:[.]/)?model-audit[ \t]+-"
            rb"|\bpython(?:3(?:\.\d+)?)?[ \t]+-m[ \t]+(?:model_audit|lmsca)\b",
            data,
        ):
            raise ValueError("use mavris in command examples")
        if re.search(
            rb"""(?im)(?:\]\(|(?:href|src)=["']|^\[[^\]\n]+\]:[ \t]*)"""
            rb"<?(?:\.{0,2}/)*model-audit(?=[/#?\s)>\"']|$)",
            data,
        ):
            raise ValueError("obsolete checkout link")
    if path in DEFAULTS and hashlib.sha256(data).hexdigest() not in {
        "1684cac9bc7cd9c8be15fc793906919b842546ea354caeb22d93f71fbfe5e862",
        "98610028752979482072b076ade7ddbe34577d14bfb8eee51dde925105df404b",
    }:
        raise ValueError("unreviewed configuration")
    if (
        os.fsencode(Path.home()) + b"/" in data
        or os.fsencode(Path.home()) + b"/" in path
    ):
        raise ValueError("local home path")


@contextlib.contextmanager
def secret_check():
    tool = shutil.which("gitleaks")
    if not tool:
        raise ValueError("gitleaks required")
    with tempfile.TemporaryDirectory() as work:

        def scan(data, expected=0):
            proc = subprocess.run(
                [
                    tool,
                    "stdin",
                    "--ignore-gitleaks-allow",
                    "--redact=100",
                    "--no-banner",
                    "--no-color",
                    "--exit-code",
                    "17",
                ],
                cwd=work,
                env={"HOME": work, "PATH": os.defpath},
                input=data,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=60,
            )
            if proc.returncode != expected:
                raise ValueError("secret check or control failed")

        scan(b"ordinary inert marker\n")
        scan(
            b"github_token = gh"
            + b"p_"
            + hashlib.sha256(b"inert positive test").hexdigest()[:36].encode()
            + b"\n",
            17,
        )
        yield scan


def artifact_review(folder, fingerprint):
    """Check a trusted local build without extracting or importing its payload."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import setup

    def check(ok):
        if not ok:
            raise ValueError("unexpected release contents")

    def sha(data):
        return hashlib.sha256(data).hexdigest()

    def manifest(data):
        rows = {}
        for line in data.decode("ascii").splitlines():
            checksum, name = line.split("  ", 1)
            check(re.fullmatch("[a-f0-9]{64}", checksum) and name not in rows)
            rows[name] = checksum
        return rows

    def regular(path):
        check(not path.is_symlink() and path.is_file() and path.stat().st_nlink == 1)
        return path.stat().st_size

    sums = folder / "SHA256SUMS"
    check(not folder.is_symlink() and regular(sums) <= 1 << 20)
    raw = sums.read_bytes()
    check(sha(raw) == fingerprint)
    expected = manifest(raw)
    actual = {}
    for path in folder.rglob("*"):
        check(not path.is_symlink())
        if not path.is_dir() and path != sums:
            check(regular(path) <= 256 << 20)
            actual[path.relative_to(folder).as_posix()] = path
    check(expected.keys() == actual.keys())
    prefix = "mavris-" + setup.VERSION
    bundles = {
        prefix + "-" + osname + "-arm64-experimental.tar.gz": system
        for osname, system in (("macos", "darwin"), ("linux", "linux"))
    }
    source = prefix + ".tar.gz"
    check({source, setup.WHEEL, *bundles} <= expected.keys())
    check(expected[setup.WHEEL] == setup.DIGEST)
    text = io.BytesIO()
    checked = 0

    def add(name, data):
        nonlocal checked
        check(
            not name.startswith("/")
            and not set(name.split("/")) & {"", ".", ".."}
            and not re.search(r"[\\\x00-\x1f]", name)
        )
        inspect(name.encode(), b"100644", data)
        check(text.tell() + len(data) + len(name.encode()) < 64 << 20)
        # Gitleaks reports these two exact generated member/digest lines as
        # generic API keys. Verified against the locked license-expression
        # ABOUT file and Windows multidict _testcapi member, respectively.
        if name.split("/")[-1] == "inventory.json":
            data = b"\n".join(
                line
                if sha(line)
                not in {
                    "12865a56cac4d8a93feedee798b728f1a67476b56a2fb1f0dce5ea1c5898d2c7",
                    "72e0d7b08eb6b3f23b79c0627c3e1dfab342db7329c6743df63beaa0d04a235a",
                }
                else b"[verified wheel member digest]"
                for line in data.split(b"\n")
            )
        text.write(name.encode() + b"\n" + data + b"\n")
        checked += 1

    def archive(path, pins):
        root = path.name[:-7] + "/"
        members = {}
        inner = None
        total = 0
        with tarfile.open(path, "r|gz") as tar:
            for entry in tar:
                name = entry.name.removeprefix(root)
                total += entry.size
                check(
                    entry.name.startswith(root)
                    and entry.isreg()
                    and not entry.linkname
                    and not entry.uid
                    and not entry.gid
                    and not entry.uname
                    and not entry.gname
                    and set(entry.pax_headers) <= {"path"}
                    and name not in members
                    and len(members) < 1024
                    and 0 <= entry.size <= 64 << 20
                    and total <= 384 << 20
                )
                stream = tar.extractfile(entry)
                if name in pins:
                    members[name] = hashlib.file_digest(stream, "sha256").hexdigest()
                    check(members[name] == pins.pop(name))
                else:
                    check(entry.size <= 2 << 20)
                    data = stream.read()
                    add(name, data)
                    if name == "SHA256SUMS":
                        inner = manifest(data)
                    members[name] = sha(data)
        if path.name in bundles:
            check(not pins and "SHA256SUMS" in members)
            del members["SHA256SUMS"]
            check(inner == members)
            profile = "macos-arm64" if bundles[path.name] == "darwin" else "linux-arm64"
            for document in ("SBOM.cdx.json", "inventory.json"):
                check(
                    document in members
                    and members[document] == expected.get(profile + "/" + document)
                )

    add("SHA256SUMS", raw)
    for name, path in actual.items():
        check(setup.digest(path) == expected[name])
        if name == setup.WHEEL:
            with zipfile.ZipFile(path) as wheel:
                check(
                    not wheel.comment
                    and len(wheel.namelist()) == len(set(wheel.namelist()))
                )
                for info in wheel.infolist():
                    check(
                        not info.comment
                        and not info.extra
                        and info.file_size <= 2 << 20
                    )
                    add(info.filename, wheel.read(info))
        elif name == source:
            archive(path, {})
        elif name in bundles:
            expected_wheels = {
                "wheels/" + filename: checksum
                for filename, checksum, _ in setup.pins(setup.LOCKS[bundles[name]])
            }
            expected_wheels["wheels/" + setup.WHEEL] = setup.DIGEST
            archive(path, expected_wheels.copy())
        else:
            check(regular(path) <= 2 << 20)
            add(name, path.read_bytes())
    with secret_check() as scan:
        scan(text.getvalue())
    print(
        len(expected),
        "manifest entries;",
        checked,
        "text records checked; dependency wheels verified by lock only",
    )


def main():
    if git("rev-parse", "--is-shallow-repository").strip() != b"false":
        raise ValueError("shallow checkout")
    commits = git("rev-list", "--all").splitlines()
    if not commits or git("ls-files", "-u"):
        raise ValueError("missing history or unmerged index")
    blobs, seen, identities = {}, set(), set()
    with secret_check() as scan:
        with io.BytesIO() as stream:
            for commit in [*commits, None]:
                if stream.tell() > 64 << 20:
                    raise ValueError("review size limit")
                if commit:
                    header, _, message = git("cat-file", "commit", commit).partition(
                        b"\n\n"
                    )
                    identities.update(
                        re.findall(
                            rb"^(?:author|committer) [^\n]*<([^>]+)>", header, re.M
                        )
                    )
                    stream.write(header + b"\n" + message + b"\n")
                    entries = git("ls-tree", "-rz", commit)
                else:
                    entries = git("ls-files", "--stage", "-z")
                for entry in entries.split(b"\0"):
                    if not entry:
                        continue
                    meta, path = entry.split(b"\t", 1)
                    mode, kind, oid = meta.split()
                    if not commit:
                        oid = kind
                    elif kind != b"blob":
                        raise ValueError("non-blob entry")
                    if entry in seen:
                        continue
                    seen.add(entry)
                    if stream.tell() > 64 << 20:
                        raise ValueError("review size limit")
                    if oid not in blobs:
                        if int(git("cat-file", "-s", oid)) > 2 << 20:
                            raise ValueError("large blob")
                        blobs[oid] = git("cat-file", "blob", oid)
                        stream.write(blobs[oid] + b"\n")
                    inspect(path, mode, blobs[oid], historical=commit is not None)
                    stream.write(path + b"\n")
            stream.seek(0)
            scan(stream.read())
    print(
        len(commits),
        "commits;",
        len(blobs),
        "unique history/index blobs; content checks passed",
    )
    print(
        "Non-GitHub-noreply author/committer addresses for owner review:",
        sum(not x.lower().endswith(b"@users.noreply.github.com") for x in identities),
    )
    print(
        "Not publication clearance. Review identities, ref names and release artifacts separately."
    )


if __name__ == "__main__":
    try:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument(
            "--artifacts", nargs=2, metavar=("DIR", "SHA256SUMS_DIGEST")
        )
        args = parser.parse_args()
        if args.artifacts:
            artifact_review(Path(args.artifacts[0]), args.artifacts[1])
        else:
            main()
    except (
        OSError,
        ValueError,
        RuntimeError,
        tarfile.TarError,
        zipfile.BadZipFile,
        subprocess.SubprocessError,
    ) as exc:
        sys.exit(
            "Private review stopped: "
            + type(exc).__name__
            + "; inspect locally before pushing."
        )
