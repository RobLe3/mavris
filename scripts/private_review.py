"""Private release check. Read the index and reachable Git objects, not unstaged content."""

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
        historical and mode == b"120000" and path == b"model-audit" and data == b"mavris"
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


def main():
    if git("rev-parse", "--is-shallow-repository").strip() != b"false":
        raise ValueError("shallow checkout")
    commits = git("rev-list", "--all").splitlines()
    if not commits or git("ls-files", "-u"):
        raise ValueError("missing history or unmerged index")
    blobs, seen, identities = {}, set(), set()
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
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(
            "Private review stopped: "
            + type(exc).__name__
            + "; inspect locally before pushing."
        )
