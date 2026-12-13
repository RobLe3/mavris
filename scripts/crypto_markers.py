"""Release review only: find OpenSSL version strings inside pinned wheel binaries."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import setup

MARKER = re.compile(
    rb"OpenSSL [0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}[a-z]{0,3} +[0-9]{1,2} [A-Za-z]{3} [0-9]{4}"
)
NATIVE = re.compile(r"(?i)\.(?:so(?:\.\d+)*|dylib|dll|pyd|exe|a|lib|obj|wasm)$")


def read_markers(stream):
    digest = hashlib.sha256()
    markers = set()
    tail = b""
    while block := stream.read(1 << 20):
        digest.update(block)
        data = tail + block
        markers.update(m.decode("ascii") for m in MARKER.findall(data))
        tail = data[-96:]
    return digest.hexdigest(), sorted(markers)


def inspect(wheels, profile):
    count = 0
    evidence = []
    for filename, checksum, url in setup.pins(profile):
        path = next(
            (base / filename for base in wheels if (base / filename).is_file()), None
        )
        setup.require(
            path and not path.is_symlink(), "Missing pinned wheel: " + filename
        )
        with path.open("rb") as file:
            setup.require(
                hashlib.file_digest(file, "sha256").hexdigest() == checksum,
                "Wheel digest mismatch",
            )
            file.seek(0)
            with zipfile.ZipFile(file) as archive:
                setup.require(
                    sum(x.file_size for x in archive.infolist()) <= 512 << 20,
                    "Oversized wheel",
                )
                for i in archive.infolist():
                    if NATIVE.search(i.filename):
                        count += 1
                        with archive.open(i) as stream:
                            sha, versions = read_markers(stream)
                        if versions:
                            evidence.append(
                                dict(
                                    wheel=filename,
                                    source=url,
                                    wheel_sha256=checksum,
                                    member=i.filename,
                                    sha256=sha,
                                    markers=versions,
                                )
                            )
    return dict(native_files=count, observations=evidence)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheels", type=Path, nargs="+")
    parser.add_argument(
        "--review-x86",
        action="store_true",
        help="Include the unqualified target wheel sets (requires release tools)",
    )
    args = parser.parse_args()
    profiles = setup.LOCKS.copy()
    if args.review_x86:
        from release_evidence import CANDIDATES

        profiles.update(CANDIDATES)
    print(
        json.dumps(
            {name: inspect(args.wheels, profile) for name, profile in profiles.items()},
            indent=2,
        )
    )
