"""Check private build allowlists and exact resource bytes before test installation."""

from pathlib import Path
import sys
import tarfile
import zipfile

root = Path(__file__).resolve().parents[1]
dist = Path(sys.argv[1])
(wheel,) = dist.glob("mavris-*.whl")
(sdist,) = dist.glob("mavris-*.tar.gz")
modules = {
    "__init__",
    "__main__",
    "audit",
    "discovery",
    "explain",
    "host",
    "incidents",
    "indicators",
    "isolation",
    "linux_guard",
    "packs",
    "targeted",
    "triage",
    "worker",
}
resources = {
    "NOTICE.md",
    "LICENSES/Promptfoo-MIT.txt",
    "LICENSES/YARA-COPYING.txt",
    "LICENSES/packageurl-python-MIT.txt",
    "THIRD_PARTY_NOTICES.md",
    "LICENSES/GGUF-Radar-LICENSE-ASSETS.txt",
    "rules/radar.yar",
    "rules/seed.json",
    "config.example.toml",
    "sources.tsv",
    "requirements.lock",
    "requirements/cp312-linux-arm64.lock",
    "requirements/cp312-linux-arm64.tsv",
}
source = {f"app/{module}.py" for module in modules} | resources
helpers = {"verify", "registry", "reassess", "yara_review"}
source |= {f"signatures/{name}.py" for name in helpers}
modules |= helpers
source |= {
    "LICENSE",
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
    "pyproject.toml",
    "requirements/build-cp312-macos-arm64.lock",
    "requirements/build-sources.tsv",
}
with tarfile.open(sdist, "r:gz") as archive:
    names = set()
    for entry in archive:
        assert entry.isfile() and entry.name.startswith(sdist.name[:-7] + "/")
        name = entry.name.split("/", 1)[1]
        assert name not in names and name in source | {".gitignore", "PKG-INFO"}, name
        names.add(name)
        if name != "PKG-INFO":
            assert archive.extractfile(entry).read() == (root / name).read_bytes()
    assert source <= names
with zipfile.ZipFile(wheel) as archive:
    meta = wheel.name.split("-py3-")[0] + ".dist-info/"
    expected = {"mavris/" + name for name in resources}
    expected |= {f"mavris/{name}.py" for name in modules}
    expected |= {
        meta + s
        for s in (
            "METADATA",
            "WHEEL",
            "RECORD",
            "entry_points.txt",
            "licenses/LICENSE",
            "licenses/NOTICE.md",
        )
    }
    assert (
        len(archive.namelist()) == len(expected) and set(archive.namelist()) == expected
    )
    for name in resources:
        assert archive.read("mavris/" + name) == (root / name).read_bytes()
    for name in modules:
        directory = "signatures" if name in helpers else "app"
        assert (
            archive.read(f"mavris/{name}.py") == (root / f"{directory}/{name}.py").read_bytes()
        )
    assert (
        archive.read(meta + "licenses/NOTICE.md") == (root / "NOTICE.md").read_bytes()
    )
    assert archive.read(meta + "licenses/LICENSE") == (root / "LICENSE").read_bytes()
    assert b"License-Expression: Apache-2.0" in archive.read(meta + "METADATA")
    metadata = archive.read(meta + "METADATA")
    assert b"Private :: Do Not Upload" in metadata
    assert metadata.split(b"\n\n", 1)[1].strip() == (root / "README.md").read_bytes().strip()
    assert archive.read(meta + "entry_points.txt").count(b"mavris.audit:entry") == 2
print("Source and wheel allowlists, code, rule and notice bytes verified.")
