"""Integration test: simulate a local rule approval with no production writes."""

from pathlib import Path
import tempfile, hashlib, subprocess, sys, os, json, shutil

os.umask(0o077)
src = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as td:
    root = Path(td).resolve()
    for name in ("app", "rules"):
        shutil.copytree(
            src / name, root / name, ignore=shutil.ignore_patterns("__pycache__")
        )
    (root / "reports").mkdir()
    shutil.copyfile(src / "requirements.lock", root / "requirements.lock")
    shutil.copyfile(src / "config.toml", root / "config.toml")

    def cli(code, *args):
        env = {"HOME": str(root), "PATH": "/usr/bin:/bin"}
        result = subprocess.run(
            [sys.executable, "-IB", str(root / "app/audit.py"), *args],
            env=env,
            cwd="/",
            capture_output=True,
            timeout=30,
        )
        assert result.returncode == code, (result.returncode, code)

    fixture = root / "model.gguf"
    import struct

    fixture.write_bytes(
        (
            struct.pack("<4sIQQQ", b"GGUF", 3, 1, 0, 1)
            + b"x"
            + struct.pack("<IQIQ", 1, 1, 0, 0)
        ).ljust(64, b"\0")
        + struct.pack("<f", 1)
    )
    marker = dict(
        id="fixture",
        value=hashlib.sha256(fixture.read_bytes()).hexdigest(),
        type="artifact_sha256",
        format="gguf",
        confidence="HIGH",
        source="https://example.invalid/inert",
        date=None,
        applies="synthetic control only",
    )
    supplement = root / "inert.json"
    supplement.write_text(json.dumps(dict(version=1, indicators=[marker])))
    update = ["--update-rules", "--rules-file", str(supplement), "--rules-sha256"]
    pin = hashlib.sha256(supplement.read_bytes()).hexdigest()
    scan = ["--new", "--model", str(fixture)]
    cli(0, "--update-rules")
    cli(10, *scan)
    cli(40, *update, "0" * 64)
    cli(10, *scan)
    cli(0, *update, pin)
    cli(20, *scan)
    report = json.loads((root / "reports/3.json").read_text())
    assert report["summary"]["inspected"] == 1
    assert "LMSCA-IOC-003" in [x["id"] for x in report["models"][0]["findings"]]
    cli(40, *update, "1" * 64)
    cli(20, *scan)
    print(
        "Bundled activation, rejection, trusted supplement, cache invalidation and retained block verified in isolated CLI."
    )
    lock = root / "requirements.lock"
    approved = lock.read_bytes()
    lock.write_bytes(approved + b"\n")
    cli(40, "--doctor")
    cli(30, *scan)
    report = json.loads((root / "reports/5.json").read_text())
    assert report["dependencies"]["state"] == "lock changed"
    assert report["summary"]["unchanged"] == 0
    assert report["models"][0]["artifacts"][0]["supervision"]["termination"] == "not launched"
    lock.write_bytes(approved)
    cli(0, "--doctor")
    cli(20, *scan)
    print("Dependency lock drift denied; approved environment restored.")
