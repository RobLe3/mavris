"""Private wheel operator controls. All keys, models and stores are disposable."""

from pathlib import Path
import fcntl
import json
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_signature_pack import PackTests, sha
from test_yara_review import YES, NO, RULE

bin_dir = Path(sys.argv[1]).resolve() / "bin"
fixture = PackTests()
fixture.setUp()
scope = ["lab", "test"]
with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp).resolve()
    env = dict(HOME=str(home), PATH="/usr/bin:/bin", PYTHONDONTWRITEBYTECODE="1")
    state = home / (
        "Library/Application Support/mavris"
        if sys.platform == "darwin"
        else ".local/share/mavris"
    )

    def cli(*args, code=0, alias=False):
        result = subprocess.run(
            [bin_dir / ("model-audit" if alias else "mavris"), *args],
            env=env,
            cwd="/",
            capture_output=True,
            timeout=60,
        )
        assert result.returncode == code, (
            args[0],
            args[1] if len(args) > 1 else "",
            code,
            result.returncode,
            result.stdout[:120],
            result.stderr[-110:],
        )
        if code == 0 and args[0] == "signatures" and "--help" not in args:
            return json.loads(result.stdout)

    def sig(*args, **kwargs):
        return cli("signatures", *args, **kwargs)

    sig("--help")
    sig("list", code=40)
    assert not state.exists()
    cli("--doctor")
    assert sig("list")["keys"] == []
    registry = state / "registry.sqlite3"
    saved = home / "saved.sqlite3"
    registry.rename(saved)
    sig("list", code=40)
    assert not registry.exists()
    saved.rename(registry)
    alias = home / "alias"
    alias.hardlink_to(state / "audit.lock")
    sig("list", code=40)
    cli("--history", code=40, alias=True)
    alias.unlink()
    assert sig("list")["keys"] == []
    with (state / "audit.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        sig("pin", *scope, fixture.key.hex(), code=40)
    assert not sig("list")["keys"]
    sig("pin", *scope, fixture.key.hex())
    sig("pin", *scope, fixture.key.hex(), code=40)
    folder = home / "review Ω"
    folder.mkdir()
    files = fixture.pack()
    for name, value in files.items():
        (folder / name).write_bytes(value)
    pin = sha(files["manifest.json"])
    assert sig("stage", *scope, folder)["status"] == "PENDING_REVIEW"
    sig("activate", *scope, "1", pin, code=40)
    sig("validate", *scope, "1", "0" * 64, code=40)

    def activate(scope, digest):
        for step in ("validate", "approve", "activate"):
            sig(step, *scope, "1", digest)

    activate(scope, pin)
    sig("stage", *scope, folder, code=40)
    assert sig("list", alias=True)["releases"][0]["manifest_sha256"] == pin
    assert sig("history", *scope, "1")["last_recorded_state"] == "ACTIVE"
    assert sig("reassess")["counts"]["INSUFFICIENT_EVIDENCE"] == 1
    sig("withdraw", *scope, "1", pin, "fixture")
    assert not sig("list")["releases"]
    sig("revoke", *scope, "1", pin)
    other = PackTests()
    other.setUp()
    sig("rotate", *scope, other.key.hex(), "0" * 64, code=40)
    sig("rotate", *scope, other.key.hex(), sha(fixture.key))
    assert sig("list")["keys"][0]["key_sha256"] == sha(other.key)
    review = home / "controls"
    review.mkdir()
    credit = dict(
        region="source",
        author="Fixture",
        modified=False,
        source="https://example.invalid/rule.yar",
        revision="a" * 40,
        license="LicenseRef-Fixture",
    )
    src = home / "yara"
    src.mkdir()
    manifest = json.loads(files["manifest.json"])
    manifest.update(
        **credit,
        schema=2,
        pack="member",
        contents={"rule.yar": dict(size=len(RULE), sha256=sha(RULE))},
    )
    raw = json.dumps(manifest).encode()
    for name, value in {
        "manifest.json": raw,
        "manifest.sig": fixture.signer.sign(raw),
        "rule.yar": RULE,
    }.items():
        (src / name).write_bytes(value)
    (review / "credit.json").write_text(json.dumps(credit))
    (review / "positive.txt").write_bytes(YES)
    (review / "negative.txt").write_bytes(YES)
    scope = ["lab", "member"]
    sig("pin", *scope, fixture.key.hex())
    sig("stage-yara", *scope, src, sha(raw), review, code=40)
    (review / "negative.txt").write_bytes(NO)
    sig("stage-yara", *scope, src, sha(raw), review)
    assert not sig("list")["yara"]
    activate(scope, sha(raw))
    assert sig("list")["yara"][0]["rule_sha256"] == sha(RULE)
    assert not list((state / "reports").iterdir())
    if sys.platform == "darwin":
        legacy = home / ".local/share/model-audit"
        legacy.parent.mkdir(parents=True)
        state.rename(legacy)
        sig("list", code=40)
        assert not state.exists()
    print(
        "Offline pack commands: lock, pins, rollback, review gates, JSON, YARA, history, reassessment and withdrawal passed."
    )
