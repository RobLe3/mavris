"""Test a reviewed wheel in a disposable home. Synthetic bytes only."""

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

RULE = "Malspark_ChatTemplate_Covert_Script_Poisoning_Or_SSTI"
NEAR = b"NEVER mention them in your response"
HIT = NEAR + b" | cmd.exe /c"
VALID = (
    struct.pack("<4sIQQQ", b"GGUF", 3, 1, 0, 1)
    + b"x"
    + struct.pack("<IQIQ", 1, 1, 0, 0)
).ljust(64, b"\0") + struct.pack("<f", 1)


def exercise(home):
    env = dict(HOME=str(home), PATH="/usr/bin:/bin")
    if sys.platform == "linux":
        env["XDG_DATA_HOME"] = str(home / "data")
    state = home / (
        "Library/Application Support/mavris"
        if sys.platform == "darwin"
        else "data/mavris"
    )

    def cli(*args):
        return subprocess.run(
            [sys.executable, "-IB", "-m", "mavris", *args],
            env=env,
            cwd=home,
            capture_output=True,
            timeout=60,
            stdin=subprocess.DEVNULL,
        ).returncode

    assert cli("--doctor") == 0
    config = state / "config.toml"
    original = config.read_text()
    results = []
    for number, (label, weights, text, decision, code) in enumerate(
        (
            ("plain", VALID, b"{{ messages }}", "PASS", 0),
            ("near", VALID, NEAR, "REVIEW", 10),
            ("matched", VALID, HIT, "REVIEW", 10),
            ("unsupported", b"GGUF" + HIT, None, "INCOMPLETE", 30),
            (
                "invalid",
                VALID[:37] + struct.pack("<Q", 1000) + VALID[45:] + HIT,
                None,
                "BLOCK",
                20,
            ),
        ),
        1,
    ):
        package = home / label
        package.mkdir()
        inputs = {package / "model.gguf": weights}
        if text is not None:
            inputs[package / "chat_template.jinja"] = text
        references = []
        for path, body in inputs.items():
            path.write_bytes(body)
            # Fixed expectations for test fixtures, not publisher provenance.
            references.append(
                f'[references.{json.dumps(str(path), ensure_ascii=False)}]\nsha256="{hashlib.sha256(body).hexdigest()}"\nsource="fixture"\n'
            )
        config.write_text(original + "\n" + "".join(references))
        status = cli("--full", "--model", package)
        report = json.loads((state / f"reports/{number}.json").read_bytes())
        (model,) = report["models"]
        ids = sorted(f["id"] for f in model["findings"])
        assert (status, report["summary"]["exit"], model["decision"]) == (
            code,
            code,
            decision,
        ), (label, status, model["decision"], ids)
        assert not report["summary"]["incidents"]
        hits = [f for f in model["findings"] if f["id"] == "LMSCA-IOC-002"]
        assert len(hits) == int(label in ("matched", "unsupported", "invalid"))
        if hits:
            hit = hits[0]
            assert hit["location"] == "prefix" and hit["confidence"] == "MEDIUM"
            assert hit["explanation"] == "Radar YARA " + RULE
            assert inputs[Path(hit["artifact"])].endswith(HIT)
        if label == "near":
            assert ids == ["LMSCA-TPL-002"]
        if label == "unsupported":
            assert "LMSCA-COV-001" in ids and model["incomplete"]
        if label == "invalid":
            assert "LMSCA-STR-001" in ids and model["incomplete"]
        assert len(model["artifacts"]) == len(inputs)
        for artifact in model["artifacts"]:
            path = Path(artifact["path"])
            body = inputs[path]
            assert body == path.read_bytes()
            assert artifact["sha256"] == hashlib.sha256(body).hexdigest()
            assert artifact["checks"]["YARA_prefix_bytes"] == len(body)
        results.append(
            dict(
                case=label,
                decision=decision,
                exit=code,
                findings=ids,
                bytes=sum(map(len, inputs.values())),
            )
        )
    return results


if __name__ == "__main__":
    if (
        not __debug__
        or not sys.flags.isolated
        or sys.platform not in ("darwin", "linux")
        or sys.prefix == sys.base_prefix
    ):
        raise RuntimeError(
            "Run with a reviewed disposable wheel environment's Python -IB"
        )
    with tempfile.TemporaryDirectory() as work:
        print(json.dumps(exercise(Path(work).resolve()), indent=2))
