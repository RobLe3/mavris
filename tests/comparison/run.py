"""Run only the hash-frozen synthetic comparison. No external targets or live state."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import fixtures as F
import audit as A

PIN = "05d8fdda933f474160057df6a3bcd9e056286f2f6033c1f1094309121985f124"
CONDITIONS = ["Radar", "ModelAudit", "Union", "MAVRIS"]
# This constant runs only via the normal restricted launcher. No model or
# scanner-supplied content is ever interpolated into the command.
PROBE = """
import sys,json,resource
from pathlib import Path
path=Path(sys.argv[1])
tool,prop=sys.argv[2:]
obs={}
if tool=="Radar" and prop=="instruction":
    from gguf_radar.template_ast import analyze_chat_template
    raw=path.read_bytes()
    r=analyze_chat_template(raw.decode())
    hit=any(f.severity not in ("INFO","LOW") for f in r.findings)
    gap=bool(r.parse_error)
    obs.update(ast_bytes=len(raw))
elif tool=="Radar" and prop in ("overlay","elf_marker"):
    from gguf_radar.hf_scanner import scan_local_gguf
    r=scan_local_gguf(path)
    hit=r.overlay_bytes>0 if prop=="overlay" else any("ELF" in s for s in r.overlay_magic)
    gap=bool(r.not_checked or r.verdict not in ("CLEAN","MALICIOUS","SUSPICIOUS") or r.expected_eof is None)
    obs.update(reported_bytes=r.bytes_inspected,overlay_bytes=r.overlay_bytes,verdict=r.verdict)
elif tool=="ModelAudit" and prop in ("overlap","overlay"):
    if prop=="overlap":
        from modelaudit.scanners.safetensors_scanner import SafeTensorsScanner as Scanner
        label="Offset Continuity Check"
    else:
        from modelaudit.scanners.gguf_scanner import GgufScanner as Scanner
        label="GGUF Trailing Content Validation"
    r=Scanner().scan(str(path))
    states=[x.status.value for x in r.checks if x.name==label]
    hit="failed" in states
    gap=bool(not r.success or r.metadata.get("scan_outcome")=="inconclusive" or
             not r.checks or any(x.status.value=="skipped" for x in r.checks))
    # GGUF trailing check returns without adding a PASS record at exact EOF.
    if prop=="overlap" and not states: gap=True
    if prop=="overlay" and not hit and r.bytes_scanned<path.stat().st_size: gap=True
    obs.update(reported_bytes=r.bytes_scanned,matched_checks=states,checks=len(r.checks))
else:
    raise ValueError()
obs.update(hit=hit,gap=gap,rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
print(json.dumps(obs))
"""

FULL = """
import resource,sys,json
sys.path.insert(0,sys.argv.pop(1))
import audit
code=audit.main()
print(json.dumps([resource.getrusage(k).ru_maxrss for k in (resource.RUSAGE_SELF,resource.RUSAGE_CHILDREN)]))
sys.exit(code)
"""


def require(ok):
    if not ok:
        raise RuntimeError("comparison invariant failed")


def rss_kib(n):
    return n // 1024 if sys.platform == "darwin" else n


def single(tool, case, directory):
    if tool not in case["applicable"]:
        return dict(state="unsupported")
    target = directory / case["target"]
    cmd = [*A.isolation.command(target, PROBE), str(target), tool, case["property"]]
    result = subprocess.run(
        cmd,
        env=A.isolation.environment(),
        cwd=directory.parent,
        timeout=30,
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        preexec_fn=A.host.limits,
    )
    if result.returncode or len(result.stdout) > 16384:
        return dict(state="failed", exit=result.returncode)
    obs = json.loads(result.stdout)
    hit = obs.pop("hit")
    obs.update(
        peak_kib=rss_kib(obs.pop("rss")),
        state="hit" if hit else "inconclusive" if obs["gap"] else "negative",
    )
    return obs


def combine(members):
    states = {item["state"] for item in members.values()}
    state = next(
        x
        for x in ("hit", "failed", "inconclusive", "negative", "unsupported")
        if x in states
    )
    return dict(
        state=state,
        members=members,
        gap=any(x.get("gap") or x["state"] == "failed" for x in members.values()),
        peak_kib=max((x.get("peak_kib", 0) for x in members.values()), default=0)
        or None,
    )


def full(case, directory, base):
    env = {**A.isolation.environment(), "HOME": str(base)}
    result = subprocess.run(
        [
            sys.executable,
            "-IB",
            "-c",
            FULL,
            str(base / "app"),
            "--full",
            "--model",
            str(directory),
        ],
        cwd=base,
        env=env,
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        timeout=90,
    )
    if result.returncode not in (0, 10, 20, 30):
        return dict(state="failed", exit=result.returncode)
    peaks = json.loads(result.stdout.splitlines()[-1])
    path = max((base / "reports").glob("*.json"), key=lambda p: int(p.stem))
    report = json.loads(path.read_bytes())
    (model,) = report["models"]
    require(
        report["mode"] == "full"
        and model["reuse"] == "fresh attempt"
        and report["summary"]["exit"] == result.returncode
    )
    (a,) = [
        item for item in model["artifacts"] if Path(item["path"]).name == case["target"]
    ]
    codes = sorted({x["id"] for x in model["findings"]})
    prop = case["property"]
    accepted = {"LMSCA-" + F.PROPERTIES[prop][2]}
    if prop == "instruction":
        accepted.add("LMSCA-TPL-002")
    hit = bool(accepted.intersection(codes))
    checks = a.get("checks", {})
    covered = bool(
        {
            "instruction": checks.get("Radar AST") == "ran",
            "digest": a.get("provenance", {}).get("expected")
            == case["reference"][case["target"]],
            "overlap": checks.get("structure"),
            "overlay": checks.get("structure"),
            "elf_marker": checks.get("structure")
            and a.get("sha256") == case["sha256"][case["target"]],
            "nonfinite": a.get("numeric", {}).get("mode") == "FULL",
        }[prop]
    )
    gap = model["incomplete"] or (not covered and not hit)
    return dict(
        state="hit" if hit else "inconclusive" if gap else "negative",
        gap=gap,
        decision=model["decision"],
        exit=result.returncode,
        codes=codes,
        fingerprint_bytes=report["summary"]["hashed_bytes"],
        peak_kib=max(map(rss_kib, peaks)),
    )


def execute(tool, case, directory, base, repeat):
    if tool == "MAVRIS":
        return full(case, directory, base)
    if tool == "Union":
        order = CONDITIONS[:2]
        return combine(
            {t: single(t, case, directory) for t in (order[::-1] if repeat else order)}
        )
    return single(tool, case, directory)


def run(base):
    frozen = (HERE / "cases.json").read_bytes()
    require(F.sha(frozen) == PIN and F.manifest().encode() == frozen)
    require(
        not A.host.unsupported(A.host.environment())
        and A.dependency_status()["state"] == "matched"
    )
    capabilities = A.isolation.capabilities(30)
    require(capabilities["state"] == "ready")
    for folder in ("app", "rules", "reports", "requirements"):
        (base / folder).mkdir()
    for path in [
        *ROOT.glob("app/*.py"),
        ROOT / "rules/radar.yar",
        ROOT / "rules/seed.json",
        ROOT / "requirements.lock",
        ROOT / "requirements/cp312-linux-arm64.lock",
    ]:
        shutil.copyfile(path, base / path.relative_to(ROOT))
    config = (ROOT / "config.example.toml").read_text()
    for case, files in F.cases():
        directory = base / case["case"]
        directory.mkdir()
        for name, data in files.items():
            (directory / name).write_bytes(data)
            config += f'\n[references.{json.dumps(str(directory / name))}]\nsha256="{case["reference"][name]}"\nsource="frozen synthetic reference"\n'
    (base / "config.toml").write_text(config)
    print(
        json.dumps(
            dict(
                manifest=PIN,
                host=A.host.environment(),
                isolation=capabilities["provider"],
                versions={
                    k: A.version(k)
                    for k in (
                        "modelaudit",
                        "gguf-radar",
                        "safetensors",
                        "yara-python",
                        "numpy",
                        "gguf",
                    )
                },
                mavris=A.APP,
                lock=A.dependency_status()["sha256"],
            )
        ),
        flush=True,
    )
    for repeat in (False, True):
        for i, (case, files) in enumerate(F.cases()):
            directory = base / case["case"]
            j = i % 4
            order = CONDITIONS[j:] + CONDITIONS[:j]
            for tool in order[::-1] if repeat else order:
                require(
                    {p.name: F.sha(p.read_bytes()) for p in directory.iterdir()}
                    == case["sha256"]
                )
                start = time.perf_counter_ns()
                try:
                    row = execute(tool, case, directory, base, repeat)
                except subprocess.TimeoutExpired:
                    row = dict(state="failed", timeout=True)
                elapsed = (time.perf_counter_ns() - start) // 1000
                require(
                    {p.name: F.sha(p.read_bytes()) for p in directory.iterdir()}
                    == case["sha256"]
                )
                print(
                    json.dumps(
                        dict(
                            case=case["case"],
                            condition=tool,
                            repeat=repeat,
                            input_bytes=sum(map(len, files.values())),
                            elapsed_us=None
                            if row["state"] == "unsupported"
                            else elapsed,
                            **row,
                        )
                    ),
                    flush=True,
                )


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp).resolve())
