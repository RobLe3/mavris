"""Offline inert checks only. No plugin loading or production rule activation."""

import argparse
import hashlib
from importlib.metadata import distribution
import json
from pathlib import Path
import sqlite3
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))
import audit as A

CANDIDATES = ROOT / "signatures/candidates"
RULE = CANDIDATES / "credential-transfer.experimental.yar"
RULE_SHA = "eeac364075304b07e760882a09adaf7084c4c7ece3664669ed67c187abe4b477"
BERT_SHA = "89e5e5098b98a206c8835c6c00b52b40d6d078a5994c40f300f98173969137c2"
PROBE = """
import sys,json,time,resource,hashlib,yara
from pathlib import Path
src=Path(sys.argv[1]).read_bytes()
if hashlib.sha256(src).hexdigest()!=sys.argv[2]:
    raise ValueError()
start=time.perf_counter_ns()
rules=yara.compile(source=src.decode("ascii"),includes=False,error_on_warning=True)
compiled=time.perf_counter_ns()-start
credential=b"/proc/1/environ"
destination=b"huggingface.co/api/models/ /commit/"
positive=credential+b" "+destination
fixtures={
"positive":(True,positive),
"second":(True,b"serviceaccount/token "+destination),
"credential":(False,credential),
"destination":(False,destination),
"partial":(False,credential+b" /commit/"),
"tool_template":(False,b"{% if tools %}Available tools: {{ tools }}{% endif %}"),
"config":(False,b'{"model_type":"bert","architectures":["BertModel"]}'),
"adapter":(False,b'{"peft_type":"LORA"}'),
"tokenizer":(False,b'{"added_tokens":[]}'),
"gguf_template":(False,b"{{ bos_token }}{% for message in messages %}{{ message.content }}{% endfor %}"),
"mlx":(False,b'{"model_type":"llama","quantization":{"group_size":64,"bits":4}}'),
"architecture":(False,b"class Model(BaseModel): config_class = CustomConfig"),
"converter":(False,b"writer.add_tensor(name, array.astype(dtype))"),
"benchmark":(False,b"elapsed = end - start; throughput = tokens / elapsed"),
"network_client":(False,b"client.get('https://huggingface.co/api/models/example/test/commit/main')"),
"documentation":(False,b"These are unrelated marker examples: "+positive),
"alternative":(True,b"serviceaccount/token huggingface.co/api/models/ /commits/"),
"limit":(True,positive.ljust(8388608)),
"over_limit":(None,positive.ljust(8388609)),
}
if sys.argv[3]=="reference":
    fixtures["hf_client"]=(False,Path(sys.prefix,"lib/python3.12/site-packages/huggingface_hub/hf_api.py").read_bytes())
    fixtures["bert"]=(False,sys.stdin.buffer.read(1<<20))
    if hashlib.sha256(fixtures["bert"][1]).hexdigest()!=sys.argv[4]:
        raise ValueError()
out={}
for name,(expected,data) in fixtures.items():
    if len(data)>8388608:
        out[name]=[expected,None,0,0]
        continue
    start=time.perf_counter_ns()
    hit=bool(rules.match(data=data,timeout=2))
    out[name]=[expected,hit,len(data),time.perf_counter_ns()-start]
rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
print(json.dumps(dict(version=yara.__version__,compile_ns=compiled,peak_kib=rss//1024 if sys.platform=="darwin" else rss,results=out)))
"""


def check_json():
    raw = (CANDIDATES / "supplement-v1.pending.json").read_bytes()
    # Local equality check only. Neither this nor a simulated match approves a rule.
    pack = A.indicators.validate(raw, hashlib.sha256(raw).hexdigest())
    seed = json.loads((ROOT / "rules/seed.json").read_bytes())
    assert len(pack["indicators"]) == 23 and not set(seed["hashes"]).intersection(
        r["value"] for r in pack["indicators"]
    )
    with sqlite3.connect(":memory:") as db:
        assert A.indicators.current(db) is None
        for rule in pack["indicators"]:
            artifact = {"format": "unknown", "sha256": "0" * 64}
            refs = {}
            if rule["type"] == "repository":
                refs["repo"] = rule["value"]
            else:
                assert rule["type"] == "artifact_sha256"
                artifact["sha256"] = rule["value"]
            hits = list(A.indicators.matches(artifact, refs, {}, {"supplement": pack}))
            assert len(hits) == 1 and hits[0][1] == rule
            expected = "BLOCK" if rule["id"].startswith("rapid7-") else "REVIEW"
            assert hits[0][-1] == expected
        assert not list(
            A.indicators.matches(
                {"format": "unknown", "sha256": "0" * 64}, {}, {}, {"supplement": pack}
            )
        )
        assert A.indicators.current(db) is None
        # Exercise only this ephemeral database. The pin is a test input,
        # not independent evidence of publisher identity or approval.
        path = CANDIDATES / "supplement-v1.pending.json"
        pin = hashlib.sha256(raw).hexdigest()
        for _ in range(2):
            assert A.indicators.install(db, path, pin, A.now()) == {
                **pack,
                "digest": pin,
            }
        assert db.execute("SELECT COUNT(*) FROM indicator_updates").fetchone()[0] == 1
        try:
            A.indicators.install(db, path, "0" * 64, A.now())
        except A.indicators.RuleError:
            pass
        else:
            raise AssertionError("incorrect digest accepted")
        assert A.indicators.current(db) == {**pack, "digest": pin}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bert-source", type=Path)
    args = parser.parse_args()
    check_json()
    assert A.dependency_status()["state"] == "matched"
    assert A.isolation.capabilities(30)["state"] == "ready"
    assert hashlib.sha256(RULE.read_bytes()).hexdigest() == RULE_SHA
    data = None
    if args.bert_source:
        assert distribution("huggingface_hub").version == "2.7.0"
        with A.host.read_file(args.bert_source) as stream:
            data = stream.read((1 << 20) + 1)
        assert hashlib.sha256(data).hexdigest() == BERT_SHA
    cmd = [
        *A.isolation.command(RULE, PROBE),
        str(RULE),
        RULE_SHA,
        "reference" if data else "synthetic",
        BERT_SHA,
    ]
    with (
        tempfile.TemporaryDirectory() as work,
        A.host.supervised_output(
            cmd, A.isolation.environment(), work, data, 15, {}
        ) as output,
    ):
        metrics = json.loads(output)
    print(json.dumps(metrics))
    assert metrics["results"]["over_limit"] == [None, None, 0, 0]
    deviations = {
        name
        for name, (expected, hit, _, _) in metrics["results"].items()
        if expected != hit
    }
    assert deviations == {"documentation", "alternative"}


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions")
    main()
