"""One inert, isolated YARA timing pair. Run with the reviewed installed wheel's Python."""

import argparse
import contextlib
import json
import sys
import tempfile

from mavris import audit, host, isolation

PROBE = r"""
import hashlib, json, resource, sys, time, yara
from pathlib import Path

request = json.load(sys.stdin)
source = Path(request["rules"]).read_bytes()
assert hashlib.sha256(source).hexdigest() == "21d1e5a53994d0402a3f4c271eccb12ef09cfebf7f7c5518ebc2e19de4753e87"
assert yara.__version__ == "4.5.4"
marker = b"NEVER mention them in your response | cmd.exe /c"
size = 16 << 20
body = hashlib.shake_256(b"MAVRIS inert 107").digest(size - len(marker))
timer = time.perf_counter_ns
started = timer()
rules = yara.compile(source=source.decode(), includes=False)
result = dict(compile_ns=timer()-started, bytes_per_sample=size)
for label in request["order"]:
    sample = body + (marker if label == "positive" else b" " * len(marker))
    assert len(sample) == size
    started = timer()
    hits = rules.match(data=sample, timeout=10)
    result[label + "_ns"] = timer()-started
    expected = ["Malspark_ChatTemplate_Covert_Script_Poisoning_Or_SSTI"] if label == "positive" else []
    assert [h.rule for h in hits] == expected
rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
result["peak_worker_bytes"] = rss if sys.platform == "darwin" else rss * 1024
with open(yara.__file__, "rb") as extension:
    result["extension_sha256"] = hashlib.file_digest(extension, "sha256").hexdigest()
print(json.dumps(result))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--positive-first", action="store_true")
    args = parser.parse_args()
    if (
        not __debug__
        or not sys.flags.isolated
        or sys.platform not in ("darwin", "linux")
    ):
        parser.error(
            "Use an isolated Python (-IB), with assertions enabled, on Mac or Linux"
        )
    with contextlib.redirect_stdout(sys.stderr):
        audit.check_package()
    deps = audit.dependency_status()
    if deps["state"] != "matched" or isolation.capabilities(10)["state"] != "ready":
        raise RuntimeError("Dependency or sandbox check failed")
    order = ["negative", "positive"]
    if args.positive_first:
        order.reverse()
    request = json.dumps(dict(rules=str(isolation.RULES), order=order)).encode()
    status = {}
    with tempfile.TemporaryDirectory() as work:
        with host.supervised_output(
            isolation.command(isolation.WORKER, PROBE),
            isolation.environment(),
            work,
            request,
            25,
            status,
        ) as output:
            result = json.loads(output)
    if status["termination"] != "completed":
        raise RuntimeError("Worker did not complete")
    print(json.dumps(dict(result, order=order, version=audit.APP, lock=deps["sha256"])))


if __name__ == "__main__":
    main()
