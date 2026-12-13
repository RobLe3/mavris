"""Non-model scanner controls. No remote connection or user files."""

import os, subprocess, sys, tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
import isolation


def run(sandbox, script, target, other):
    cmd = (
        isolation.command(target, script)
        if sandbox
        else [sys.executable, "-IB", "-c", script]
    )
    return subprocess.run(
        [*cmd, str(target), str(other)],
        cwd=target.parent,
        timeout=8,
        env=isolation.environment(),
        capture_output=True,
    )


with tempfile.TemporaryDirectory() as d:
    p = Path(d).resolve() / 'marker = " 雪'
    p.write_text("test")
    p.chmod(0o600)
    q = p.parent / "unrelated"
    q.write_text("private marker")
    basic = """from pathlib import Path
import sys,os,socket
assert Path(sys.argv[1]).read_text()=="test"
assert os.getenv("MAVRIS_TEST_MARKER") is None
q=Path(sys.argv[2])
"""
    os.environ["MAVRIS_TEST_MARKER"] = "inert"
    for label, action in [
        ("other file read", 'assert q.read_text()=="private marker"'),
        ("input open for update", 'Path(sys.argv[1]).open("r+b").close()'),
        ("permission change", "Path(sys.argv[1]).chmod(0o640)"),
        ("write", 'q.with_suffix(".out").write_text("inert")'),
        ("loopback bind", 's=socket.socket();s.bind(("127.0.0.1",0));s.close()'),
        ("fork", "pid=os.fork();os._exit(0) if not pid else os.waitpid(pid,0)"),
    ]:
        code = (
            basic
            + "try:\n    "
            + action
            + "\nexcept PermissionError:\n    print('denied')\nelse:\n    print('allowed')"
        )
        for confined in (False, True):
            r = run(confined, code, p, q)
            if r.returncode or r.stdout.strip() != (
                b"denied" if confined else b"allowed"
            ):
                raise RuntimeError(f"control failed: {label}, sandbox={confined}")
            if label == "permission change":
                expected_mode = 0o600 if confined else 0o640
                if p.stat().st_mode & 0o777 != expected_mode:
                    raise RuntimeError("unexpected marker permissions")
                p.chmod(0o600)
            if p.read_bytes() != b"test":
                raise RuntimeError("marker modified")
            if label == "write":
                out = q.with_suffix(".out")
                if not confined:
                    out.unlink()
                elif out.exists():
                    raise RuntimeError("unexpected write")
        print(
            label + ": allowed outside, denied inside; selected read succeeded in both"
        )
    print(
        "Synthetic environment marker not inherited. No outbound connection attempted."
    )
