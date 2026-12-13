"""Non-model controls for the installed macOS scanner profile. No remote connection."""

import os, subprocess, sys, tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
import audit


def run(sandbox, script, p):
    cmd = [sys.executable, "-IB", "-c", script, str(p)]
    if sandbox:
        cmd = ["/usr/bin/sandbox-exec", "-p", audit.PROFILE, *cmd]
    return subprocess.run(
        cmd,
        cwd=audit.BASE,
        timeout=8,
        env={"HOME": "/var/empty", "PATH": "/usr/bin:/bin"},
        capture_output=True,
    ).returncode


with tempfile.TemporaryDirectory() as d:
    p = Path(d) / "marker"
    write = "from pathlib import Path;import sys;Path(sys.argv[1]).write_text('test')"
    read = "from pathlib import Path;import sys;assert Path(sys.argv[1]).read_text()=='test'"
    bind = "import socket;s=socket.socket();s.bind(('127.0.0.1',0));s.close()"
    assert run(False, write, p) == 0
    assert run(True, read, p) == 0
    p.unlink()
    assert run(True, write, p) != 0 and not p.exists()
    print(
        "Positive controls: normal write, sandbox read. Negative control: sandbox marker write denied."
    )
    assert run(False, bind, p) == 0
    assert run(True, bind, p) != 0
    print(
        "Positive control: local ephemeral bind. Negative control: sandbox bind denied. No outbound connection attempted."
    )
