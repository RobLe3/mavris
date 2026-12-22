"""Local Xcode check of individual offline setup processes, never system-wide."""

import argparse
import errno
import importlib.util
import socket
import json
from collections import Counter
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
import offline_cli

# The child inherits neither the operator's state nor the trace output path
# as its home. Refuse to run if the profiler changed the requested HOME.
START = """
import os,sys,runpy
sys.stderr=sys.stdout
from pathlib import Path
home=Path(sys.argv.pop(1))
assert __debug__ and sys.flags.isolated and Path.home()==home
os.chdir(home)
os.umask(0o077)
print("parent-pid", os.getpid(), flush=True)
"""
CONTROL = """
import errno,socket,subprocess
with socket.socket() as listener:
    listener.settimeout(4)
    listener.bind(("127.0.0.1",0))
    address=listener.getsockname()
    with socket.socket() as failed:
        failed.settimeout(0.5)
        assert failed.connect_ex(address) in (errno.ECONNREFUSED,errno.EAGAIN,errno.ETIMEDOUT)
    listener.listen(2)
    with socket.create_connection(address, timeout=2):
        listener.accept()[0].close()
    subprocess.run([sys.executable,"-IB","-c",
        "import socket,sys;socket.create_connection(('127.0.0.1',int(sys.argv[1])),2).close()",
        str(address[1])],check=True,timeout=6)
    listener.accept()[0].close()
with socket.socket(type=socket.SOCK_DGRAM) as udp:
    udp.settimeout(2)
    udp.bind(("127.0.0.1",0))
    udp.sendto(b"fixture",udp.getsockname())
    assert udp.recv(10)==b"fixture"
"""
SANDBOX = ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)"]
DENIED = """
import errno,socket
with socket.socket() as test:
    test.settimeout(1)
    assert test.connect_ex(("127.0.0.1",1)) in (errno.EPERM, errno.EACCES)
"""
BOOTSTRAP = """
import ensurepip,hashlib,importlib.util
assert Path(sys.prefix).resolve().is_relative_to(home)
assert sys.prefix!=sys.base_prefix and importlib.util.find_spec("pip") is None
assert os.environ["PIP_CONFIG_FILE"] == os.devnull
os.environ["VIRTUAL_ENV"]=sys.prefix
os.chdir(sys.prefix)
bundle=Path(ensurepip.__file__).parent/"_bundled"/("pip-"+ensurepip.version()+"-py3-none-any.whl")
assert hashlib.sha256(bundle.read_bytes()).hexdigest()==sys.argv[1]
sys.argv=["ensurepip","--upgrade","--default-pip"]
"""
# Exercise the standard library's wheel selection and arguments, without
# evaluating command strings. Replay the pip step in the traced process.
REPLAY = """
def run_bootstrap(args, additional_paths):
    (selected,)=map(Path,additional_paths)
    assert selected.name==bundle.name and selected.read_bytes()==bundle.read_bytes()
    assert args==["install","--no-cache-dir","--no-index","--find-links",
                  str(selected.parent),"--upgrade","pip"]
    sys.path.insert(0,str(selected))
    sys.argv=["pip",*args]
    print("verified-bootstrap",flush=True)
    runpy.run_module("pip",run_name="__main__",alter_sys=True)
    return 0
ensurepip._run_pip=run_bootstrap
"""
PIP_HOOK = """
if sys.argv[0] in ("pip","ensurepip","scanner"):
    install="install" in sys.argv[1:] or sys.argv[0]!="pip"
    expected_module=("pip._vendor." if sys.argv[0]!="scanner" else "")+"urllib3.util.connection"
    events=[]
    def record(event,args):
        if not event.startswith("socket."):
            return
        frame=sys._getframe(1)
        while frame and frame.f_code.co_name!="_has_ipv6":
            frame=frame.f_back
        vendor=frame and frame.f_globals.get("__name__")==expected_module
        events.append((event,bool(vendor),args[1:]))
    sys.addaudithook(record)
"""
MODULE = (
    """
assert os.environ["PIP_CONFIG_FILE"] == os.devnull
sys.argv=sys.argv[1:]
"""
    + PIP_HOOK
    + """
runpy.run_module(sys.argv[0],run_name="__main__",alter_sys=True)
"""
)
SEED = BOOTSTRAP + 'runpy.run_module("ensurepip",run_name="__main__",alter_sys=True)'
SEED_PIP = BOOTSTRAP + PIP_HOOK + REPLAY + "ensurepip._main()"
SETUP = """
sys.argv=sys.argv[1:]
runpy.run_path(sys.argv[0],run_name="__main__")
"""
DOCTOR = """
assert Path(sys.prefix).resolve().is_relative_to(home)
sys.argv=["mavris","--doctor"]
runpy.run_module("mavris",run_name="__main__",alter_sys=True)
"""
END = """
if "events" in globals():
    import socket
    expected=[
        ("socket.__new__",True,(socket.AF_INET6,socket.SOCK_STREAM,0)),
        ("socket.bind",True,(("::1",0),)),
    ]
    assert events == (expected if install else [])
    print("urllib3-loopback-probe" if install else "pip-no-sockets",flush=True)
print("parent-complete",flush=True)
"""
EVENTS = {"socket", "connect", "connectx", "sendto", "sendmsg", "sendmsg_x"}


def check_worker(events):
    # Xcode's syscall-return columns are the return value and errno.
    # Require the caller, family, type, descriptor pairing and denial;
    # neither an unsuccessful IP connect nor an arbitrary local one qualifies.
    assert len(events) == 6
    for index in (0, 2, 4):
        create, action = events[index : index + 2]
        name, domain, kind, fd, error, caller = create
        assert name == "socket" and error == 0 and fd >= 0
        op, used, _, _, denied, origin = action
        assert used == fd and denied == errno.EPERM
        if index < 4:
            assert (domain, kind, op) == (socket.AF_UNIX, socket.SOCK_DGRAM, "connect")
            assert caller == origin == "_simple_asl_connect_once"
        else:
            assert (domain, kind, op) == (socket.AF_INET6, socket.SOCK_STREAM, "bind")
            assert (caller, origin) == ("sock_initobj_impl", "sock_bind")


def counts(xml, pid, *, worker=False):
    """Resolve Instruments IDs locally. Never publish paths, stacks or arguments."""
    names, processes = {}, {}
    total = Counter()
    fields, events = {}, []

    def lookup(node):
        return fields[node.get("ref") or node.attrib["id"]]

    for _, item in ET.iterparse(xml):
        if worker and item.get("id"):
            key = item.attrib["id"]
            if item.tag in ("syscall-arg", "syscall-return"):
                fields[key] = item.get("fmt")
            elif item.tag == "frame":
                fields[key] = item.get("name")
            elif item.tag == "tagged-backtrace":
                fields[key] = lookup(item[1]) if len(item) > 1 else None
        if item.tag == "process" and item.get("id"):
            processes[item.attrib["id"]] = int(item.findtext("pid"))
        if item.tag == "syscall" and item.get("id"):
            names[item.attrib["id"]] = item.attrib["fmt"]
        if item.tag != "row":
            continue
        assert item[2].tag == "syscall" and item[4].tag == "process"
        assert processes[item[4].get("ref") or item[4].attrib["id"]] == pid
        name = names[item[2].get("ref") or item[2].attrib["id"]]
        name = name.removeprefix("sys_").removesuffix("_nocancel")
        total[name] += 1
        if worker and name in ("socket", "bind", "connect"):
            assert item[13].tag == "tagged-backtrace"
            events.append(
                (
                    name,
                    int(lookup(item[7]), 16),
                    int(lookup(item[8]), 16) if name == "socket" else None,
                    int(lookup(item[11]), 16),
                    int(lookup(item[12]), 16),
                    lookup(item[13]),
                )
            )

        item.clear()
    assert total["open"] and total["read"] and total["write"]
    if worker:
        try:
            check_worker(events)
        except AssertionError:
            print(
                "Scanner import trace requires review; no offline clearance.",
                flush=True,
            )
            raise
    return total


def trace(stage, home, python, body, *args, worker=None):
    with tempfile.TemporaryDirectory(dir=home.parent) as tmp:
        folder = Path(tmp)
        output = folder / "stdout"
        archive = folder / "target.trace"
        xml = folder / "calls.xml"
        env = dict(
            PATH="/usr/bin:/bin",
            HOME=str(folder),
            DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer",
        )

        def xc(*options):
            result = subprocess.run(
                ["/usr/bin/xcrun", "xctrace", *options],
                cwd=folder,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=250,
            )
            if result.returncode:
                raise RuntimeError(
                    f"{stage} xctrace {options[0]} failed: {result.returncode}"
                )

        prefix = SANDBOX if body in (DENIED, MODULE, SEED, SEED_PIP) else []
        variables = {"HOME": str(home), "PIP_CONFIG_FILE": "/dev/null"}
        if worker:
            prefix, variables = worker
        options = [
            opt
            for key, value in variables.items()
            for opt in ("--env", key + "=" + value)
        ]
        xc(
            "record",
            "--no-prompt",
            "--instrument",
            "System Call Trace",
            "--time-limit",
            "180s",
            "--output",
            archive,
            "--target-stdout",
            output,
            *options,
            "--launch",
            "--",
            *prefix,
            python,
            "-IB",
            "-c",
            START
            + "try:\n"
            + "".join("    " + s + "\n" for s in body.splitlines())
            + "except SystemExit as exc:\n    if exc.code not in (0,None):raise\n"
            + END,
            variables["HOME"],
            *args,
        )
        lines = output.read_bytes().splitlines(keepends=True)
        assert (
            lines[0].startswith(b"parent-pid ")
            and lines[-1].strip() == b"parent-complete"
        ), stage
        pid = int(lines[0].split()[1])
        xc(
            "export",
            "--input",
            archive,
            "--xpath",
            '/trace-toc/run[@number="1"]/data/table[@schema="syscall"]',
            "--output",
            xml,
        )
        calls = counts(xml, pid, worker=bool(worker))
        observed = {key: calls[key] for key in sorted(EVENTS) if calls[key]}
        print(
            stage,
            calls.total(),
            "parent calls;",
            observed,
            "bind:",
            calls["bind"],
            flush=True,
        )
        if worker:
            assert lines[-2].strip() == b"urllib3-loopback-probe"
            assert observed == {"socket": 3, "connect": 2} and calls["bind"] == 1
        elif body == CONTROL:
            assert observed == {"socket": 4, "connect": 2, "sendto": 1}
            assert calls["accept"] == 2  # child connected but was not traced
        elif body == DENIED:
            assert observed == {"socket": 1, "connect": 1}
        elif body == SEED_PIP or (
            body == MODULE and args[0] == "pip" and "install" in args[1:]
        ):
            if body == SEED_PIP:
                assert b"verified-bootstrap" in [line.strip() for line in lines]
            assert lines[-2].strip() == b"urllib3-loopback-probe"
            assert observed == {"socket": 1} and calls["bind"] == 1
        else:
            if body == MODULE and args[0] == "pip":
                assert lines[-2].strip() == b"pip-no-sockets"
            assert not observed and not calls["bind"], (
                "Unexpected socket or egress event: review locally"
            )
        return b"".join(lines[1:-1])


def bootstrap(scratch):
    import ensurepip
    import hashlib
    import zipfile

    name = "pip-" + ensurepip.version() + "-py3-none-any.whl"
    bundle = Path(ensurepip.__file__).parent / "_bundled" / name
    # Compare against this interpreter's bundled wheel, not an upstream attestation.
    digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
    print("Interpreter bootstrap:", name, digest, flush=True)
    for stage, body in (("ensurepip", SEED), ("bootstrap-pip", SEED_PIP)):
        target = scratch / stage
        subprocess.run(
            [*SANDBOX, sys.executable, "-IB", "-m", "venv", "--without-pip", target],
            check=True,
            timeout=30,
            cwd=scratch,
            env=dict(HOME=str(scratch), PATH="/usr/bin:/bin"),
        )
        trace(stage, scratch, target / "bin/python", body, digest)
        site = target / "lib/python3.12/site-packages"
        assert (site / f"pip-{ensurepip.version()}.dist-info/RECORD").is_file()
        assert (target / "bin/pip").is_file()
        with zipfile.ZipFile(bundle) as archive:
            members = [
                m
                for m in archive.namelist()
                if m.startswith("pip/") and not m.endswith("/")
            ]
            assert members and all(
                (site / m).read_bytes() == archive.read(m) for m in members
            )
            print(stage, len(members), "pip package files matched", flush=True)


def provision(installer):
    # Test the verified archive's provisioning calls in another disposable
    # environment. No changes to the archive, installer or installed modules.
    spec = importlib.util.spec_from_file_location("offline_setup", installer)
    setup = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(setup)
    assert setup.BUNDLE_ONLY
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp).resolve()
        target = scratch / "environment"
        python = target / "bin/python"
        stages = iter(
            [
                ("venv", sys.executable, "venv", target),
                ("install wheels", python, "pip", "install"),
                ("check wheels", python, "pip", "check"),
            ]
        )

        def observe_command(cmd, cwd, home):
            stage, interpreter, module, action = next(stages)
            assert cwd == home == scratch
            assert cmd[:3] == SANDBOX
            assert cmd[3:7] == [interpreter, "-IB", "-m", module]
            assert action in cmd[7:]
            trace(stage, scratch, interpreter, MODULE, *cmd[6:])

        setup.execute = observe_command
        trace("restricted before", scratch, sys.executable, DENIED)
        bootstrap(scratch)
        setup.provision(
            target, setup.LOCKS["darwin"], setup.ROOT / "wheels", scratch, True
        )
        assert next(stages, None) is None
        trace("restricted after", scratch, sys.executable, DENIED)


def scanner_imports(home, python):
    # Derive the sandbox parameters from this installation. Never import
    # a model or let a trace input supply the Python program.
    probe = "import yara,gguf_radar.hf_scanner,modelaudit.scanners.safetensors_scanner,gguf,safetensors,numpy,onnx"
    info = subprocess.run(
        [
            python,
            "-IB",
            "-c",
            """
import json,sys
from mavris import isolation as mod
assert ('"'+sys.argv[1]+'"') in mod.WORKER.with_name("audit.py").read_text()
print(json.dumps([mod.command(mod.WORKER,sys.argv[1]),mod.environment()]))
""",
            probe,
        ],
        cwd=home,
        env=dict(HOME=str(home), PATH="/usr/bin:/bin"),
        timeout=10,
        capture_output=True,
        check=True,
    )
    command, env = json.loads(info.stdout)
    assert command[0] == SANDBOX[0] and command[-6] == "-p"
    assert "(deny network*)" in command[-5]
    assert Path(command[-4]).resolve() == python.resolve()
    assert command[-3:] == ["-IB", "-c", probe]
    assert env["HOME"] == "/var/empty"
    body = (
        """
assert os.environ["HF_HUB_OFFLINE"]=="1"
assert os.environ["PROMPTFOO_DISABLE_TELEMETRY"]=="1"
assert os.environ["NO_ANALYTICS"]=="1"
sys.argv=["scanner"]
"""
        + PIP_HOOK
        + probe
    )
    trace("scanner imports", home, python, body, worker=(command[:-4], env))


def observe(stage, home, installer):
    if stage == "install":
        trace("before", home, sys.executable, CONTROL)
        provision(installer)
        return trace(stage, home, sys.executable, SETUP, installer, "--yes")
    assert stage == "doctor"
    python = home / ".local/lib/mavris-wheels/current/bin/python"
    result = trace(stage, home, python, DOCTOR)
    scanner_imports(home, python)
    trace("after", home, sys.executable, CONTROL)
    return result


if __name__ == "__main__":
    if not __debug__ or sys.platform != "darwin" or not sys.flags.isolated:
        raise RuntimeError("Run on Mac using python3.12 -IB with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("sha256")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        offline_cli.exercise(
            args.archive.resolve(strict=True),
            args.sha256,
            Path(tmp).resolve(),
            False,
            observe=observe,
        )
