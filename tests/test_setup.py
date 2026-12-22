"""Inert negative controls for setup pins, network choice and removal boundaries."""

import os
from pathlib import Path
import sys
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch
import json

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import setup

sys.path.insert(0, str(Path(__file__).resolve().parent))
import offline_cli


class SetupTests(unittest.TestCase):
    def test_mac_provisioning_event_sequence(self):
        # Replay synthetic audit events only. No installer or sandbox is started.
        from mac_offline_controls import DRIVER, SANDBOX

        prefix = [*SANDBOX, "/fixture/python", "-IB", "-m"]
        create = [*prefix, "venv", "fixture"]
        pip = [*prefix, "pip", "--isolated", "--disable-pip-version-check", "--no-cache-dir"]
        install = [*pip, "install", "--no-index", "--only-binary=:all:", "--require-hashes"]
        check = [*pip, "check"]
        doctor = ["/fixture/bin/mavris", "--doctor"]
        valid = [create, install, check, doctor, doctor]
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "events.py"
            for case, events in enumerate((
                valid,
                [create[3:], *valid[1:]],
                [create, install[:-1], *valid[2:]],
                [create, install, check[3:], doctor, doctor],
                [create, check, install, doctor, doctor],
                valid[:-1],
                [*valid, doctor],
            )):
                with self.subTest(case=case):
                    fixture.write_text(
                        f"import sys\nfor cmd in {events!r}:\n"
                        "    sys.audit('subprocess.Popen', cmd[0], cmd, None, None)\n"
                    )
                    driver = f"profile={SANDBOX!r}\n" + DRIVER
                    result = subprocess.run(
                        [sys.executable, "-IB", "-c", driver, fixture],
                        capture_output=True, timeout=5,
                    )
                    self.assertEqual(result.returncode == 0, case == 0)
                    if case:
                        self.assertIn(b"AssertionError", result.stderr)

    def test_mac_live_provisioning_controls(self):
        from mac_offline_controls import check_events

        outbound = "Sandbox: Python({}) deny(1) network-outbound remote:*:1234\nmarker"
        bind = "Sandbox: Python(21) deny(1) network-bind local:*:0\nmarker"
        before = [outbound.format(i) + "before" for i in range(1, 7)]
        after = [outbound.format(i) + "after" for i in range(7, 13)]
        events = before + [bind + "venv", bind + "install"] + after
        check_events(events, "marker")
        for changed in (
            events[:-1],
            [events[1]] + events[1:],
            events[:6] + events[7:],
            before + [outbound.format(22) + "venv"] + events[7:],
            before + [bind.replace("*:0", "*:443") + "venv"] + events[7:],
            events[:8] + [outbound.format(23) + "check"] + after,
            events + ["unknown"],
        ):
            with self.assertRaises(AssertionError):
                check_events(changed, "marker")

    def test_mac_doctor_log_scope(self):
        from mac_offline_controls import check_doctors

        events = []
        for pid, stage in enumerate(("doctor1control", "doctor1imports", "doctor2control", "doctor2imports"), 1):
            start = f"({pid}) deny(1) network-"
            local = start + "outbound /private/var/run/syslog\nmarker" + stage
            events.extend([
                "Sandbox: python3.12" + local,
                "Sandbox: Python" + local,
                "Sandbox: Python" + start + "bind local:*:0\nmarker" + stage,
            ])
        check_doctors(events, "marker")
        for changed in (
            events[:-1], events + events[:1],
            [x.replace("doctor1", "doctor2") for x in events],
            [x.replace("(2)", "(1)") for x in events],
            [x.replace("/private/var/run/syslog", "remote:*:443") for x in events],
            [x.replace("local:*:0", "local:*:80") for x in events],
        ):
            with self.assertRaises(AssertionError):
                check_doctors(changed, "marker")

    def test_strict_provisioning_needs_explicit_consent(self):
        import io
        import mac_provision_tree as probe

        # Parser only. No archive access, sandbox launches or crash reports.
        args = ["fixture.tar.gz", "0" * 64]
        with patch.object(subprocess, "Popen", side_effect=AssertionError):
            for flags in ([], ["--allow"], ["--allow-helper-crash"]):
                with self.subTest(flags=flags), patch.object(sys, "stderr", io.StringIO()):
                    with self.assertRaises(SystemExit) as exc:
                        probe.parse_args(flags + args)
                    self.assertEqual(exc.exception.code, 2)
            consent = probe.parse_args(["--allow-helper-crashes", *args])
            self.assertTrue(consent.allow_helper_crashes)
            self.assertEqual(consent.archive, Path(args[0]))

    def test_import_trace_requires_denied_local_events(self):
        import errno
        import socket
        import mac_egress

        log = "_simple_asl_connect_once"
        local = [
            ("socket", socket.AF_UNIX, socket.SOCK_DGRAM, 3, 0, log),
            ("connect", 3, None, 0, errno.EPERM, log),
        ]
        probe = [
            ("socket", socket.AF_INET6, socket.SOCK_STREAM, 4, 0, "sock_initobj_impl"),
            ("bind", 4, None, 0, errno.EPERM, "sock_bind"),
        ]
        valid = local + local + probe
        mac_egress.check_worker(valid)
        for row, field, value in (
            (0, 1, socket.AF_INET),
            (1, 4, 0),
            (2, 5, "other"),
            (3, 1, 8),
            (5, 0, "connect"),
            (5, 4, 0),
        ):
            changed = [list(event) for event in valid]
            changed[row][field] = value
            with self.subTest(row=row, field=field), self.assertRaises(AssertionError):
                mac_egress.check_worker(changed)
        for events in (valid[:-1], valid + local):
            with self.assertRaises(AssertionError):
                mac_egress.check_worker(events)

    def test_private_lock_identity(self):
        import fcntl

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "setup.lock"
            with setup.lock(path):
                with self.assertRaises(RuntimeError), setup.lock(path):
                    self.fail("competing lock acquired")
            other = root / "other"
            os.link(path, other)
            with self.assertRaises(RuntimeError), setup.lock(path):
                self.fail("hard link accepted")
            other.unlink()
            path.chmod(0o644)
            with self.assertRaises(RuntimeError), setup.lock(path):
                self.fail("public lock accepted")
            path.chmod(0o600)
            original = fcntl.flock

            def replace(fd, flags):
                original(fd, flags)
                path.rename(other)
                path.touch(mode=0o600)

            with patch.object(fcntl, "flock", replace):
                with self.assertRaises(RuntimeError), setup.lock(path):
                    self.fail("replacement accepted")
            path.unlink()
            path.symlink_to(other)
            with self.assertRaises(OSError), setup.lock(path):
                self.fail("symlink accepted")
            path.unlink()
            other.rename(path)
            with setup.lock(path):
                pass  # Failed acquisition released the original descriptor.

    def test_installed_members_match_only_the_staged_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d).resolve()
            library = home / ".local/lib/mavris-wheels"
            site = library / "release-one/lib/python3.12/site-packages"
            site.mkdir(parents=True)
            (library / "current").symlink_to("release-one")
            row = {"wheel": "fixture.whl"}
            for group, name in (("notices", "LICENSE"), ("native", "dummy.dylib")):
                path = site / name
                path.write_bytes(group.encode())
                row[group] = {name: setup.digest(path)}

            def verify():
                return offline_cli.installed_members(home, {"fixture": row})

            self.assertEqual(verify(), {"notices": 1, "native": 1})
            for name in ("LICENSE", "dummy.dylib"):
                path = site / name
                original = path.read_bytes()
                path.write_bytes(b"!" + original[1:])
                with self.assertRaises(AssertionError):
                    verify()
                path.unlink()
                with self.assertRaises(FileNotFoundError):
                    verify()
                external = home / name
                external.write_bytes(original)
                path.symlink_to(external)
                with self.assertRaises(AssertionError):
                    verify()
                path.unlink()
                external.rename(path)
            self.assertEqual(verify(), {"notices": 1, "native": 1})

    def test_staged_native_notices(self):
        for system, count in (("darwin", 11), ("linux", 9)):
            originals = setup.native_notices(system)
            self.assertEqual(len(originals), count)
            with (
                tempfile.TemporaryDirectory() as tmp,
                patch.object(setup, "ROOT", Path(tmp).resolve()),
                patch.object(setup, "BUNDLE_ONLY", True),
            ):
                inputs = setup.ROOT / "LICENSES"
                inputs.mkdir()
                for checksum, name in (
                    setup.COMMON_NOTICES | setup.PLATFORM_NOTICES[system]
                ).items():
                    member = inputs / (checksum + ".txt")
                    member.write_bytes(originals[name])
                verified = setup.native_notices(system)
                self.assertEqual(verified, originals)
                member.write_bytes(b"changed")
                with self.assertRaisesRegex(RuntimeError, "native notice"):
                    setup.native_notices(system)
                member.unlink()
                with self.assertRaisesRegex(RuntimeError, "native notice"):
                    setup.native_notices(system)
                member.symlink_to(inputs)
                with self.assertRaisesRegex(RuntimeError, "native notice"):
                    setup.native_notices(system)
                release = setup.ROOT / "release"
                release.mkdir()
                share = release / "share"
                share.symlink_to(inputs)
                with self.assertRaisesRegex(RuntimeError, "Unsafe directory"):
                    setup.install_notices(release, verified)
                share.unlink()
                setup.install_notices(release, verified)
                self.assertEqual(
                    {
                        f.name: f.read_bytes()
                        for f in (share / "mavris/licenses").iterdir()
                    },
                    originals,
                )

    def test_setup_command_cancellation(self):
        # Send a real termination request only to the disposable test interpreter.
        control = """import os, signal, sys, threading
sys.path.insert(0,sys.argv[1])
import setup
from pathlib import Path
def cancel():
    os.kill(os.getpid(),signal.SIGTERM)
old = signal.getsignal(signal.SIGTERM)
timer = threading.Timer(1, cancel)
timer.start()
try:
    setup.execute([sys.executable,'-IB','-c',
        'from pathlib import Path; import time; Path("started").touch(); time.sleep(6)'],
        Path.cwd(),Path.cwd(),timeout=4)
except KeyboardInterrupt:
    assert Path('started').exists()
    assert signal.getsignal(signal.SIGTERM)==old
else:
    raise AssertionError('termination ignored')
finally:
    timer.cancel()
    timer.join()
"""
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(
                [sys.executable, "-IB", "-c", control, str(setup.ROOT / "scripts")],
                cwd=d,
                check=True,
                timeout=8,
            )

    def test_setup_command_timeout_terminates_helpers(self):
        import fcntl
        import os
        import time

        # A live helper holds a file lock independently of the direct child.
        # It exits on its own after a short interval even if the test fails.
        helper = """import fcntl, os, time
from pathlib import Path
with open("guard","r+") as f:
    fcntl.flock(f, fcntl.LOCK_EX)
    Path("ready").write_text(str(os.getpgrp()))
    time.sleep(8)
"""
        parent = """import subprocess, sys
subprocess.run([sys.executable, "-IB", "-c", sys.argv[1]], check=True)
"""
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            guard = root / "guard"
            guard.touch()
            marker = root / "ready"
            cmd = [sys.executable, "-IB", "-c", parent, helper]
            with guard.open("r+") as check:
                # Positive control: the same lock must actually detect the helper.
                with subprocess.Popen(
                    [sys.executable, "-IB", "-c", helper], cwd=root
                ) as direct:
                    try:
                        deadline = time.monotonic() + 3
                        while not marker.exists() and time.monotonic() < deadline:
                            time.sleep(0.01)
                        self.assertTrue(marker.exists())
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(check, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    finally:
                        direct.kill()
                marker.unlink()
                with self.assertRaises(subprocess.TimeoutExpired):
                    setup.execute(cmd, root, root, timeout=1.5)
                self.assertNotEqual(int(marker.read_text()), os.getpgrp())
                deadline = time.monotonic() + 1
                while True:
                    try:
                        fcntl.flock(check, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            self.fail("helper survived setup timeout")
                        time.sleep(0.01)
            with self.assertRaises(subprocess.CalledProcessError) as failed:
                setup.execute(
                    [sys.executable, "-IB", "-c", "raise SystemExit(7)"], root, root
                )
            self.assertEqual(failed.exception.returncode, 7)

    def test_missing_python_and_cpu(self):
        for version, cpu in [((3, 11), "arm64"), ((3, 12), "unrecognized")]:
            with (
                patch.object(sys, "version_info", version),
                patch.object(setup.platform, "machine", return_value=cpu),
            ):
                with self.assertRaises(RuntimeError):
                    setup.preflight()

    def test_shell_missing_python_cancel_and_closed_input(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d).resolve()
            for binary, flags, choice, message, prompts in (
                (str(home / "missing"), [], "", "Install CPython", 0),
                (sys.executable, [], "n\n", "Cancelled", 1),
                (sys.executable, [], "", "confirmation required", 1),
                (sys.executable, ["--offline"], "y\n", "Offline wheels missing", 0),
                (sys.executable, ["--offline"], "", "Offline wheels missing", 0),
                (sys.executable, ["--offline", "--wheel", home / setup.WHEEL], "",
                 "Missing or unreadable local wheel", 0),
                (sys.executable, ["--wheel", home / setup.WHEEL], "",
                 "Missing or unreadable local wheel", 0),
                (sys.executable, ["--wheelhouse", setup.ROOT / "install.sh"], "",
                 "Check --wheelhouse directories", 0),
            ):
                proc = subprocess.run(
                    [setup.ROOT / "install.sh", *flags],
                    input=choice,
                    capture_output=True,
                    text=True,
                    cwd=home,
                    timeout=30,
                    env=dict(
                        HOME=str(home), MAVRIS_PYTHON=binary, PATH="/usr/bin:/bin"
                    ),
                )
                self.assertEqual(proc.returncode, 40)
                self.assertIn(message, proc.stderr)
                self.assertNotIn("EOFError", proc.stderr)
                self.assertEqual(proc.stdout.count("[y/N]"), prompts)
                self.assertEqual(list(home.iterdir()), [])

    def test_checkout_dry_run_counts_without_installing(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d).resolve()
            args = [setup.ROOT / "install.sh", "--dry-run", "--wheelhouse", home]
            for flags, code, message in (
                ([], 0, "Local wheels verified: 0. Downloads needed: 96."),
                (["--offline"], 40, "Offline wheels missing: 96 of 96"),
            ):
                proc = subprocess.run(
                    [*args, *flags],
                    input="",
                    capture_output=True,
                    text=True,
                    cwd=home,
                    timeout=30,
                    env=dict(
                        HOME=str(home),
                        MAVRIS_PYTHON=sys.executable,
                        PATH="/usr/bin:/bin",
                    ),
                )
                self.assertEqual(proc.returncode, code)
                self.assertIn(message, proc.stdout + proc.stderr)
                self.assertNotIn("[y/N]", proc.stdout)
                self.assertEqual(list(home.iterdir()), [])

    def test_retained_state_preflight_does_not_create_or_download(self):
        import fcntl

        with tempfile.TemporaryDirectory() as d:
            home = Path(d).resolve()
            parent = "Library/Application Support" if sys.platform == "darwin" else ".local/share"
            state = home / parent / "mavris"
            state.mkdir(mode=0o700, parents=True)
            names = ("audit.lock", "config.toml", "registry.sqlite3")
            for name in names:
                (state / name).touch(mode=0o600)
            args = SimpleNamespace(
                uninstall=False, repair=False, upgrade=False, prefix=None,
                offline=False, wheel=None, wheelhouse=[], yes=True, dry_run=True,
            )
            with (
                patch.object(Path, "home", return_value=home),
                patch.dict(os.environ, {"XDG_DATA_HOME": str(state.parent)}),
                patch.object(setup, "prepare", side_effect=AssertionError("staging")),
                patch.object(setup, "download", side_effect=AssertionError("download")),
            ):
                # Metadata only: dry-run must not open even an empty SQLite fixture.
                setup.install(args)
                for name in names:
                    path = state / name
                    path.unlink()
                    for args.dry_run in (True, False):
                        with self.assertRaisesRegex(RuntimeError, "missing " + name):
                            setup.install(args)
                        self.assertFalse(path.exists())
                        self.assertFalse((home / ".local/lib").exists())
                    path.touch(mode=0o600)
                args.dry_run = True
                with (state / "audit.lock").open() as stream:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    with self.assertRaisesRegex(RuntimeError, "active"):
                        setup.install(args)
                setup.install(args)
                self.assertEqual(sorted(p.name for p in state.iterdir()), sorted(names))
                self.assertTrue(all(not p.stat().st_size for p in state.iterdir()))

    def test_require_non_root_and_complete_python(self):
        with patch.object(setup.os, "geteuid", return_value=0):
            with self.assertRaisesRegex(RuntimeError, "not root"):
                setup.preflight()
        for module in (
            "venv",
            "ensurepip",
            "sqlite3",
            "ssl",
            "ctypes",
            "resource",
            "fcntl",
        ):
            with patch.dict(sys.modules, {module: None}):
                with self.assertRaisesRegex(RuntimeError, "complete CPython"):
                    setup.preflight()

    def test_mac_controls_and_wheel_floor(self):
        for version in ("14.7", "", "15.invalid"):
            with patch.object(setup.platform, "mac_ver", return_value=(version,)):
                with self.assertRaisesRegex(RuntimeError, "YARA"):
                    setup.mac_requirements()
        with (
            patch.object(setup.platform, "mac_ver", return_value=("15.0",)),
            patch.object(Path, "is_file", return_value=True),
        ):
            for missing in ("/usr/bin/sandbox-exec", "/bin/ps", None):
                with patch.object(
                    setup.os, "access", side_effect=lambda p, m: p != missing
                ):
                    if missing:
                        with self.assertRaisesRegex(RuntimeError, missing):
                            setup.mac_requirements()
                    else:
                        setup.mac_requirements()

    def test_linux_missing_prerequisites(self):
        for libc in (
            ("musl", "1.2"),
            ("glibc", "2.27"),
            ("glibc", "unknown"),
            ("glibc", "3"),
            ("glibc", "2.28.invalid"),
        ):
            with patch.object(setup.platform, "libc_ver", return_value=libc):
                with self.assertRaisesRegex(RuntimeError, "glibc"):
                    setup.linux_requirements()
        with (
            patch.object(setup.platform, "libc_ver", return_value=("glibc", "2.28")),
            patch.object(Path, "is_file", return_value=True),
            patch.object(setup.os, "access", return_value=False) as access,
            patch("ctypes.CDLL") as lib,
        ):
            with self.assertRaisesRegex(RuntimeError, "procfs"):
                setup.linux_requirements()
            access.return_value = True
            lib.side_effect = OSError()
            with self.assertRaisesRegex(RuntimeError, "libseccomp"):
                setup.linux_requirements()
            lib.side_effect = None
            lib.return_value.seccomp_syscall_resolve_name.return_value = -1
            with self.assertRaisesRegex(RuntimeError, "fchmodat2"):
                setup.linux_requirements()
            lib.return_value.seccomp_syscall_resolve_name.return_value = 452
            lib.return_value.syscall.return_value = 2
            with self.assertRaisesRegex(RuntimeError, "Landlock"):
                setup.linux_requirements()
            lib.return_value.syscall.return_value = 3
            with patch.object(
                setup.platform,
                "freedesktop_os_release",
                return_value={"ID": "test", "VERSION_ID": "1"},
            ):
                setup.linux_requirements()

    def test_early_failure_no_writes(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(Path, "home", return_value=Path(d).resolve()),
            patch.dict(setup.os.environ, {"XDG_DATA_HOME": d + "/data"}),
            patch.object(setup, "download") as fetch,
        ):
            args = SimpleNamespace(
                uninstall=False,
                repair=False,
                upgrade=False,
                prefix=None,
                offline=True,
                wheel=None,
                wheelhouse=[],
                dry_run=True,
            )
            with patch.object(
                setup.shutil, "disk_usage", return_value=SimpleNamespace(free=699 << 20)
            ):
                with self.assertRaisesRegex(RuntimeError, "700 MiB"):
                    setup.install(args)
            with patch.object(setup, "ROOT", Path(d)):
                with self.assertRaisesRegex(RuntimeError, "dependency lock"):
                    setup.install(args)
            with self.assertRaisesRegex(RuntimeError, "Offline wheels missing"):
                setup.install(args)
            args.offline = False
            setup.install(args)
            fetch.assert_not_called()
            self.assertEqual(list(Path(d).iterdir()), [])

    def test_wheel_preflight_obeys_staging_order(self):
        import hashlib

        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(setup.http.client, "HTTPSConnection") as https,
        ):
            root = Path(d)
            first, second = root / "first", root / "second"
            first.mkdir()
            second.mkdir()
            args = SimpleNamespace(
                offline=True,
                dry_run=True,
                wheel=root / setup.WHEEL,
                wheelhouse=[first, second],
            )
            args.wheel.write_bytes(b"app")
            data = b"fixture"
            pin = hashlib.sha256(data).hexdigest()
            required = {
                setup.WHEEL: setup.digest(args.wheel),
                "a.whl": pin,
                "b.whl": pin,
            }
            with self.assertRaisesRegex(RuntimeError, "2 of 3"):
                setup.check_inputs(args, required)
            (first / "a.whl").write_bytes(data)
            (second / "b.whl").write_bytes(data)
            setup.check_inputs(args, required)
            (first / "b.whl").write_bytes(b"other")
            with self.assertRaisesRegex(RuntimeError, "Integrity failure: b.whl"):
                setup.check_inputs(args, required)
            (first / "b.whl").unlink()
            (first / "b.whl").symlink_to(second / "b.whl")
            with self.assertRaisesRegex(RuntimeError, "invalid local wheel"):
                setup.check_inputs(args, required)
            (first / "b.whl").unlink()
            args.wheel.write_bytes(b"bad")
            with self.assertRaisesRegex(RuntimeError, "Integrity failure: mavris"):
                setup.check_inputs(args, required)
            https.assert_not_called()

    def test_pip_uses_verified_snapshot(self):
        for profile in (setup.BUILD, *setup.LOCKS.values()):
            with tempfile.TemporaryDirectory() as d:
                base = Path(d)
                original = base / profile[0]
                original.parent.mkdir(exist_ok=True)
                verified = (setup.ROOT / profile[0]).read_bytes()
                original.write_bytes(verified)
                observed = []

                def step(cmd, scratch):
                    if "venv" in cmd:
                        original.write_bytes(b"changed after verification")
                    elif "install" in cmd:
                        lock = cmd[cmd.index("-r") + 1]
                        self.assertEqual(lock.parent, base)
                        self.assertEqual(lock.stat().st_mode & 0o777, 0o600)
                        self.assertEqual(lock.read_bytes(), verified)
                        observed.append(lock)

                with (
                    patch.object(setup, "ROOT", base),
                    patch.object(setup, "build_step", side_effect=step) as build,
                ):
                    setup.provision(base / "env", profile, base / "wheels", base)
                    self.assertEqual(len(observed), 1)
                    self.assertFalse(observed[0].exists())
                    build.reset_mock()
                    with self.assertRaisesRegex(RuntimeError, "Unapproved"):
                        setup.provision(base / "env", profile, base / "wheels", base)
                    build.assert_not_called()

    def test_reject_indirect_or_special_dependency_files(self):
        with tempfile.TemporaryDirectory() as d, patch.object(setup, "ROOT", Path(d)):
            f = Path(d) / "pin"
            f.symlink_to(Path(__file__).resolve().parents[1] / setup.BUILD[0])
            with self.assertRaisesRegex(RuntimeError, "regular installer input"):
                setup.pinned_bytes("pin", setup.BUILD[1])
            f.unlink()
            os.mkfifo(f)
            with self.assertRaisesRegex(RuntimeError, "regular installer input"):
                setup.pinned_bytes("pin", setup.BUILD[1])

    def test_local_wheel_read_limits_and_replacement(self):
        with tempfile.TemporaryDirectory() as d:
            source = Path(d) / "fixture.whl"
            target = Path(d) / "staged.whl"
            data = b"x" * ((1 << 20) + 32)
            source.write_bytes(data)
            setup.stage_wheel(source, target, len(data))
            self.assertEqual(target.read_bytes(), data)
            with self.assertRaises(FileExistsError):
                setup.stage_wheel(source, target, len(data))
            with self.assertRaisesRegex(RuntimeError, "regular installer input"):
                list(setup.local_chunks(source, len(data) - 1))
            for change in ("grow", "replace", "truncate"):
                with self.subTest(change=change):
                    source.write_bytes(data)
                    chunks = setup.local_chunks(source, len(data))
                    self.assertEqual(len(next(chunks)), 1 << 20)
                    if change == "grow":
                        with source.open("ab") as stream:
                            stream.write(b"x")
                    elif change == "replace":
                        replacement = Path(d) / "other"
                        replacement.write_bytes(data)
                        replacement.replace(source)
                    else:
                        source.write_bytes(b"")
                    with self.assertRaisesRegex(RuntimeError, "Installer input"):
                        list(chunks)

    def test_reject_indirect_wheels_without_fallback(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(setup.http.client, "HTTPSConnection") as https,
        ):
            root = Path(d)
            source = root / "source"
            source.mkdir()
            ordinary = source / "ordinary"
            ordinary.write_bytes(b"fixture")
            wheel = source / setup.WHEEL
            wheel.symlink_to(ordinary)
            with self.assertRaisesRegex(RuntimeError, "regular installer input"):
                setup.prepare(SimpleNamespace(wheel=wheel), root)
            name = next(setup.pins(setup.BUILD))[0]
            dependency = source / name
            dependency.symlink_to(source / "absent")
            with self.assertRaisesRegex(RuntimeError, "regular installer input"):
                setup.collect(
                    setup.BUILD,
                    SimpleNamespace(wheelhouse=[source], offline=False),
                    root,
                )
            https.assert_not_called()

    def test_build_controls_cover_venv_install_and_check(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            for platform in ("darwin", "linux"):
                with (
                    patch.object(sys, "platform", platform),
                    patch.object(setup, "execute") as run,
                ):
                    setup.provision(
                        base / "env", setup.LOCKS[platform], base / "wheels", base
                    )
                    self.assertEqual(run.call_count, 3)
                    for call in run.call_args_list:
                        command, cwd, home = call.args
                        self.assertEqual((home, cwd), (base, base))
                        if platform == "darwin":
                            self.assertEqual(
                                command[:2], ["/usr/bin/sandbox-exec", "-p"]
                            )
                            self.assertIn("(deny network*)", command[2])
                        else:
                            self.assertEqual(
                                command[0] if "venv" in command else str(command[0]),
                                sys.executable
                                if "venv" in command
                                else str(base / "env/bin/python"),
                            )
                    self.assertIn("--no-index", run.call_args_list[1].args[0])
            with (
                patch.object(sys, "platform", "darwin"),
                patch.object(
                    setup,
                    "execute",
                    side_effect=subprocess.CalledProcessError(71, "sandbox"),
                ) as run,
            ):
                with self.assertRaises(subprocess.CalledProcessError):
                    setup.provision(
                        base / "env", setup.LOCKS["darwin"], base / "wheels", base
                    )
                self.assertEqual(run.call_count, 1)

    @unittest.skipUnless(sys.platform == "darwin", "Mac provisioning sandbox")
    def test_mac_build_child_egress(self):
        import socket

        # The same grandchild reads a synthetic marker and connects to a
        # test-only listener before and after the restricted attempt.
        probe = """import socket,errno,sys
from pathlib import Path
assert Path('marker').read_bytes()==b'inert'
with socket.socket() as sock:
    sock.settimeout(2)
    result=sock.connect_ex(('127.0.0.1',int(sys.argv[1])))
    assert result in ((errno.EPERM,errno.EACCES) if sys.argv[2]=='deny' else (0,)), result
"""
        with tempfile.TemporaryDirectory() as d, socket.socket() as listener:
            root = Path(d).resolve()
            (root / "marker").write_bytes(b"inert")
            listener.bind(("127.0.0.1", 0))
            listener.listen(3)
            listener.settimeout(2)
            cmd = [
                sys.executable,
                "-IB",
                "-c",
                "import subprocess,sys;subprocess.run(sys.argv[1:],check=True,timeout=8)",
                sys.executable,
                "-IB",
                "-c",
                probe,
                str(listener.getsockname()[1]),
            ]
            for mode in ("allow", "deny", "allow"):
                if mode == "deny":
                    setup.build_step([*cmd, mode], root)
                    listener.settimeout(0.1)
                    with self.assertRaises(TimeoutError):
                        listener.accept()
                else:
                    setup.execute([*cmd, mode], root, root)
                    listener.settimeout(2)
                    listener.accept()[0].close()

    def test_offline_parent_rejects_network_and_missing_hook(self):
        # Hooks last for the interpreter lifetime. Never add one to the test
        # runner. All real traffic is confined to this local synthetic listener.
        import socket

        code = """
import sys, socket
sys.path.insert(0,sys.argv[1])
import setup
address=('127.0.0.1',int(sys.argv[2]))
udp_address=('127.0.0.1', int(sys.argv[4]))
with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
    offline = sys.argv[3] == 'deny'
    def exercise(args):
        assert args.offline is offline
        assert setup.digest(setup.ROOT/'install.sh')
        if not offline:
            tcp.connect(address)
            tcp.sendall(b'ok')
            udp.sendto(b'ok', udp_address)
            assert socket.getaddrinfo(*address)
            return
        for attempt in (lambda: tcp.connect(address), lambda: udp.sendto(b'no',udp_address),
                        lambda: socket.getaddrinfo(*address), lambda: socket.socket()):
            try:
                attempt()
            except setup.OfflineNetworkAttempt:
                continue
            raise AssertionError('unguarded network event')
    setup.install = exercise
    sys.argv = ['setup.py', '--yes'] + (['--offline'] if offline else [])
    setup.main()
"""
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind(("127.0.0.1", 0))
            tcp.listen(3)
            udp.bind(("127.0.0.1", 0))
            for mode in ("allow", "deny", "allow"):
                subprocess.run(
                    [
                        sys.executable,
                        "-IB",
                        "-c",
                        code,
                        str(setup.ROOT / "scripts"),
                        str(tcp.getsockname()[1]),
                        mode,
                        str(udp.getsockname()[1]),
                    ],
                    timeout=8,
                    check=True,
                    env={"PATH": "/usr/bin:/bin"},
                )
                tcp.settimeout(0.15 if mode == "deny" else 2)
                udp.settimeout(0.15 if mode == "deny" else 2)
                if mode == "deny":
                    with self.assertRaises(TimeoutError):
                        tcp.accept()
                    with self.assertRaises(TimeoutError):
                        udp.recv(8)
                else:
                    with tcp.accept()[0] as conn:
                        conn.settimeout(2)
                        self.assertEqual(conn.recv(8), b"ok")
                    self.assertEqual(udp.recv(8), b"ok")
        with patch.object(sys, "addaudithook", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "guard unavailable"):
                setup.guard_offline_parent()

    def test_offline_never_downloads(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(setup, "download") as fetch,
            patch.object(setup.http.client, "HTTPSConnection") as https,
        ):
            folder = Path(d)
            source = folder / "source"
            source.mkdir()
            args = SimpleNamespace(wheelhouse=[source], offline=True)
            profile = setup.LOCKS[sys.platform]
            with self.assertRaisesRegex(RuntimeError, "Offline wheel missing"):
                setup.collect(profile, args, folder)
            first = next(setup.pins(profile))[0]
            (source / first).write_bytes(b"synthetic mismatched dependency")
            with self.assertRaisesRegex(RuntimeError, "Integrity failure"):
                setup.collect(profile, args, folder)
            fetch.assert_not_called()
            https.assert_not_called()

    def test_offline_build_does_not_depend_on_filename_or_parsed_flag(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(setup, "BUNDLE_ONLY", True),
            patch.object(setup, "guard_offline_parent") as guard,
            patch.object(setup.http.client, "HTTPSConnection") as https,
            patch.object(setup, "install") as install,
            patch.object(setup, "ROOT", Path(d)),
            patch.object(sys, "argv", ["setup.py", "--yes"]),
        ):
            with self.assertRaisesRegex(RuntimeError, "installer manifest"):
                setup.main()
            install.assert_not_called()
            guard.assert_called_once()
            with self.assertRaisesRegex(RuntimeError, "cannot download"):
                setup.download(
                    "https://files.pythonhosted.org/example", Path(d) / "file", None
                )
            https.assert_not_called()

    def test_managed_archive_requires_its_own_pinned_inputs(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(setup, "MANAGED", True),
            patch.object(setup.http.client, "HTTPSConnection") as https,
            patch.object(setup, "ROOT", Path(d)),
            patch.object(setup, "install") as install,
            patch.object(sys, "argv", ["setup.py", "--yes"]),
        ):
            with self.assertRaisesRegex(RuntimeError, "installer manifest"):
                setup.main()
            args = SimpleNamespace(offline=True, uninstall=False, wheelhouse=[])
            with self.assertRaisesRegex(RuntimeError, "complete offline archive"):
                setup.archive_profile(args)
            args.offline = False
            with patch.object(setup, "pins", return_value=[("local.whl", "0" * 64, None)]):
                with self.assertRaisesRegex(RuntimeError, "Missing local-only wheel"):
                    setup.collect(setup.LOCKS[sys.platform], args, Path(d))
            with patch.object(setup, "BUNDLE_ONLY", True):
                with self.assertRaisesRegex(RuntimeError, "Invalid archive mode"):
                    setup.archive_profile(args)
            install.assert_not_called()
            https.assert_not_called()

    def test_refuse_redirect(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(setup.http.client, "HTTPSConnection") as https,
        ):
            response = https.return_value.getresponse.return_value
            response.status = 302
            dest = Path(d) / "fixture.whl"
            pin = (
                "fixture.whl",
                "0" * 64,
                "https://files.pythonhosted.org/packages/example.whl",
            )
            with (
                patch.object(setup, "pins", return_value=[pin]),
                self.assertRaisesRegex(RuntimeError, "download failed"),
            ):
                setup.collect(
                    setup.BUILD, SimpleNamespace(offline=False, wheelhouse=[]), Path(d)
                )
            self.assertFalse(dest.exists())
            https.assert_called_once_with("files.pythonhosted.org", timeout=30)
            response.read.assert_not_called()
            response.close.assert_called_once()
            https.return_value.close.assert_called_once()

    def test_sequential_downloads_check_each_hash_before_next_request(self):
        import hashlib

        payload = b"reviewed wheel fixture"
        pins = [
            (
                name,
                hashlib.sha256(payload).hexdigest(),
                "https://files.pythonhosted.org/packages/" + name,
            )
            for name in ("one.whl", "two.whl", "three.whl")
        ]
        args = SimpleNamespace(offline=False, wheelhouse=[])
        for fail in (True, False):
            with (
                tempfile.TemporaryDirectory() as d,
                patch.object(setup, "pins", return_value=pins),
                patch.object(setup.http.client, "HTTPSConnection") as https,
            ):
                client = https.return_value
                replies = [Mock(status=200) for _ in pins]
                for i, reply in enumerate(replies):
                    reply.read.side_effect = [
                        b"wrong" if i == 1 and fail else payload,
                        b"",
                    ]
                client.getresponse.side_effect = replies
                if fail:
                    with self.assertRaisesRegex(RuntimeError, "Integrity failure: two"):
                        setup.collect(setup.BUILD, args, Path(d))
                    self.assertFalse((Path(d) / "three.whl").exists())
                else:
                    setup.collect(setup.BUILD, args, Path(d))
                https.assert_called_once_with("files.pythonhosted.org", timeout=30)
                count = 2 if fail else 3
                self.assertEqual(
                    client.request.call_args_list,
                    [call("GET", "/packages/" + name) for name, _, _ in pins[:count]],
                )
                for reply in replies[:count]:
                    reply.close.assert_called_once()
                client.close.assert_called_once()

    def test_stale_connection_only_retries_once_before_body(self):
        url = "https://files.pythonhosted.org/packages/example.whl"
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d) / "fixture.whl"
            for connected, error, attempts in (
                (None, ConnectionResetError, 1),
                (object(), TimeoutError, 1),
                (object(), setup.http.client.RemoteDisconnected, 2),
            ):
                client = Mock(sock=connected)
                client.getresponse.side_effect = error
                with self.assertRaises(error):
                    setup.download(url, dest, client)
                self.assertEqual(client.request.call_count, attempts)
                self.assertFalse(dest.exists())
            client = Mock()
            with self.assertRaisesRegex(RuntimeError, "Unexpected wheel"):
                setup.download(
                    "https://example.invalid/packages/example.whl", dest, client
                )
            client.request.assert_not_called()
            response = Mock(status=200)
            response.read.side_effect = [b"partial", ConnectionResetError]
            client.getresponse.side_effect = [BrokenPipeError, response]
            with self.assertRaises(ConnectionResetError):
                setup.download(url, dest, client)
            self.assertEqual(client.request.call_count, 2)
            self.assertEqual(dest.read_bytes(), b"partial")
            response.close.assert_called_once()

    def test_idle_socket_reconnects_to_the_same_wheel(self):
        response = Mock(status=200)
        response.read.side_effect = [b"complete", b""]
        client = Mock(sock=object())
        client.getresponse.side_effect = [
            setup.http.client.RemoteDisconnected,
            response,
        ]
        with tempfile.TemporaryDirectory() as work:
            dest = Path(work) / "fixture.whl"
            setup.download(
                "https://files.pythonhosted.org/packages/example.whl", dest, client
            )
            self.assertEqual(dest.read_bytes(), b"complete")
        self.assertEqual(
            client.request.call_args_list, [call("GET", "/packages/example.whl")] * 2
        )
        client.close.assert_called_once()
        response.close.assert_called_once()

    def test_source_mode_download_control_and_mixed_tree_refusal(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(setup, "ROOT", Path(d)),
            patch.object(setup.http.client, "HTTPSConnection") as https,
            patch.object(setup, "install") as install,
            patch.object(sys, "argv", ["setup.py", "--yes"]),
        ):
            setup.main()
            self.assertFalse(install.call_args.args[0].offline)
            (Path(d) / "TARGET").write_text("test")
            with self.assertRaisesRegex(RuntimeError, "intact checkout"):
                setup.main()
            install.assert_called_once()
            https.assert_not_called()
            response = https.return_value.getresponse.return_value
            response.status = 200
            response.read.side_effect = [b"inert", b""]
            dest = Path(d) / "fixture.whl"
            setup.download(
                "https://files.pythonhosted.org/packages/example.whl",
                dest,
                https.return_value,
            )
            https.return_value.request.assert_called_once_with(
                "GET", "/packages/example.whl"
            )
            self.assertEqual(dest.read_bytes(), b"inert")

    def test_uninstall_validates_previous_release_before_removal(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d).resolve()
            state = base / "state"
            state.mkdir()
            current = base / "current"
            releases = [base / "release-active", base / "release-old"]
            current.symlink_to(releases[0].name)
            for release in releases:
                release.mkdir(mode=0o700)
                marker = release / ".mavris-state"
                marker.write_text(str(state))
                marker.chmod(0o600)
                (release / "component").write_text("installed")
                manifest = release / ".mavris-files.json"
                manifest.write_text(json.dumps(setup.contents(release)))
                manifest.chmod(0o600)

            def refused():
                with self.assertRaises((RuntimeError, ValueError)):
                    setup.remove(base, current, {}, state)
                self.assertTrue(current.is_symlink())
                for folder in releases:
                    self.assertEqual((folder / "component").read_text(), "installed")

            with self.assertRaises(FileNotFoundError):
                setup.remove(base, current, {}, state)
            self.assertFalse((state / "audit.lock").exists())
            self.assertTrue(current.is_symlink())
            (state / "audit.lock").touch(mode=0o600)
            for record in (marker, manifest):
                alias = base / "alias"
                record.rename(alias)
                record.symlink_to(alias)
                refused()
                record.unlink()
                os.link(alias, record)
                refused()
                alias.unlink()
                record.chmod(0o644)
                refused()
                record.chmod(0o600)
            original = manifest.read_bytes()
            manifest.write_bytes(b'{"other":[],"other":[],' + original[1:])
            refused()
            manifest.write_text("{}")
            refused()
            manifest.write_bytes(original)
            with patch.object(setup, "MANIFEST_LIMIT", len(original) - 1):
                refused()
            setup.remove(base, current, {}, state)
            self.assertFalse(os.path.lexists(current))
            self.assertTrue(all(not path.exists() for path in releases))

    def test_uninstall_rechecks_manifest_after_confirmation(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d).resolve()
            state = base / "state"
            state.mkdir()
            (state / "audit.lock").touch(mode=0o600)
            release = base / "release-active"
            release.mkdir(mode=0o700)
            current = base / "current"
            current.symlink_to(release.name)
            marker = release / ".mavris-state"
            marker.write_text(str(state))
            marker.chmod(0o600)
            manifest = release / ".mavris-files.json"
            manifest.write_text(json.dumps(setup.contents(release)))
            manifest.chmod(0o600)

            def change(*args):
                manifest.write_text("{}")
                return {}, None

            with patch.object(setup, "confirm_removal", side_effect=change):
                with self.assertRaisesRegex(RuntimeError, "changed"):
                    setup.remove(base, current, {}, state, "reset")
            self.assertTrue(current.is_symlink())
            self.assertTrue(marker.exists())

    def test_uninstall_rechecks_managed_files_after_confirmation(self):
        for action in ("edit", "replace", "redirect", "switch"):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as d:
                base = Path(d).resolve()
                state = base / "state"
                state.mkdir()
                (state / "audit.lock").touch(mode=0o600)
                release = base / "release-one"
                folder = release / "bin"
                folder.mkdir(parents=True)
                target = folder / "component"
                target.write_bytes(b"installed")
                marker = release / ".mavris-state"
                marker.write_text(str(state))
                marker.chmod(0o600)
                manifest = release / ".mavris-files.json"
                manifest.write_text(json.dumps(setup.contents(release)))
                manifest.chmod(0o600)
                current = base / "current"
                current.symlink_to(release.name)
                cmd = base / "mavris"
                cmd.symlink_to(current / "bin/component")
                external = base / "external"
                external.mkdir()
                (external / "component").write_bytes(b"installed")

                def change(*args):
                    if action == "edit":
                        target.write_bytes(b"new bytes")
                    elif action == "replace":
                        target.rename(base / "saved")
                        target.write_bytes(b"installed")
                    elif action == "redirect":
                        folder.rename(base / "saved")
                        folder.symlink_to(external)
                    else:
                        current.unlink()
                        current.symlink_to(external)
                    return {}, None

                with (
                    patch.object(setup, "confirm_removal", side_effect=change),
                    patch.object(setup, "clear_state") as clear,
                ):
                    with self.assertRaises((RuntimeError, OSError)):
                        setup.remove(
                            base, current, {cmd: cmd.readlink()}, state, "reset"
                        )
                    clear.assert_not_called()
                self.assertTrue(current.is_symlink() and cmd.is_symlink())
                self.assertTrue(manifest.exists() and marker.exists())
                self.assertEqual((external / "component").read_bytes(), b"installed")
                self.assertEqual(
                    target.read_bytes(),
                    b"new bytes" if action == "edit" else b"installed",
                )

    def test_release_plan_rechecks_at_unlink(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            item = folder / "component"
            item.write_bytes(b"old")
            plan = {
                folder: (
                    setup.file_stamp(folder.lstat()),
                    {item.name: setup.file_stamp(item.lstat())},
                )
            }
            setup.check_release_files(plan)
            item.write_bytes(b"updated")
            with self.assertRaisesRegex(RuntimeError, "changed"):
                setup.check_release_files(plan, delete=True)
            self.assertEqual(item.read_bytes(), b"updated")

    def test_remove_owned_only(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d).resolve()
            state = base / "state"
            state.mkdir()
            (state / "audit.lock").touch(mode=0o600)
            current = base / "current"
            user_file = base / "example.gguf"
            user_file.write_bytes(b"GGUF")
            for n in (1, 2):
                release = base / f"release-{n}"
                release.mkdir(mode=0o700)
                current.symlink_to(release.name)
                (release / ".mavris-state").write_text(str(state))
                (release / ".mavris-state").chmod(0o600)
                owned = release / "bin"
                owned.mkdir()
                (owned / "tool").write_text("installed")
                (owned / "link").symlink_to(user_file)
                modified = release / "config"
                modified.write_text("default")
                entries = setup.contents(release)
                entries["../example.gguf"] = ["file", setup.digest(user_file)]
                (release / ".mavris-files.json").write_text(json.dumps(entries))
                (release / ".mavris-files.json").chmod(0o600)
                shared = release / "shared"
                if n == 2:
                    os.link(owned / "tool", shared)
                modified.write_text("keep")
                (release / "extra").mkdir()
                setup.remove(base, current, {}, state)
                self.assertEqual(user_file.read_bytes(), b"GGUF")
                self.assertFalse((owned / "link").is_symlink())
                if n == 1:
                    self.assertFalse(owned.exists())
                else:
                    self.assertEqual((owned / "tool").read_bytes(), b"installed")
                    self.assertTrue(shared.samefile(owned / "tool"))
                self.assertEqual(modified.read_text(), "keep")
                self.assertTrue((release / "extra").is_dir())


if __name__ == "__main__":
    unittest.main()
