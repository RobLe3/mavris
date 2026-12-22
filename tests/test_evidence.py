"""Non-scanning controls for full-run evidence reconciliation."""

import contextlib, io, json, sqlite3, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch

here = Path(__file__).resolve().parent
sys.path[:0] = [str(here), str(here.parent / "app")]
import audit
from evidence_check import Discrepancy, reconcile


class HostIdentity(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "requires Linux libseccomp")
    def test_linux_worker_rule_resolution(self):
        """Check vocabulary only. Do not load a foreign ABI filter."""
        import ctypes as c
        from unittest.mock import Mock
        import linux_guard

        lib = c.CDLL("libseccomp.so.2")
        architecture = lib.seccomp_arch_resolve_name
        architecture.argtypes = [c.c_char_p]
        architecture.restype = c.c_uint32
        resolve = lib.seccomp_syscall_resolve_name_arch
        resolve.argtypes = [c.c_uint32, c.c_char_p]
        resolve.restype = c.c_int
        for machine, expected in (("aarch64", 41), ("x86_64", 49)):
            with (
                self.subTest(machine=machine),
                patch.object(linux_guard.platform, "machine", return_value=machine),
            ):
                arch = architecture(machine.encode("ascii"))
                self.assertNotEqual(arch, 0)
                api = Mock()
                api.seccomp_rule_add.return_value = api.seccomp_load.return_value = 0
                api.seccomp_syscall_resolve_name.side_effect = lambda name: resolve(
                    arch, name
                )
                linux_guard.filter_syscalls(api)
                calls = api.seccomp_rule_add.call_args_list
                self.assertEqual(len(calls), expected)
                self.assertEqual(len({call.args[2] for call in calls}), expected)
                for call in calls:
                    self.assertEqual(call.args[1], linux_guard.DENY)
                    self.assertGreaterEqual(call.args[2], 0)
                api.seccomp_load.assert_called_once()
                api.seccomp_syscall_resolve_name.side_effect = lambda name: -1
                api.seccomp_load.reset_mock()
                with self.assertRaisesRegex(OSError, "rule unavailable"):
                    linux_guard.filter_syscalls(api)
                api.seccomp_load.assert_not_called()

    def test_normalize_without_claiming_support(self):
        for kernel, family in (
            ("darwin", "macos"),
            ("linux", "linux"),
            ("win32", "windows"),
        ):
            for cpu, arch in (
                ("AARCH64", "arm64"),
                ("arm64", "arm64"),
                ("AMD64", "x86_64"),
                ("x86_64", "x86_64"),
            ):
                self.assertEqual(audit.host.target(kernel, cpu), (family, arch))
        for kernel, cpu in (("other", "arm64"), ("linux", "unknown")):
            with self.assertRaises(ValueError):
                audit.host.target(kernel, cpu)

    def test_no_foreign_lock_fallback(self):
        for family in ("linux", "windows", "macos"):
            with patch.object(
                audit.host,
                "environment",
                return_value={"os": family, "architecture": "x86_64"},
            ):
                self.assertEqual(audit.dependency_status()["state"], "lock unavailable")
        # A recognized but unapproved host must not inherit the review host's lock.
        info = audit.host.environment()
        target = info["os"], info["architecture"]
        if target in {("macos", "arm64"), ("linux", "arm64")}:
            self.assertEqual(audit.dependency_status()["state"], "matched")
        else:
            self.assertIsNotNone(audit.host.unsupported(info))
            self.assertEqual(audit.dependency_status()["state"], "lock unavailable")

    def test_linux_lock_selection_and_drift(self):
        # Synthetic profiles exercise selection without authorizing a real target.
        arm, intel = ("linux", "arm64"), ("linux", "x86_64")
        profiles = {arm: b"fixture==1\n", intel: b"fixture==2\n"}
        locks = {k: (k[1] + ".lock", audit.sha(v)) for k, v in profiles.items()}
        with (
            tempfile.TemporaryDirectory() as work,
            patch.object(audit, "CODE", Path(work)),
            patch.dict(audit.host.RUNTIME_LOCKS, locks, clear=True),
            patch.object(
                audit.host,
                "environment",
                return_value=dict(os="linux", architecture="x86_64"),
            ),
            patch.object(audit.host, "yara_matches", return_value=True) as native,
            patch.object(audit, "version", return_value="2") as version,
        ):
            (Path(work) / locks[arm][0]).write_bytes(profiles[arm])
            path = Path(work) / locks[intel][0]
            self.assertEqual(audit.dependency_status()["state"], "lock unavailable")
            for content in (profiles[arm], profiles[intel] + b" "):
                path.write_bytes(content)
                self.assertEqual(audit.dependency_status()["state"], "lock changed")
            native.assert_not_called()
            version.assert_not_called()
            path.write_bytes(profiles[intel])
            self.assertEqual(audit.dependency_status()["state"], "matched")
            native.assert_called_once_with(intel)
            version.return_value = "1"
            self.assertEqual(audit.dependency_status()["mismatches"], ["fixture"])
            version.return_value = "2"
            native.return_value = False
            result = audit.dependency_status()
            self.assertEqual(result["state"], "drift")
            self.assertEqual(result["yara_native"], "unverified")

    def test_yara_native_identity(self):
        from types import SimpleNamespace

        host = audit.host
        target = ("test", "arch")
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work).resolve()
            first, second = folder / "test.so", folder / "lib/test.dylib"
            first.write_bytes(b"fixture")
            second.parent.mkdir()
            second.write_bytes(b"library")
            pins = tuple(
                (
                    str(p.relative_to(folder)),
                    p.stat().st_size,
                    audit.sha(p.read_bytes()),
                )
                for p in (first, second)
            )
            spec = SimpleNamespace(origin=str(first))
            with (
                patch.dict(host.YARA_NATIVE, {target: pins}),
                patch("sysconfig.get_path", return_value=str(folder)),
                patch("importlib.util.find_spec", return_value=spec),
            ):
                self.assertTrue(host.yara_matches(target))
                for member in (first, second):
                    original = member.read_bytes()
                    member.write_bytes(b"x" * len(original))
                    self.assertFalse(host.yara_matches(target))
                    member.unlink()
                    self.assertFalse(host.yara_matches(target))
                    other = member.with_suffix(".original")
                    other.write_bytes(original)
                    member.symlink_to(other)
                    self.assertFalse(host.yara_matches(target))
                    member.unlink()
                    member.write_bytes(original)
                    self.assertTrue(host.yara_matches(target))
                spec.origin = str(first.with_suffix(".original"))
                self.assertFalse(host.yara_matches(target))

    def test_macos_mount_policy(self):
        mounts = [
            (Path(p), ok)
            for p, ok in [
                ("/", True),
                ("/Users/test/shared", False),
                ("/Users/test/shared/nested", True),
                ("/System/Volumes/Data/Users/test/Remote", False),
                ("/Volumes/Local Disk", True),
                ("/Volumes/Local Disk/Café", False),
                ("/Volumes/A", True),
                ("/Volumes/a", True),
            ]
        ]
        allowed = audit.host.mac_local_check(mounts)
        for p in ("/Users/test/shared2", "/Volumes/Local Disk/models"):
            self.assertTrue(allowed(Path(p)))
        for p in (
            "/Users/TEST/shared/nested",
            "/Users/test/remote/model",
            "/Volumes/A",
            "/Volumes/Missing",
            "/Volumes/Local Disk/CAFE\u0301/model",
            "/Users/test/../other",
        ):
            self.assertFalse(allowed(Path(p)))
        for bad in ([], mounts + [(Path("/"), True)], [(Path("relative"), True)]):
            with self.assertRaises(OSError):
                audit.host.mac_local_check(bad)

    def test_native_local_mount_positive(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertTrue(audit.host.local_check()(Path(tmp).resolve()))

    def test_linux_mount_policy(self):
        raw = rb"""1 0 0:1 / / rw - ext4 block rw
2 1 0:2 / /shared\040models rw - nfs4 host rw
3 1 0:3 / /virtual rw - unknown x rw
4 1 0:4 / /tmp rw - tmpfs x rw
"""
        with (
            patch.object(sys, "platform", "linux"),
            patch("builtins.open", return_value=io.BytesIO(raw)),
        ):
            allowed = audit.host.local_check()
        for name in ("/local", "/tmp/file", "/shared models2"):
            self.assertTrue(allowed(Path(name)))
        for name in (
            "/shared models/file",
            "/virtual",
            "/virtual/file",
            "/tmp/../other",
        ):
            self.assertFalse(allowed(Path(name)))
        with self.assertRaises(OSError):
            audit.host.linux_mounts([b"truncated"])

    def test_windows_roots(self):
        from pathlib import PureWindowsPath as W

        home = W("C:/Users/Tést User")
        with (
            patch.object(sys, "platform", "win32"),
            patch.dict(
                "os.environ",
                {"LOCALAPPDATA": "D:/Local", "APPDATA": "D:/Roaming"},
                clear=True,
            ),
        ):
            roots, config, extended = audit.host.locations(home)
            self.assertIn(W("D:/Local/llama.cpp"), roots)
            self.assertIn(W("D:/Roaming/LM Studio/models"), roots)
            self.assertIn(home / ".cache/huggingface/hub", roots)
            self.assertIn(home / ".ollama/models", roots)
            self.assertIn(home / ".lmstudio/models", roots)
            self.assertEqual(config, home / ".config")
            self.assertEqual(extended, [])
            with patch.dict("os.environ", {"APPDATA": "//server/share/roaming"}):
                with self.assertRaises(OSError):
                    audit.host.locations(home)

    def test_windows_lexical_denials_before_io(self):
        from pathlib import PureWindowsPath as W
        from unittest.mock import Mock

        probe = Mock(side_effect=AssertionError("unexpected path probe"))
        allowed = audit.host.windows_local_check(probe, probe)
        for name in (
            "//server/share/data",
            "//?/C:/models",
            "//./C:/a",
            "C:relative",
            "/rooted",
            "C:/models/../other",
            "C:/aux.txt/data",
            "C:/bad./file",
            "C:/bad /file",
            "C:/file:stream",
            "C:/x\x00y",
            "C:/models/*.gguf",
            "C:/" + "x/" * 256,
        ):
            with self.subTest(name=name):
                self.assertFalse(allowed(W(name)))
        probe.assert_not_called()

    def test_windows_component_filter(self):
        from pathlib import PureWindowsPath as W
        from types import SimpleNamespace
        from unittest.mock import Mock

        path = W("D:/Mödels Ω/" + "a" * 180 + "/" + "b" * 130 + "/model.gguf")
        for kind in (0, 1, 4, 5, 6):
            probe = Mock()
            self.assertFalse(
                audit.host.windows_local_check(lambda _: kind, probe)(path)
            )
            probe.assert_not_called()
        for kind in (2, 3):
            probe = Mock(return_value=0x10)
            self.assertTrue(audit.host.windows_local_check(lambda _: kind, probe)(path))
            self.assertEqual(
                [call.args[0] for call in probe.call_args_list],
                [str(p) for p in (*reversed(path.parents), path)],
            )
        for flag in (
            0x400,
            0x1000,
            0x40000,
            0x400000,
            0xFFFFFFFF,
            0,
            PermissionError(),
            FileNotFoundError(),
        ):
            probe = Mock(side_effect=[0x10, flag])
            self.assertFalse(audit.host.windows_local_check(lambda _: 3, probe)(path))
            self.assertEqual(probe.call_count, 2)
            if isinstance(flag, int) and flag:
                self.assertTrue(
                    audit.host.placeholder(SimpleNamespace(st_file_attributes=flag))
                )

    def test_linux_xdg_locations(self):
        with (
            patch.object(sys, "platform", "linux"),
            patch.dict("os.environ", {"XDG_CONFIG_HOME": "/c", "XDG_CACHE_HOME": "/v"}),
        ):
            roots, config, extended = audit.host.locations(Path("/home/test"))
            self.assertEqual(config, Path("/c"))
            self.assertIn(Path("/v/huggingface/hub"), roots)
            self.assertIn(Path("/usr/share/ollama/.ollama/models"), roots)
            self.assertNotIn(Path("/Users"), extended)

    def test_host_filesystem_controls(self):
        host = audit.host
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            data = root / "data"
            data.write_bytes(b"fixture")
            data.chmod(0o600)
            self.assertTrue(host.protected_package_file(data))
            with host.read_file(data) as f:
                self.assertEqual(
                    host.stream_identity(f), host.artifact_identity(data.stat())
                )
            data.chmod(0o620)
            self.assertFalse(host.protected_package_file(data))
            volume = host.volume(root)
            self.assertTrue(host.local_directory(root.lstat(), volume))
            self.assertFalse(host.local_directory(root.lstat(), volume + 1))
            self.assertFalse(host.local_directory(data.lstat(), volume))
            link = root / "link"
            link.symlink_to(root)
            self.assertFalse(host.local_directory(link.lstat(), volume))
            with patch.dict("os.environ", {"HF_HOME": str(root)}, clear=True):
                sources = list(host.runtime_locations(root))
            self.assertIn((root, True), sources)
            self.assertIn((root / ".lmstudio/settings.json", False), sources)

    def test_worker_peak_units(self):
        for platform, expected in (("darwin", 2), ("linux", 2048)):
            with patch.object(sys, "platform", platform):
                self.assertEqual(audit.host.peak_kib(2048), expected)
        with patch.object(sys, "platform", "unsupported"):
            with self.assertRaises(OSError):
                audit.host.peak_kib(2048)
            with self.assertRaises(OSError):
                audit.host.read_pack_files(Path("."), {})

    def test_platform_version_boundaries(self):
        host = audit.host
        native = dict(host.environment(), architecture="arm64")
        for family, provider, ver in (
            ("macos", "ps", "15.0"),
            ("macos", "ps", "27.3.1"),
            ("linux", "procfs", "2.28"),
        ):
            info = dict(
                native,
                os=family,
                rss_provider=provider,
                os_version=ver,
                libc=["glibc", ver],
            )
            with self.subTest(family=family, version=ver):
                self.assertIsNone(host.unsupported(info))

    def test_unqualified_targets_stop_before_state_or_scanners(self):
        native = audit.host.environment()
        for change in (
            dict(os="macos", os_version="14.7", rss_provider="ps"),
            dict(os="macos", os_version="", rss_provider="ps"),
            dict(os="macos", os_version="15.invalid", rss_provider="ps"),
            dict(os="linux", libc=["glibc", "3"], rss_provider="procfs"),
            dict(os="linux", libc=["glibc", "2.28.invalid"], rss_provider="procfs"),
            dict(os="linux", libc=["musl", "1.2"]),
            dict(os="linux", libc=["glibc", "2.27"]),
            dict(os="windows"),
            dict(architecture="x86_64"),
            dict(python="3.11.9"),
            dict(nofollow=False),
            dict(nonblock=False),
            dict(pread=False),
            dict(rss_provider=None),
        ):
            with (
                self.subTest(change=change),
                patch.object(
                    audit.host, "environment", return_value={**native, **change}
                ),
                patch.object(sys, "argv", ["mavris", "--doctor"]),
                patch.object(audit, "dbopen") as db,
                patch.object(
                    audit.host,
                    "audit_lock",
                    side_effect=AssertionError("unexpected state access"),
                ) as lock,
                patch.object(audit.isolation, "capabilities") as probe,
                contextlib.redirect_stdout(io.StringIO()) as output,
            ):
                self.assertEqual(audit.main(), 40)
                self.assertIn("Unsupported host", output.getvalue())
                db.assert_not_called()
                lock.assert_not_called()
                probe.assert_not_called()

    def test_closed_pipe_keeps_resource_and_time_controls(self):
        host = audit.host
        with tempfile.TemporaryDirectory() as tmp:

            def invoke(code, status, timeout=3):
                with host.supervised_output(
                    [sys.executable, "-IB", "-c", code],
                    {"PATH": "/usr/bin:/bin"},
                    Path(tmp),
                    None,
                    timeout,
                    status,
                ) as output:
                    return bytes(output)

            status = {}
            self.assertEqual(invoke("print('control')", status), b"control\n")
            self.assertEqual(
                (status["termination"], status["returncode"]), ("completed", 0)
            )
            sleeper = "import os,time;os.close(1);time.sleep(2)"
            status = {}
            with self.assertRaises(TimeoutError):
                invoke(sleeper, status, 0.3)
            self.assertEqual(status["termination"], "timeout")
            self.assertLess(status["returncode"], 0)
            status = {}
            with (
                patch.object(host, "rss_kib", return_value=1024**2 + 1),
                self.assertRaises(MemoryError),
            ):
                invoke(sleeper, status)
            self.assertEqual(status["termination"], "memory limit")
            self.assertLess(status["returncode"], 0)

    def test_timeout_releases_descendant_holding_pipe(self):
        """A child can exit while its helper keeps stdout and a file lock."""
        import fcntl
        import os
        import time

        helper = """
import fcntl, os, time
with open('lease', 'wb') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    with open('ready', 'w') as f:
        f.write(str(os.getpgrp()))
    time.sleep(4)
"""
        launcher = (
            "import subprocess,sys;"
            f"subprocess.Popen([sys.executable,'-IB','-c',{helper!r}])"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            status = {}
            with self.assertRaises(TimeoutError):
                with audit.host.supervised_output(
                    [sys.executable, "-IB", "-c", launcher],
                    {"PATH": "/usr/bin:/bin"},
                    root,
                    None,
                    1.2,
                    status,
                ):
                    self.fail("Incomplete pipe accepted")
            self.assertEqual(status["termination"], "timeout")
            with (root / "lease").open("rb") as lock:
                until = time.monotonic() + 0.6
                while True:
                    try:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= until:
                            self.fail("Timed-out helper still holds the lease")
                        time.sleep(0.02)
            self.assertNotEqual(int((root / "ready").read_text()), os.getpgrp())
            self.assertEqual(status["group_cleanup"], "signalled")
            self.assertEqual(status["returncode"], 0)

    def test_group_cleanup_ownership(self):
        import signal

        host = audit.host
        cmd = [sys.executable, "-IB", "-c", "print('done')"]
        with tempfile.TemporaryDirectory() as tmp:

            def invoke(status):
                return host.supervised_output(
                    cmd, {"PATH": "/usr/bin:/bin"}, Path(tmp), None, 4, status
                )

            with (
                patch.object(host.signal, "getsignal", return_value=signal.SIG_IGN),
                patch.object(host.subprocess, "Popen") as start,
            ):
                with self.assertRaises(RuntimeError), invoke({}):
                    self.fail("launched without child ownership")
                start.assert_not_called()
            # Result validation happens after reap. Never send a group signal
            # to a PID which could now have been assigned to a different job.
            status = {}
            with patch.object(host.os, "killpg") as terminate:
                with self.assertRaises(ValueError), invoke(status) as output:
                    self.assertEqual(bytes(output), b"done\n")
                    raise ValueError("synthetic result rejection")
                terminate.assert_not_called()
            self.assertEqual(status["returncode"], 0)
            self.assertEqual(status["termination"], "worker or result failure")

    def test_file_identity_and_no_follow(self):
        import stat
        from types import SimpleNamespace

        host = audit.host
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "regular"
            target.write_bytes(b"test")
            with host.read_file(target) as stream:
                self.assertEqual(host.read_at(stream, 2, 1), b"es")
            link = target.with_name("link")
            link.symlink_to(target)
            with self.assertRaises(OSError):
                host.read_file(link)
            for inode, flags in [(0, 0), (1, 0x40000000)]:
                with self.assertRaises(OSError):
                    host.artifact_identity(
                        SimpleNamespace(
                            st_ino=inode, st_flags=flags, st_mode=stat.S_IFREG
                        )
                    )

    def test_host_volume_and_lms_boundaries(self):
        host = audit.host
        mounts = [
            (Path("/"), True),
            (Path("/Volumes/Shared"), False),
            (Path("/Volumes/Owned"), True),
        ]
        with (
            patch.object(sys, "platform", "darwin"),
            patch.object(host, "mac_mounts", return_value=mounts),
        ):
            self.assertTrue(host.local_check()(Path("/Volumes/Owned/weights")))
            self.assertFalse(host.local_check()(Path("/Volumes/Shared/weights")))
            self.assertFalse(host.local_check()(Path("/Volumes/Missing")))
            self.assertFalse(host.quick_root(Path("/Users/Shared")))
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(host, "supervised_output") as launch,
        ):
            home = Path(tmp)
            cli = home / ".lmstudio/bin/lms"
            cli.parent.mkdir(parents=True)
            cli.touch()
            self.assertEqual(host.lms_inventory(home, home, lambda p: False), b"[]")
            launch.assert_not_called()
            launch.return_value.__enter__.return_value = b"[]"
            self.assertEqual(host.lms_inventory(home, home, lambda p: True), b"[]")
            cmd, env, _, _, timeout, _ = launch.call_args.args
            self.assertEqual(cmd, [cli, "ls", "--json"])
            self.assertEqual(set(env), {"PATH", "HOME", "NO_COLOR"})
            self.assertEqual(timeout, 25)


class InstallationBinding(unittest.TestCase):
    def test_managed_initialization_is_staging_only(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d).resolve()
            release = base / "mavris-wheels/release-test"
            release.mkdir(parents=True)
            state = base / "state"
            state.mkdir()
            marker = release / ".mavris-state"
            binding = release / ".mavris-registry"
            manifest = release / ".mavris-files.json"
            current = release.parent / "current"
            db = state / "registry.sqlite3"
            with patch.object(sys, "prefix", str(release)):

                def refused():
                    with self.assertRaises(audit.host.BindingError):
                        audit.host.managed_binding(state)

                refused()
                marker.write_text(str(state))
                binding.write_text("initialize")
                for path in (marker, binding):
                    path.chmod(0o600)
                self.assertFalse(audit.host.managed_binding(state))
                current.symlink_to(release.name)
                refused()
                current.unlink()
                manifest.touch()
                refused()
                manifest.unlink()
                db.write_bytes(b"x" * 100)
                db.chmod(0o600)
                refused()
                st = db.stat()
                binding.write_text(f"{st.st_dev}:{st.st_ino}")
                self.assertTrue(audit.host.managed_binding(state))
                binding.chmod(0o644)
                refused()
                binding.chmod(0o600)
                binding.rename(base / "copy")
                binding.symlink_to(base / "copy")
                refused()
                binding.unlink()
                (base / "copy").rename(binding)
                self.assertTrue(audit.host.managed_binding(state))
                db.write_bytes(b"")
                refused()

    def test_existing_registry_is_required(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d).resolve()
            code = home / ".local/lib/mavris/build-example"
            code.mkdir(parents=True)
            legacy = home / ".local/share/model-audit"
            legacy.mkdir(parents=True)
            with (
                patch.object(Path, "home", return_value=home),
                patch.object(sys, "prefix", str(legacy / "venv")),
            ):
                with self.assertRaises(RuntimeError):
                    audit.state_dir(code)
                (code / "state-kind").write_text("legacy")
                with self.assertRaises(RuntimeError):
                    audit.state_dir(code)
                (legacy / "registry.sqlite3").touch()
                self.assertEqual(audit.state_dir(code), legacy)
                self.assertFalse((home / "Library").exists())

    def test_new_binding_cannot_switch_environment(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d).resolve()
            code = home / ".local/lib/mavris/build-example"
            code.mkdir(parents=True)
            (code / "state-kind").write_text("macos")
            fresh = home / "Library/Application Support/mavris"
            with (
                patch.object(Path, "home", return_value=home),
                patch.object(sys, "platform", "darwin"),
            ):
                with self.assertRaises(RuntimeError):
                    audit.state_dir(code)
                with patch.object(sys, "prefix", str(fresh / "venv")):
                    self.assertEqual(audit.state_dir(code), fresh)


class Evidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        (self.root / "reports").mkdir()
        path = self.root / "registry.sqlite3"
        self.db = sqlite3.connect(path)
        path.chmod(0o600)
        self.addCleanup(self.db.close)
        self.db.executescript(
            "create table runs(id,started,mode,status,context,summary);create table audits(run,model,result);"
        )
        h = "a" * 64
        self.a = dict(
            format="gguf",
            identity=[1, 1, 16],
            bytes=16,
            sha256=h,
            checks=dict(
                structure=True,
                Radar="CLEAN",
                ModelAudit=dict(success=True),
                YARA_prefix_bytes=16,
            ),
            numeric=dict(mode="FULL"),
            provenance=dict(expected=h, actual=h, source="fixture", verified=True),
        )
        self.m = dict(
            model="<inert>",
            artifacts=[self.a],
            findings=[],
            decision="PASS",
            incomplete=False,
            reuse="fresh attempt",
        )
        self.s = dict(
            discovered=1,
            inspected=1,
            unchanged=0,
            PASS=1,
            REVIEW=0,
            BLOCK=0,
            INCOMPLETE=0,
            coverage_errors=0,
            exit=0,
        )
        self.report = dict(
            run=1,
            mode="full",
            started="fixture",
            summary=self.s,
            models=[self.m],
            scope=dict(errors=[]),
        )

    def publish(self):
        self.db.execute(
            "insert into runs values(1,'fixture','full','finished',?,?)",
            (
                json.dumps(
                    {k: self.report[k] for k in ("signed_packs",) if k in self.report}
                ),
                json.dumps(self.s),
            ),
        )
        self.db.execute(
            "insert into audits values(1,?,?)", (self.m["model"], json.dumps(self.m))
        )
        self.db.commit()
        with contextlib.redirect_stdout(io.StringIO()):
            audit.reports(self.root, self.report)

    def test_match(self):
        self.publish()
        self.assertEqual(reconcile(self.root, 1), (1, 1, 0))

    def test_signed_gap_without_finding(self):
        snapshot = dict(releases=[], yara=[], gaps=[dict(reason="expired")])
        self.report["signed_packs"] = self.m["signed_packs"] = snapshot
        self.publish()
        with self.assertRaisesRegex(Discrepancy, "hidden signed gap"):
            reconcile(self.root, 1)

    def test_signed_member_missing(self):
        self.a["format"] = "source"
        rule = dict(region="source", status="ACTIVE", rule_sha256="b" * 64)
        self.report["signed_packs"] = self.m["signed_packs"] = dict(
            releases=[], yara=[rule], gaps=[]
        )
        self.publish()
        with self.assertRaisesRegex(Discrepancy, "missing member receipt"):
            reconcile(self.root, 1)

    def test_signed_member_extent(self):
        self.a["format"] = "text"
        rule = dict(region="configuration", status="ACTIVE", rule_sha256="b" * 64)
        self.report["signed_packs"] = self.m["signed_packs"] = dict(
            releases=[], yara=[rule], gaps=[]
        )
        self.a["signed_yara"] = [
            dict(
                receipt=rule,
                coverage="FULL_MEMBER",
                bytes_inspected=15,
                sha256="b" * 64,
                disposition=None,
            )
        ]
        self.publish()
        with self.assertRaisesRegex(Discrepancy, "member extent"):
            reconcile(self.root, 1)

    def test_registry_drift(self):
        self.publish()
        self.db.execute("delete from audits")
        self.db.commit()
        with self.assertRaisesRegex(Discrepancy, "missing registry"):
            reconcile(self.root, 1)

    def test_html_drift(self):
        self.publish()
        p = self.root / "reports/1.html"
        p.write_text(p.read_text().replace("CLEAN", "OTHER"))
        with self.assertRaisesRegex(Discrepancy, "HTML package"):
            reconcile(self.root, 1)

    def test_false_pass(self):
        self.a["provenance"].update(expected=None, verified=False)
        self.publish()
        with self.assertRaisesRegex(Discrepancy, "pass without reference"):
            reconcile(self.root, 1)

    def test_hidden_gap(self):
        self.m.update(
            decision="BLOCK", findings=[dict(level="BLOCK"), dict(level="INCOMPLETE")]
        )
        self.s.update(PASS=0, BLOCK=1, exit=20)
        self.publish()
        with self.assertRaisesRegex(Discrepancy, "hidden coverage"):
            reconcile(self.root, 1)

    def test_exit_drift(self):
        self.s.update(exit=20)
        self.publish()
        with self.assertRaisesRegex(Discrepancy, "exit precedence"):
            reconcile(self.root, 1)

    def test_private_modes(self):
        self.publish()
        (self.root / "reports/1.json").chmod(0o644)
        with self.assertRaisesRegex(Discrepancy, "nonprivate"):
            reconcile(self.root, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
