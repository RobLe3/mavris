"""Inert negative controls for setup pins, network choice and removal boundaries."""

from pathlib import Path
import sys
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import json

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import setup


class SetupTests(unittest.TestCase):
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
            for binary, choice, message in (
                (str(home / "missing"), "", "Install CPython"),
                (sys.executable, "n\n", "Cancelled"),
                (sys.executable, "", "EOFError"),
            ):
                proc = subprocess.run(
                    [setup.ROOT / "install.sh", "--offline"],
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
                self.assertEqual(list(home.iterdir()), [])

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
        with patch.object(setup.platform, "mac_ver", return_value=("14.7",)):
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
        for libc in (("musl", "1.2"), ("glibc", "2.27"), ("glibc", "unknown")):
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
            setup.install(args)
            fetch.assert_not_called()
            self.assertEqual(list(Path(d).iterdir()), [])

    def test_offline_never_downloads(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(setup, "download") as fetch,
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

    def test_offline_build_does_not_depend_on_filename_or_parsed_flag(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(setup, "BUNDLE_ONLY", True),
            patch.object(setup.http.client, "HTTPSConnection") as https,
            patch.object(setup, "install") as install,
            patch.object(setup, "ROOT", Path(d)),
            patch.object(sys, "argv", ["setup.py", "--yes"]),
        ):
            with self.assertRaisesRegex(RuntimeError, "offline manifest"):
                setup.main()
            install.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, "cannot download"):
                setup.download(
                    "https://files.pythonhosted.org/example", Path(d) / "file"
                )
            https.assert_not_called()

    def test_refuse_redirect(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(setup.http.client, "HTTPSConnection") as https,
        ):
            response = https.return_value.getresponse.return_value
            response.status = 302
            dest = Path(d) / "fixture.whl"
            with self.assertRaises(RuntimeError):
                setup.download(
                    "https://files.pythonhosted.org/packages/example.whl", dest
                )
            self.assertFalse(dest.exists())
            https.assert_called_once_with("files.pythonhosted.org", timeout=30)
            response.read.assert_not_called()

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
            setup.download("https://files.pythonhosted.org/packages/example.whl", dest)
            https.return_value.request.assert_called_once_with(
                "GET", "/packages/example.whl"
            )
            self.assertEqual(dest.read_bytes(), b"inert")

    def test_remove_owned_only(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d).resolve()
            state = base / "state"
            state.mkdir()
            current = base / "current"
            user_file = base / "example.gguf"
            user_file.write_bytes(b"GGUF")
            for n in (1, 2):
                release = base / f"release-{n}"
                release.mkdir(mode=0o700)
                current.symlink_to(release.name)
                (release / ".mavris-state").write_text(str(state))
                owned = release / "bin"
                owned.mkdir()
                (owned / "tool").write_text("installed")
                (owned / "link").symlink_to(user_file)
                modified = release / "config"
                modified.write_text("default")
                entries = setup.contents(release)
                entries["../example.gguf"] = ["file", setup.digest(user_file)]
                (release / ".mavris-files.json").write_text(json.dumps(entries))
                modified.write_text("keep")
                (release / "extra").mkdir()
                setup.remove(base, current, {}, state)
                self.assertEqual(user_file.read_bytes(), b"GGUF")
                self.assertFalse(owned.exists())
                self.assertEqual(modified.read_text(), "keep")
                self.assertTrue((release / "extra").is_dir())


if __name__ == "__main__":
    unittest.main()
