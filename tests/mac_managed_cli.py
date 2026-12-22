"""Private online setup test. Requires an explicit, independently pinned Mac archive."""

from pathlib import Path
import hashlib
import json
import re
import os
import subprocess
import sys
import tarfile
import tempfile
import time


def main(archive, sha256):
    assert sys.platform == "darwin" and os.geteuid() and sys.flags.isolated
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()
        home = root / "Mac trial Ω"
        home.mkdir()
        with archive.open("rb") as stream:
            assert hashlib.file_digest(stream, "sha256").hexdigest() == sha256
            stream.seek(0)
            with tarfile.open(fileobj=stream) as tar:
                tar.extractall(root, filter="data")
        base = root / archive.name.removesuffix(".tar.gz")
        inventory = json.loads((base / "inventory.json").read_bytes())
        notices = (base / "THIRD_PARTY_NOTICES.md").read_text()
        assert "88 pinned dependency wheels" in notices
        for link in re.findall(r"\]\(([^)]+)\)", notices):
            if not link.startswith("https://"):
                target = (base / link).resolve(strict=True)
                assert target.is_relative_to(base) and target.is_file()
        (engine,) = inventory["yara-python"]["native_notices"].values()
        assert engine["direct_dylib"] == "/usr/lib/libSystem.B.dylib"
        assert engine["project_terms"] == "BSD-3-Clause"
        project_files = engine["project_scope"].split(", ")
        assert len(set(project_files)) == 6
        for path in project_files:
            assert f"`{path.removeprefix('libyara/')}`" in notices
        assert (
            hashlib.sha256(
                (base / "LICENSES/YARA-COPYING.txt").read_bytes()
            ).hexdigest()
            == inventory["yara-python"]["source_notice"]["sha256"]
        )
        for key, value in engine.items():
            if key.endswith("_notice_sha256"):
                assert f"(LICENSES/{value}.txt)" in notices
        script = base / "install.sh"
        wheels = sorted((base / "wheels").iterdir())
        assert len(wheels) == 2 and wheels[0].name.startswith("mavris-")
        assert wheels[1].name.startswith("yara_python-")
        env = dict(
            HOME=str(home),
            PATH="/usr/bin:/bin",
            MAVRIS_PYTHON=sys.executable,
        )

        def run(*cmd, status=0):
            start = time.monotonic()
            result = subprocess.run(
                cmd,
                env=env,
                cwd="/",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=600,
            )
            assert result.returncode == status, (cmd[1:], result.stdout[-500:])
            print(
                Path(cmd[0]).name,
                *cmd[1:2],
                status,
                round(time.monotonic() - start, 2),
                flush=True,
            )
            return result.stdout

        help_text = run(script, "--help")
        assert b"./install.sh" in help_text and b"--dry-run" in help_text
        assert b"--wheel" not in help_text and b"--offline" not in help_text
        guide = (base / "README.md").read_text()
        assert archive.name in guide and "git clone" not in guide
        assert "./install.sh --dry-run" in guide and "88 pinned wheels" in guide
        assert b"Downloads needed: 88" in run(script, "--dry-run")
        assert b"complete offline archive" in run(script, "--offline", status=40)
        assert b"own wheels" in run(script, "--wheelhouse", root, status=40)
        saved = root / "saved.whl"
        wheels[1].rename(saved)
        assert b"incomplete or changed" in run(script, "--yes", status=40)
        wheels[1].write_bytes(b"changed")
        assert b"incomplete or changed" in run(script, "--yes", status=40)
        saved.replace(wheels[1])
        assert not list(home.iterdir())
        result = run(script, "--yes")
        assert b"MAVRIS installed" in result and b"$HOME/.local/bin/mavris" in result
        env["PATH"] = f"{home}/.local/bin:/usr/bin:/bin"
        assert run("mavris", "--doctor") == run("model-audit", "--doctor")
        model = root / "inert.gguf"
        model.write_bytes(b"GGUF")
        run("mavris", "--quick", "--model", model, status=30)
        assert model.read_bytes() == b"GGUF"
        (registry,) = home.rglob("registry.sqlite3")
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from offline_cli import installed_members, template_demo

        counts = installed_members(home, inventory, supplemental=True)
        assert counts == {"notices": 141, "native": 158, "supplemental": 10}
        print("Installed member digests verified:", counts, flush=True)

        config = registry.parent / "config.toml"
        template_demo(
            lambda cmd, code: run(*cmd, status=code),
            home,
            registry.parent,
            config,
            config.read_text(),
            first_run=2,
        )
        # Exercise the actual managed recovery path with only disposable state.
        from offline_cli import digest

        def snapshot():
            return {
                p: digest(p)
                for p in (config, registry, *config.parent.glob("reports/*"))
                if p.is_file()
            }

        preserved = snapshot()
        assert len(preserved) >= 12
        launcher = home / ".local/bin/mavris"
        assert launcher.is_symlink()
        launcher.unlink()
        assert b"use --repair" in run(script, "--upgrade", "--yes", status=40)
        assert not os.path.lexists(launcher) and snapshot() == preserved
        run(script, "--repair", "--yes")
        assert launcher.is_symlink() and snapshot() == preserved
        assert run("mavris", "--doctor") == run("model-audit", "--doctor")
        assert installed_members(home, inventory, supplemental=True) == counts
        assert model.read_bytes() == b"GGUF"
        before = registry.read_bytes()
        run(script, "--uninstall", "--yes")
        assert registry.read_bytes() == before and snapshot() == preserved
        for cli in ("mavris", "model-audit"):
            assert not os.path.lexists(home / ".local/bin" / cli)


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 4 or sys.argv[1] != "--online":
        raise SystemExit("Use -IB tests/mac_managed_cli.py --online ARCHIVE SHA256")
    main(Path(sys.argv[2]), sys.argv[3])
