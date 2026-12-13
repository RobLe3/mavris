"""Non-scanning controls for full-run evidence reconciliation."""

import contextlib, io, json, sqlite3, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch

here = Path(__file__).resolve().parent
sys.path[:0] = [str(here), str(here.parent / "app")]
import audit
from evidence_check import Discrepancy, reconcile


class InstallationBinding(unittest.TestCase):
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
            "insert into runs values(1,'fixture','full','finished','{}',?)",
            (json.dumps(self.s),),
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
