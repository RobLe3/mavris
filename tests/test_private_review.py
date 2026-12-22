"""Private release controls. No remote, user Git configuration or real secrets."""

import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import private_review as review


class PrivateReview(unittest.TestCase):
    def test_content_boundaries(self):
        for path in (
            b"example.GGUF",
            b"data/registry.sqlite3-wal",
            b"reports/1.json",
            b".env",
            b"config.toml",
            b"evidence/marker",
            b"data/model.safetensors",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                review.inspect(path, b"100644", b"ordinary text")
        review.inspect(b"model-audit", b"120000", b"mavris", historical=True)
        with self.assertRaises(ValueError):
            review.inspect(b"model-audit", b"120000", b"mavris")
        with self.assertRaises(ValueError):
            review.inspect(b"link", b"120000", b"mavris")

    def test_current_identity_without_rewriting_history(self):
        for text in (
            b"https://github.com/RobLe3/" + b"model-audit.git",
            b"git@github.com:roble3/" + b"model-audit",
            b"    $ ./model-audit --quick",
            b"Try `model-audit --doctor` first.",
            b"python3.12 -m model_audit --help",
            b"[scanner](../model-audit#usage)",
            b"[launcher]: ./model-audit",
            b'<a href="model-audit">Run</a>',
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                review.inspect(b"guide.md", b"100644", text)
            review.inspect(b"guide.md", b"100644", text, historical=True)
        for text in (
            b"https://www.promptfoo.dev/docs/model-audit/scanners/",
            b"Legacy command: `model-audit`",
            b"[Promptfoo](https://www.promptfoo.dev/docs/model-audit/scanners/)",
            b"Keep ~/.local/share/model-audit/ and LMSCA-TPL-001.",
            b"Try `python -m mavris --quick`.",
            b"    mavris --quick",
        ):
            review.inspect(b"guide.md", b"100644", text)
        with self.assertRaises(ValueError):
            review.inspect(b"model-audit", b"100755", b"compatibility wrapper")
        with self.assertRaises(ValueError):
            review.inspect(b"guide.svg", b"100644", b'<a href="./model-audit"/>')
        review.inspect(b"test.py", b"100644", b"model-audit --doctor")

    def test_staged_and_deleted_history(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()

            def git(*args):
                review.git(
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=test@example.invalid",
                    *args,
                )

            with (
                patch.object(review, "ROOT", root),
                patch.dict(
                    os.environ,
                    {
                        "HOME": str(root),
                        "GIT_CONFIG_NOSYSTEM": "1",
                        "PATH": os.environ["PATH"],
                    },
                    clear=True,
                ),
            ):
                git("init", "-q")
                text = root / "fixture.txt"
                text.write_text("ordinary text")
                git("add", "fixture.txt")
                git("commit", "-qm", "clean control")
                review.main()
                text.write_text(
                    "github_token = gh"
                    + "p_"
                    + hashlib.sha256(b"inert positive test").hexdigest()[:36]
                )
                git("add", "fixture.txt")
                text.write_text("ordinary text")
                with self.assertRaisesRegex(ValueError, "secret check"):
                    review.main()
                git("commit", "-qm", "synthetic control")
                git("add", "fixture.txt")
                git("commit", "-qm", "restore clean contents")
                with self.assertRaisesRegex(ValueError, "secret check"):
                    review.main()


if __name__ == "__main__":
    unittest.main()
