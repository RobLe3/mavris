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
