# Legacy Mac installation

**Legacy procedure only: check out 5754e7d first. Never run deploy.sh from development HEAD.**

Use a trusted checkout of [RobLe3/mavris](https://github.com/RobLe3/mavris)
with private repository access. This interim source installer targets macOS
arm64 with Python 3.12 and sandbox-exec. It does not publish packages or
automatically start a model scan. A release installer and offline wheelhouse
are not yet qualified.

**Existing rc9–rc15 installation:** from the checkout, run `sh deploy.sh` using
the existing verified environment. Do not initialize a new environment.
The script checks the previous launcher, registry integrity, rules, dependency
lock and exclusive audit lock. It refuses to replace unrelated commands or
choose between two registries. It stages code outside the state directory and
runs the doctor before activation. Stop if it reports an error.

**Fresh installation only** (requires network access to obtain approved
wheels; run from the checkout in a subshell):

    (
      set -eu
      umask 077
      base="$HOME/Library/Application Support/mavris"
      test ! -e "$HOME/.local/share/model-audit"
      test ! -e "$base"
      python3.12 -m venv "$base/venv"
      "$base/venv/bin/python" -Im pip install --only-binary=:all: --require-hashes -r requirements.lock
      sh deploy.sh
      "$HOME/.local/bin/mavris" --doctor
    )

Code is staged in `~/.local/lib/mavris/`. The `current` link selects one
implementation for both commands. The installation binding controls which
state directory is used. Do not delete the original state or venv. If rolling
back the initial rename, stop all audits first. Verify the saved launcher
`~/.local/lib/mavris/legacy-launcher.rc9` against the pre-rename Git revision,
then restore that executable at `~/.local/bin/model-audit` **by replacing
the symlink itself**, never copying through it. Remove only the new
`~/.local/bin/mavris` link after verifying its target. The original code and
registry are still in place. Do not remove historical reports or model files.

To run the regression suite in the prepared environment, set `base` to the
applicable state directory above, then run:

    "$base/venv/bin/python" -IB tests/test_audit.py
    "$base/venv/bin/python" -IB tests/test_evidence.py
    "$base/venv/bin/python" -IB tests/controls.py
    "$base/venv/bin/python" -IB tests/rules_cli.py
