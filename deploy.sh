#!/bin/sh
# macOS source deployment into an already prepared, hash-locked environment.
set -eu
umask 077
cd "$(dirname "$0")"
legacy="$HOME/.local/share/model-audit"
state="$HOME/Library/Application Support/mavris"
if [ -e "$legacy" ] || [ -L "$legacy" ]; then
    [ ! -e "$state/registry.sqlite3" ] || { echo "Two registries: refusing to choose." >&2; exit 40; }
    state="$legacy"
fi
[ -x "$state/venv/bin/python" ] || { echo "MAVRIS requires a prepared Python 3.12 environment." >&2; exit 40; }
exec "$state/venv/bin/python" -IB scripts/deploy.py
