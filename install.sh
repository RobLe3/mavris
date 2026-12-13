#!/bin/sh
set -eu
umask 077
root=$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd -P)
python=${MAVRIS_PYTHON:-python3.12}
if ! command -v "$python" >/dev/null 2>&1; then
    echo "Install CPython 3.12 (python.org on macOS, distribution packages including venv on Linux) or set MAVRIS_PYTHON to its absolute path." >&2
    exit 40
fi
exec "$python" -IB "$root/scripts/setup.py" "$@"
