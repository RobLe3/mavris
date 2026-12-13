#!/bin/sh
set -eu
umask 077
base="$HOME/.local/share/model-audit"
mkdir -p "$base"/app "$base"/reports "$base"/logs "$base"/rules "$base"/tests "$HOME/.local/bin"
cp app/*.py "$base/app/"
cp rules/radar.yar rules/seed.json rules/README.md "$base/rules/"
cp requirements.lock sources.tsv "$base/"
[ -e "$base/config.toml" ] || cp config.toml "$base/"
[ ! -f README.md ] || cp README.md "$base/"
[ ! -f tests/test_audit.py ] || cp tests/*.py "$base/tests/"
cp model-audit "$HOME/.local/bin/"
