#!/bin/sh
# Build a single-file executable zipapp: dist/syslog-exporter.pyz
# Usage: ./build_pyz.sh [output-path]      (needs only python3 >= 3.9)
# Run it with:  python3 dist/syslog-exporter.pyz --help   (or ./dist/syslog-exporter.pyz)
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/dist/syslog-exporter.pyz}"
PY="${PYTHON:-python3}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$(dirname "$OUT")"
cp -R "$HERE/syslog_exporter" "$TMP/syslog_exporter"
find "$TMP" -name '__pycache__' -type d -prune -exec rm -rf {} +
"$PY" -m zipapp "$TMP" -m "syslog_exporter.cli:main" -p "/usr/bin/env python3" -c -o "$OUT"
chmod +x "$OUT"
echo "built $OUT"
