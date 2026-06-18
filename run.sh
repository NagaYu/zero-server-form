#!/usr/bin/env bash
# Zero-Server Form Fortress — one-command launcher.
# Creates a virtualenv (first run only), installs deps, and starts the collector.
#
#   ./run.sh            # start on http://127.0.0.1:8000
#   FORTRESS_PORT=9000 ./run.sh
#   FORTRESS_HOST=0.0.0.0 ./run.sh   # bind all interfaces (behind a proxy)
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
VENV=".venv"

if [ ! -d "$VENV" ]; then
  echo "▸ Creating virtualenv…"
  "$PY" -m venv "$VENV"
fi
# shellcheck disable=SC1091
source "$VENV/bin/activate"

echo "▸ Installing dependencies…"
pip install -q --upgrade pip
pip install -q -r requirements.txt

echo "▸ Starting Fortress Collector Core on ${FORTRESS_HOST:-127.0.0.1}:${FORTRESS_PORT:-8000}"
exec python -m app.main
