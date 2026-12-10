#!/usr/bin/env bash
# Start MALTRACE on Linux. Run ./setup_ubuntu.sh once first.
set -euo pipefail
cd "$(dirname "$0")"

PYTHON_EXE=${PYTHON_EXE:-static_analysis_engine/.venv/bin/python}
if [ ! -x "$PYTHON_EXE" ]; then
    echo "No Python environment at $PYTHON_EXE. Run ./setup_ubuntu.sh first."
    exit 1
fi
if [ ! -f frontend/dist/index.html ]; then
    echo "The dashboard is not built. Run ./setup_ubuntu.sh first."
    exit 1
fi

echo "Starting MALTRACE. Press Ctrl+C to stop it."
# Open the dashboard in the browser once the server has had a moment to start
if command -v xdg-open >/dev/null 2>&1; then
    port=$(grep -E '^PORT=' .env 2>/dev/null | cut -d= -f2 | tr -d '[:space:]')
    (sleep 3 && xdg-open "http://127.0.0.1:${port:-8000}" >/dev/null 2>&1 || true) &
fi
exec "$PYTHON_EXE" run_server.py
