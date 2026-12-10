#!/usr/bin/env bash
# Run every MALTRACE test suite on Linux (the same suites as run_tests.bat).
set -euo pipefail
cd "$(dirname "$0")"

PYTHON_EXE=${PYTHON_EXE:-static_analysis_engine/.venv/bin/python}
[ -x "$PYTHON_EXE" ] || PYTHON_EXE=python3

# Tests never touch the real database, evidence or logs: everything goes to a new temporary folder
TEST_ROOT=$(mktemp -d -t maltrace-tests-XXXXXX)
export DATA_DIR="$TEST_ROOT/data"
export DATABASE_PATH="$TEST_ROOT/data/investigations.db"
export UPLOADS_DIR="$TEST_ROOT/data/quarantine_uploads"
export LOG_DIR="$TEST_ROOT/logs"
export PYTHONDONTWRITEBYTECODE=1
echo "Test data folder: $TEST_ROOT"

echo
echo "[1/3] Backend and API integration checkpoints"
"$PYTHON_EXE" tests_backend.py

echo
echo "[2/3] Static engine, platform, security and integration tests (pytest)"
"$PYTHON_EXE" -m pytest -p no:cacheprovider static_analysis_engine/tests \
    tests_phase1_hardening.py tests_phase1_1_fixes.py tests_phase2_performance_ui.py \
    tests_phase4_migrations.py tests_phase3_core.py tests_phase3_api.py tests_phase3_network.py \
    tests_phase3_disk.py tests_phase3_dynamic.py tests_phase3_intel.py tests_phase6_workflow.py \
    tests_phase7_security.py tests_phase8_integration.py tests_module_availability.py

echo
echo "[3/3] Dashboard: client tests, lint and production build"
if command -v npm >/dev/null 2>&1; then
    (cd frontend && npm test && npm run lint && npm run build)
else
    echo "[SKIP] npm is not installed; dashboard checks not run."
fi

echo
echo "ALL TEST SUITES PASSED. Test data was kept in $TEST_ROOT and can be deleted."
