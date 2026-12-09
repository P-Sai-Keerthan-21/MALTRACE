@echo off
setlocal
title Automated Malware Analysis - Test Runner
color 0A

echo ===============================================================================
echo   AUTOMATED MALWARE ANALYSIS PLATFORM - VERIFICATION TEST RUNNER
echo ===============================================================================
echo.

rem A PYTHON_EXE set before running this script is used as it is
if not defined PYTHON_EXE (
    if exist "static_analysis_engine\.venv\Scripts\python.exe" (
        set "PYTHON_EXE=static_analysis_engine\.venv\Scripts\python.exe"
    ) else (
        set "PYTHON_EXE=python"
    )
)

rem Tests never touch the real database, evidence or logs: everything goes to a new temporary folder
set "TEST_ROOT=%TEMP%\maltrace-tests-%RANDOM%%RANDOM%"
mkdir "%TEST_ROOT%"
set "DATA_DIR=%TEST_ROOT%\data"
set "DATABASE_PATH=%TEST_ROOT%\data\investigations.db"
set "UPLOADS_DIR=%TEST_ROOT%\data\quarantine_uploads"
set "LOG_DIR=%TEST_ROOT%\logs"
set "PYTHONDONTWRITEBYTECODE=1"
echo Test data folder: %TEST_ROOT%
echo.

echo [1/3] Running Backend ^& API Integration Tests (12 Checkpoints)...
echo -------------------------------------------------------------------------------
%PYTHON_EXE% tests_backend.py
if %ERRORLEVEL% NEQ 0 (
    echo [FAIL] Backend integration tests failed!
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo [2/3] Running Static Analysis, Security, Perf ^& Integration Tests (Pytest)...
echo -------------------------------------------------------------------------------
%PYTHON_EXE% -m pytest -p no:cacheprovider "static_analysis_engine\tests" "tests_phase1_hardening.py" "tests_phase1_1_fixes.py" "tests_phase2_performance_ui.py" "tests_phase4_migrations.py" "tests_phase3_core.py" "tests_phase3_api.py" "tests_phase3_network.py" "tests_phase3_disk.py" "tests_phase3_dynamic.py" "tests_phase3_intel.py" "tests_phase6_workflow.py" "tests_phase7_security.py" "tests_phase8_integration.py" "tests_module_availability.py"
if %ERRORLEVEL% NEQ 0 (
    echo [FAIL] Pytest suites failed!
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo [3/3] Dashboard: client tests, lint and production build...
echo -------------------------------------------------------------------------------
where npm >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo [SKIP] npm is not installed; dashboard checks not run.
) else (
    pushd frontend
    call npm test || (popd & echo [FAIL] Dashboard client tests failed! & pause & exit /b 1)
    call npm run lint || (popd & echo [FAIL] Dashboard lint failed! & pause & exit /b 1)
    call npm run build || (popd & echo [FAIL] Dashboard build failed! & pause & exit /b 1)
    popd
)

echo.
echo ===============================================================================
echo   [SUCCESS] ALL TEST SUITES PASSED! Disk tests are skipped where pytsk3 cannot load.
echo   Test data was kept in %TEST_ROOT% and can be deleted.
echo ===============================================================================
echo.
pause
