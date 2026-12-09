@echo off
title Automated Malware Analysis - Test Runner
color 0A

echo ===============================================================================
echo   AUTOMATED MALWARE ANALYSIS PLATFORM - VERIFICATION TEST RUNNER
echo ===============================================================================
echo.

if exist "static_analysis_engine\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=static_analysis_engine\.venv\Scripts\python.exe"
) else (
    set "PYTHON_EXE=python"
)

echo [1/2] Running Backend ^& API Integration Tests (12 Checkpoints)...
echo -------------------------------------------------------------------------------
%PYTHON_EXE% tests_backend.py
if %ERRORLEVEL% NEQ 0 (
    echo [FAIL] Backend integration tests failed!
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo [2/2] Running Static Analysis, Security, Perf ^& Integration Tests (Pytest)...
echo -------------------------------------------------------------------------------
%PYTHON_EXE% -m pytest "static_analysis_engine\tests" "tests_phase1_hardening.py" "tests_phase1_1_fixes.py" "tests_phase2_performance_ui.py" "tests_phase4_migrations.py" "tests_phase3_core.py" "tests_phase3_api.py" "tests_phase3_network.py" "tests_phase3_disk.py" "tests_phase3_dynamic.py" "tests_phase3_intel.py" "tests_phase6_workflow.py" "tests_phase7_security.py"
if %ERRORLEVEL% NEQ 0 (
    echo [FAIL] Pytest suites failed!
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo ===============================================================================
echo   [SUCCESS] ALL TEST SUITES PASSED! Disk tests are skipped where pytsk3 cannot load.
echo ===============================================================================
echo.
pause
