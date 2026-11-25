@echo off
title Automated Malware Analysis & Threat Intelligence Platform
color 0B

echo ===============================================================================
echo   PS-02: AUTOMATED MALWARE ANALYSIS ^& THREAT INTELLIGENCE PLATFORM
echo   National Cyber Crime Investigation ^& Forensic Hackathon
echo ===============================================================================
echo.
echo [1/3] Checking environment and dependencies...

REM Check for virtual environment python
if exist "static_analysis_engine\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=static_analysis_engine\.venv\Scripts\python.exe"
    echo [*] Using project virtualenv: %PYTHON_EXE%
) else (
    set "PYTHON_EXE=python"
    echo [*] Using system python: python
)

echo.
echo [2/3] Launching web browser in 3 seconds...
start "" http://127.0.0.1:8000

echo.
echo [3/3] Starting FastAPI Platform Server on http://127.0.0.1:8000...
echo -------------------------------------------------------------------------------
echo [*] Press Ctrl+C at any time to gracefully stop the platform.
echo ===============================================================================
echo.

%PYTHON_EXE% run_server.py

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [!] Server exited with an error code: %ERRORLEVEL%
    pause
)
