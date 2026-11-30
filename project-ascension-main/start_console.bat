@echo off
setlocal enabledelayedexpansion
title PROJECT ASCENSION - Live Console
echo ================================================================================
echo PROJECT ASCENSION ^| LIVE CONSOLE
echo Mode: Localhost-only (binds to 127.0.0.1) -- never expose this port externally.
echo ================================================================================
echo.

set PYTHON_EXE=
if exist "venv\Scripts\python.exe" (
    set "PYTHON_EXE=venv\Scripts\python.exe"
) else (
    where python >nul 2>&1
    if %errorlevel% equ 0 (
        set "PYTHON_EXE=python"
    )
)

if "%PYTHON_EXE%"=="" (
    echo [CRITICAL] Python runtime not found. Create or activate a virtual environment first.
    exit /b 1
)

if "%PORT%"=="" (
    set PORT=8799
)
echo [INFO] Launching Live Console at http://127.0.0.1:%PORT% ...
echo.

"%PYTHON_EXE%" run_console.py
