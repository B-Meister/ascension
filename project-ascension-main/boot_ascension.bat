@echo off
setlocal enabledelayedexpansion
title PROJECT ASCENSION - Launcher
echo ================================================================================
echo PROJECT ASCENSION ^| LOCAL LAUNCHER
echo Target: ASUS Ascent GX10
echo Mode: Air-Gapped / Single-User Security
echo ================================================================================
echo.

:: Ollama & Transformers Environment Tuning
:: (OLLAMA_* vars only take effect if INFERENCE_ENGINE=ollama; default is
::  'llamacpp_server', which talks to an externally-run llama-server process
::  serving Ternary Bonsai 27B -- see README.md "Deployment Instructions".)
set OLLAMA_FLASH_ATTENTION=1
set OLLAMA_KV_CACHE_TYPE=fp8
set TRANSFORMERS_VERBOSITY=error

:: Enterprise certificate detection if present
if exist "%USERPROFILE%\Downloads\Combined_pem.pem" (
    set PIP_CERT=%USERPROFILE%\Downloads\Combined_pem.pem
    set REQUESTS_CA_BUNDLE=%USERPROFILE%\Downloads\Combined_pem.pem
    set SSL_CERT_FILE=%USERPROFILE%\Downloads\Combined_pem.pem
)

:: Locate Python in virtual environment or PATH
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

:: Handle explicit setup / offline-install flag
if "%1"=="--setup" (
    echo [INFO] Running offline setup workflow...
    "%PYTHON_EXE%" scripts\preflight_check.py --offline-setup
    exit /b %errorlevel%
)
if "%1"=="--offline-setup" (
    echo [INFO] Running offline setup workflow...
    "%PYTHON_EXE%" scripts\preflight_check.py --offline-setup
    exit /b %errorlevel%
)

:: Run preflight checks (fail clearly before launch without downloading)
"%PYTHON_EXE%" scripts\preflight_check.py %*
if %errorlevel% neq 0 (
    echo.
    echo [CRITICAL] Preflight verification failed. Startup aborted.
    exit /b %errorlevel%
)

:: Launch Streamlit bound to local interface only
echo [INFO] Preflight checks passed. Launching UI Orchestrator...
echo [INFO] Binding to localhost (127.0.0.1:8501) for single-user local access.
echo.

"%PYTHON_EXE%" -m streamlit run main.py --server.headless true --server.address 127.0.0.1 --server.port 8501 --browser.gatherUsageStats false
