<#
.SYNOPSIS
    Project ASCENSION - PowerShell Launcher
.DESCRIPTION
    Runs preflight checks and launches the Streamlit application bound to localhost.
    Does not run pip install or pull models during normal startup.
.PARAMETER OfflineSetup
    Run the explicit offline setup workflow.
.PARAMETER SkipModelCheck
    Skip Ollama service and model checks.
#>
param(
    [switch]$OfflineSetup,
    [switch]$SkipModelCheck
)

$ErrorActionPreference = "Stop"

Write-Host "================================================================================" -ForegroundColor Cyan
Write-Host "PROJECT ASCENSION | LOCAL LAUNCHER" -ForegroundColor Cyan
Write-Host "Target: ASUS Ascent GX10" -ForegroundColor Gray
Write-Host "Mode: Air-Gapped / Single-User Security" -ForegroundColor Gray
Write-Host "================================================================================" -ForegroundColor Cyan
Write-Host ""

# These only take effect if INFERENCE_ENGINE=ollama (default is 'llamacpp_server',
# which talks to an externally-run `llama-server` process serving Ternary Bonsai
# 27B -- see README.md "Deployment Instructions" for how to build and start it).
$env:OLLAMA_FLASH_ATTENTION = "1"
$env:OLLAMA_KV_CACHE_TYPE = "fp8"
$env:TRANSFORMERS_VERBOSITY = "error"

# Enterprise certificate detection if present
if (Test-Path "$HOME\Downloads\Combined_pem.pem") {
    $env:PIP_CERT = "$HOME\Downloads\Combined_pem.pem"
    $env:REQUESTS_CA_BUNDLE = "$HOME\Downloads\Combined_pem.pem"
    $env:SSL_CERT_FILE = "$HOME\Downloads\Combined_pem.pem"
}

# Locate Python
$PythonExe = ""
if (Test-Path "venv\Scripts\python.exe") {
    $PythonExe = "venv\Scripts\python.exe"
} elseif (Get-Command "python" -ErrorAction SilentlyContinue) {
    $PythonExe = "python"
} else {
    Write-Error "[CRITICAL] Python runtime not found. Create or activate a virtual environment first."
    Exit 1
}

# Explicit offline setup
if ($OfflineSetup) {
    Write-Host "[INFO] Running offline setup workflow..." -ForegroundColor Yellow
    & $PythonExe "scripts/preflight_check.py" --offline-setup
    Exit $LASTEXITCODE
}

# Run preflight checks
$preflightArgs = @("scripts/preflight_check.py")
if ($SkipModelCheck) {
    $preflightArgs += "--skip-model-check"
}

& $PythonExe $preflightArgs
if ($LASTEXITCODE -ne 0) {
    Write-Host ""
    Write-Host "[CRITICAL] Preflight verification failed. Startup aborted." -ForegroundColor Red
    Exit $LASTEXITCODE
}

# Launch Streamlit bound to local interface only
Write-Host "[INFO] Preflight checks passed. Launching UI Orchestrator..." -ForegroundColor Green
Write-Host "[INFO] Binding to localhost (127.0.0.1:8501) for single-user local access." -ForegroundColor Green
Write-Host ""

& $PythonExe -m streamlit run main.py --server.headless true --server.address 127.0.0.1 --server.port 8501 --browser.gatherUsageStats false
