<#
.SYNOPSIS
    Project ASCENSION - Live Console PowerShell Launcher
.DESCRIPTION
    Starts the standalone Live Console web server (AI chat, recordable
    terminal, session-to-report generation, AI Debug panel). Binds to
    127.0.0.1 only -- never expose this port externally.
#>

$ErrorActionPreference = "Stop"

Write-Host "================================================================================" -ForegroundColor Cyan
Write-Host "PROJECT ASCENSION | LIVE CONSOLE" -ForegroundColor Cyan
Write-Host "Mode: Localhost-only (binds to 127.0.0.1) -- never expose this port externally." -ForegroundColor Gray
Write-Host "================================================================================" -ForegroundColor Cyan
Write-Host ""

$PythonExe = ""
if (Test-Path "venv\Scripts\python.exe") {
    $PythonExe = "venv\Scripts\python.exe"
} elseif (Get-Command "python" -ErrorAction SilentlyContinue) {
    $PythonExe = "python"
} else {
    Write-Error "[CRITICAL] Python runtime not found. Create or activate a virtual environment first."
    Exit 1
}

$port = if ($env:PORT) { $env:PORT } else { "8799" }
Write-Host "[INFO] Launching Live Console at http://127.0.0.1:$port ..." -ForegroundColor Green
Write-Host ""

& $PythonExe run_console.py
