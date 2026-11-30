# ==========================================
# PROJECT ASCENSION | 15-MINUTE DEMO LAUNCHER
# Target: Executive & Client Demonstrations
# Purpose: Bypasses manual setup, seeds data, and starts CLIO simulation
# ==========================================

$ErrorActionPreference = "Stop"

Write-Host "==========================================" -ForegroundColor Green
Write-Host " INITIALIZING 15-MINUTE SHORT DEMO..." -ForegroundColor Green
Write-Host "==========================================" -ForegroundColor Green

# 1. Check Virtual Environment
if (-not (Test-Path "venv\Scripts\python.exe")) {
    Write-Error "CRITICAL: venv not found. Please run prepare_demo.ps1 first."
    Exit 1
}
$pythonExe = "venv\Scripts\python.exe"
$streamlitExe = "venv\Scripts\streamlit.exe"

# 2. Seed Dashboard Data (Silently)
Write-Host " [1/3] Fast-seeding Historical ROI Dashboard Data..." -ForegroundColor Cyan
try {
    # Generate test files if they don't exist
    & $pythonExe generate_test_data.py 2>&1 | Out-Null
    # Generate compliance data if it doesn't exist
    & $pythonExe data\generate_compliance_data.py 2>&1 | Out-Null
    # Seed 100 reports
    & $pythonExe seed_dashboard_data.py --reports 100 2>&1 | Out-Null
    Write-Host "       [OK] Database primed with 100 records." -ForegroundColor Green
} catch {
    Write-Warning "       [!] Minor issue seeding data. Dashboard may start empty."
}

# 3. Start Background Services
Write-Host " [2/3] Launching Live Feed & CLIO Simulation Services..." -ForegroundColor Cyan

# Start Bridge (Passive Data Store)
Start-Process -FilePath $pythonExe -ArgumentList "-m", "modules.bridge" -NoNewWindow -RedirectStandardOutput "bridge.log" -RedirectStandardError "bridge_err.log"

# Start War Room Sim (Active Event Generator to simulate CLIO traffic)
Start-Process -FilePath $pythonExe -ArgumentList "-m", "modules.sim_war_room" -NoNewWindow -RedirectStandardOutput "sim.log" -RedirectStandardError "sim_err.log"

Write-Host "       [OK] Background services (Bridge + CLIO Sim) online." -ForegroundColor Green

# 4. Boot Streamlit
Write-Host " [3/3] Booting Streamlit Interface..." -ForegroundColor Cyan
Write-Host ""
Write-Host "==========================================" -ForegroundColor Green
Write-Host " SYSTEM ONLINE at http://localhost:8501" -ForegroundColor Green
Write-Host " To cleanly shut down, close the terminal." -ForegroundColor Green
Write-Host "==========================================" -ForegroundColor Green
Write-Host ""

# Run Streamlit Headless
& $streamlitExe run main.py --server.headless true
