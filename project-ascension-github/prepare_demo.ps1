<#
.SYNOPSIS
    Project ASCENSION - Demo Environment Preparation Script
    
.DESCRIPTION
    Automates all pre-demo setup steps: validates prerequisites, generates demo
    scan files, seeds the database with historical data, generates compliance
    framework data, and verifies the environment is ready for demonstration.
    
.NOTES
    Version: 1.0
    Run this script BEFORE the demo to ensure everything is ready.
    Usage: .\prepare_demo.ps1 [-Reset] [-ReportCount 100] [-SkipSeed]
    
.PARAMETER Reset
    If specified, clears existing data before seeding (fresh start).
    
.PARAMETER ReportCount
    Number of historical reports to seed. Default: 100.
    
.PARAMETER SkipSeed
    If specified, skips database seeding (useful if data already exists).
#>

param(
    [switch]$Reset,
    [int]$ReportCount = 100,
    [switch]$SkipSeed
)

$ErrorActionPreference = "Stop"

# ============================================================================
# CONFIGURATION
# ============================================================================
$ProjectRoot = $PSScriptRoot
$VenvPath = Join-Path $ProjectRoot "venv"
$DataDir = Join-Path $ProjectRoot "data"
$EnvFile = Join-Path $ProjectRoot ".env"
$EnvExample = Join-Path $ProjectRoot ".env.example"
$RequirementsFile = Join-Path $ProjectRoot "requirements.txt"

# Demo files
$DemoFiles = @(
    "demo_data\demo_nmap.xml",
    "demo_data\demo_nessus.xml", 
    "demo_data\demo_burp.xml",
    "demo_data\demo_zap.json"
)

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================
function Write-StepHeader {
    param([string]$Step, [string]$Description)
    Write-Host ""
    Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor DarkGray
    Write-Host "  [$Step] $Description" -ForegroundColor Cyan
    Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor DarkGray
}

function Write-Success {
    param([string]$Message)
    Write-Host "  [OK] $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "  [!!] $Message" -ForegroundColor Yellow
}

function Write-Fail {
    param([string]$Message)
    Write-Host "  [FAIL] $Message" -ForegroundColor Red
}

function Write-Info {
    param([string]$Message)
    Write-Host "  [..] $Message" -ForegroundColor Gray
}

# ============================================================================
# BANNER
# ============================================================================
Write-Host ""
Write-Host "╔══════════════════════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host "║              PROJECT ASCENSION | Demo Prep                  ║" -ForegroundColor Green
Write-Host "║                   Version 2.3 (Production)                  ║" -ForegroundColor Green
Write-Host "╚══════════════════════════════════════════════════════════════╝" -ForegroundColor Green
Write-Host ""
Write-Host "  Parameters:" -ForegroundColor White
Write-Host "    Reset:       $Reset" -ForegroundColor Gray
Write-Host "    Reports:     $ReportCount" -ForegroundColor Gray
Write-Host "    Skip Seed:   $SkipSeed" -ForegroundColor Gray
Write-Host ""

$startTime = Get-Date
$checksPassed = 0
$checksFailed = 0

# ============================================================================
# STEP 1: PREREQUISITES CHECK
# ============================================================================
Write-StepHeader "1/8" "Checking Prerequisites"

# Python
try {
    $pythonVersion = python --version 2>&1
    if ($pythonVersion -match 'Python (\d+)\.(\d+)') {
        $major = [int]$Matches[1]
        $minor = [int]$Matches[2]
        if ($major -ge 3 -and $minor -ge 10) {
            Write-Success "Python $major.$minor detected"
            $checksPassed++
        } else {
            Write-Fail "Python 3.10+ required, found $($major).$($minor)"
            $checksFailed++
        }
    }
} catch {
    Write-Fail "Python not found in PATH"
    $checksFailed++
}

# Ternary Bonsai 27B GGUF file present
$BonsaiModelPath = Join-Path $ProjectRoot "Ternary\Ternary-Bonsai-27B-PQ2_0.gguf"
if (Test-Path $BonsaiModelPath) {
    Write-Success "Ternary Bonsai 27B GGUF found: $BonsaiModelPath"
    $checksPassed++
} else {
    Write-Fail "Ternary Bonsai 27B GGUF not found at $BonsaiModelPath"
    $checksFailed++
}

# ============================================================================
# STEP 2: INFERENCE SERVER CHECK (llama-server, default engine)
# ============================================================================
Write-StepHeader "2/8" "Verifying llama-server (Ternary Bonsai 27B)"

# Default engine is 'llamacpp_server', talking to an externally-run llama-server
# process (PrismML llama.cpp fork). Ollama cannot load this model's custom GGUF
# architecture/quantization -- see README.md for why.
try {
    $response = Invoke-RestMethod -Uri "http://localhost:8080/v1/models" -TimeoutSec 5 -ErrorAction Stop
    Write-Success "llama-server responding on localhost:8080 (Ternary Bonsai 27B)"
    $checksPassed++
} catch {
    Write-Warn "llama-server not responding on localhost:8080. Start it with:"
    Write-Warn "  llama-server -m Ternary\Ternary-Bonsai-27B-PQ2_0.gguf --host 0.0.0.0 --port 8080 -ngl 99"
    Write-Warn "(requires building https://github.com/PrismML-Eng/llama.cpp -- see README.md)"
    $checksFailed++
}

# ============================================================================
# STEP 3: ENVIRONMENT FILE
# ============================================================================
Write-StepHeader "3/8" "Checking Environment Configuration"

if (Test-Path $EnvFile) {
    Write-Success ".env file exists"
    $checksPassed++
} elseif (Test-Path $EnvExample) {
    Write-Info "Creating .env from .env.example..."
    Copy-Item $EnvExample $EnvFile
    Write-Success ".env created from template"
    $checksPassed++
} else {
    Write-Fail "Neither .env nor .env.example found"
    $checksFailed++
}

# ============================================================================
# STEP 4: VIRTUAL ENVIRONMENT & DEPENDENCIES
# ============================================================================
Write-StepHeader "4/8" "Verifying Virtual Environment"

if (Test-Path (Join-Path $VenvPath "Scripts\python.exe")) {
    Write-Success "Virtual environment exists at $VenvPath"
    $checksPassed++
    
    # Activate venv for subsequent steps
    $activateScript = Join-Path $VenvPath "Scripts\Activate.ps1"
    if (Test-Path $activateScript) {
        Write-Info "Activating virtual environment..."
        & $activateScript
        Write-Success "Virtual environment activated"
    }
} else {
    Write-Info "Creating virtual environment..."
    python -m venv $VenvPath
    $activateScript = Join-Path $VenvPath "Scripts\Activate.ps1"
    & $activateScript
    Write-Info "Installing dependencies..."
    pip install -r $RequirementsFile --quiet
    Write-Success "Virtual environment created and dependencies installed"
    $checksPassed++
}

# ============================================================================
# STEP 5: DATA DIRECTORY
# ============================================================================
Write-StepHeader "5/8" "Ensuring Data Directory Structure"

$dataDirs = @(
    $DataDir,
    (Join-Path $DataDir "compliance"),
    (Join-Path $DataDir "qdrant_db"),
    (Join-Path $DataDir "monitored"),
    (Join-Path $DataDir "updates"),
    (Join-Path $DataDir "logs")
)

foreach ($dir in $dataDirs) {
    if (-not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Write-Info "Created: $dir"
    }
}
Write-Success "All data directories verified"
$checksPassed++

# ============================================================================
# STEP 6: GENERATE DEMO SCAN FILES
# ============================================================================
Write-StepHeader "6/8" "Generating Demo Scan Files"

$allDemoFilesExist = $true
foreach ($file in $DemoFiles) {
    $filePath = Join-Path $ProjectRoot $file
    if (-not (Test-Path $filePath)) {
        $allDemoFilesExist = $false
        break
    }
}

if ($allDemoFilesExist -and -not $Reset) {
    Write-Success "All demo scan files already exist"
    foreach ($file in $DemoFiles) {
        $filePath = Join-Path $ProjectRoot $file
        $size = (Get-Item $filePath).Length
        $sizeKB = [math]::Round($size/1024, 1)
        Write-Info ('  ' + $file + ' (' + $sizeKB + ' KB)')
    }
    $checksPassed++
} else {
    Write-Info 'Generating demo scan files...'
    Push-Location (Join-Path $ProjectRoot "demo_data")
    try {
        $genScript = Join-Path $ProjectRoot "scripts\generate_test_data.py"
        if (-not (Test-Path $genScript)) { $genScript = Join-Path $ProjectRoot "generate_test_data.py" }
        python $genScript 2>&1 | Out-Null
        Write-Success "Demo scan files generated"
        foreach ($file in $DemoFiles) {
            $filePath = Join-Path $ProjectRoot $file
            if (Test-Path $filePath) {
                $size = (Get-Item $filePath).Length
                $sizeKB = [math]::Round($size/1024, 1)
                Write-Info ('  ' + $file + ' (' + $sizeKB + ' KB)')
            }
        }
        $checksPassed++
    } catch {
        Write-Fail ('Failed to generate demo scan files: ' + $_)
        $checksFailed++
    }
    Pop-Location
}

# ============================================================================
# STEP 7: SEED DATABASE
# ============================================================================
Write-StepHeader "7/8" "Seeding Database with Historical Data"

if ($SkipSeed) {
    Write-Info 'Skipping database seed (--SkipSeed flag set)'
} else {
    Push-Location $ProjectRoot
    try {
        # Generate compliance data first
        $complianceScript = Join-Path $DataDir "generate_compliance_data.py"
        if (Test-Path $complianceScript) {
            Write-Info "Generating compliance framework data..."
            python $complianceScript 2>&1 | Out-Null
            Write-Success 'Compliance data generated (NIST, MITRE, CAPEC, CWE)'
        }
        
        # Seed dashboard data
        Write-Info "Seeding $ReportCount historical reports..."
        $seedArgs = "--reports $ReportCount"
        if ($Reset) {
            $seedArgs += " --reset"
            Write-Info "Reset flag set - clearing existing data first"
        }
        $seedScript = Join-Path $ProjectRoot "scripts\seed_dashboard_data.py"
        if (-not (Test-Path $seedScript)) { $seedScript = Join-Path $ProjectRoot "seed_dashboard_data.py" }
        python $seedScript $seedArgs.Split(' ') 2>&1 | Out-Null
        Write-Success "$ReportCount historical reports seeded into database"
        $checksPassed++
    } catch {
        Write-Warn "Database seeding encountered an issue: $_"
        Write-Info "This is non-critical - demo can proceed with manual data generation"
        $checksFailed++
    }
    Pop-Location
}

# ============================================================================
# STEP 8: FINAL VERIFICATION
# ============================================================================
Write-StepHeader "8/8" "Final Verification"

# Check database
$dbPath = Join-Path $DataDir "pentest.db"
if (Test-Path $dbPath) {
    $dbSize = (Get-Item $dbPath).Length
    $dbSizeKB = [math]::Round($dbSize/1024, 1)
    Write-Success ('Database exists: ' + $dbSizeKB + ' KB')
    
    try {
        $dbPathForward = $dbPath -replace '\\', '/'
        $pyCode = 'import sqlite3; conn = sqlite3.connect("{0}"); print(conn.execute("SELECT COUNT(1) FROM reports").fetchone()[0])' -f $dbPathForward
        $reportCount = python -c $pyCode 2>&1
        Write-Success ('Reports in database: ' + $reportCount)
    } catch {
        Write-Info 'Could not query database (may need initialization)'
    }
} else {
    Write-Info "Database will be created on first launch"
}

# Check live feed
$feedPath = Join-Path $DataDir "live_feed.json"
if (Test-Path $feedPath) {
    Write-Success "Live feed file exists"
} else {
    Write-Info "Live feed will be created on first event"
}

# Check Qdrant
$qdrantPath = Join-Path $DataDir "qdrant_db"
if ((Test-Path $qdrantPath) -and ((Get-ChildItem $qdrantPath -Recurse | Measure-Object).Count -gt 0)) {
    Write-Success "Qdrant vector store exists and contains data"
} else {
    Write-Info "Qdrant is empty - ingest documents during demo for RAG functionality"
}

# ============================================================================
# SUMMARY
# ============================================================================
$elapsed = (Get-Date) - $startTime

Write-Host ""
Write-Host "╔══════════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║                   PREPARATION SUMMARY                       ║" -ForegroundColor Cyan
Write-Host "╠══════════════════════════════════════════════════════════════╣" -ForegroundColor Cyan
Write-Host "║  Checks Passed:  $checksPassed                                           ║" -ForegroundColor Green
Write-Host "║  Checks Failed:  $checksFailed                                           ║" -ForegroundColor $(if ($checksFailed -gt 0) { "Red" } else { "Green" })
Write-Host "║  Time Elapsed:   $([math]::Round($elapsed.TotalSeconds, 1))s                                       ║" -ForegroundColor White
Write-Host "╚══════════════════════════════════════════════════════════════╝" -ForegroundColor Cyan
Write-Host ""

if ($checksFailed -eq 0) {
    Write-Host "  DEMO ENVIRONMENT IS READY" -ForegroundColor Green
    Write-Host "  Launch with: .\boot_ascension.ps1" -ForegroundColor White
    Write-Host "  Or directly: streamlit run main.py" -ForegroundColor White
} else {
    Write-Host "  DEMO ENVIRONMENT HAS ISSUES" -ForegroundColor Yellow
    Write-Host "  Review the warnings above and resolve before presenting." -ForegroundColor Yellow
    Write-Host "  Most issues can be resolved by running the noted commands." -ForegroundColor Gray
}

Write-Host ""
Write-Host "  Full demo guide: docs\DEMO_PLAYBOOK.md" -ForegroundColor Gray
Write-Host "  Quick reference: docs\DEMO_QUICK_REFERENCE.md" -ForegroundColor Gray
Write-Host ""
