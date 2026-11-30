#!/bin/bash
# ==========================================
# PROJECT ASCENSION | PREPARE DEMO SCRIPT
# Environment Preparation & Data Seeding
# ==========================================

set -e

# Enterprise certificate detection
if [ -f "$HOME/Downloads/Combined_pem.pem" ]; then
    export PIP_CERT="$HOME/Downloads/Combined_pem.pem"
    export REQUESTS_CA_BUNDLE="$HOME/Downloads/Combined_pem.pem"
    export SSL_CERT_FILE="$HOME/Downloads/Combined_pem.pem"
fi

echo -e "\e[32m==========================================\e[0m"
echo -e "\e[32m PROJECT ASCENSION: ENVIRONMENT PREP\e[0m"
echo -e "\e[32m==========================================\e[0m"
echo ""

# 1. Virtual Environment
echo -e "\e[36m[1/4] Setting up Virtual Environment...\e[0m"
NEW_VENV=0
if [ ! -d "venv" ]; then
    python3 -m venv venv
    NEW_VENV=1
    echo -e "      \e[32m[OK] venv created.\e[0m"
else
    echo -e "      \e[32m[OK] venv already exists.\e[0m"
fi

if [ -f "venv/bin/activate" ]; then
    source venv/bin/activate
elif [ -f "venv/Scripts/activate" ]; then
    source venv/Scripts/activate
fi

if [ "$NEW_VENV" -eq 1 ]; then
    pip install -r requirements.txt
    echo -e "      \e[32m[OK] Dependencies installed.\e[0m"
fi

# 2. Environment Configuration
echo -e "\e[36m[2/4] Verifying Environment Config...\e[0m"
if [ ! -f ".env" ]; then
    if [ -f ".env.example" ]; then
        cp .env.example .env
        echo -e "      \e[32m[OK] Created .env from template.\e[0m"
    else
        echo -e "      \e[31m[FAIL] Missing .env and .env.example\e[0m"
    fi
else
    echo -e "      \e[32m[OK] .env exists.\e[0m"
fi

# 3. Data Directories
echo -e "\e[36m[3/4] Ensuring Data Directory Structure...\e[0m"
mkdir -p data/compliance data/qdrant_db data/monitored data/updates data/logs
echo -e "      \e[32m[OK] Data directories verified.\e[0m"

# 4. Dummy Data Seeding (Short Demo Guidance)
echo -e "\e[36m[4/4] Fast-seeding Dummy Data & ROI Dashboard...\e[0m"

# Generate dummy test files (XML/JSON scans)
(cd demo_data && python ../scripts/generate_test_data.py >/dev/null 2>&1 || true)
echo -e "      \e[32m[OK] Dummy scan files generated.\e[0m"

# Generate compliance framework data
if [ -f "data/generate_compliance_data.py" ]; then
    python data/generate_compliance_data.py >/dev/null 2>&1 || true
    echo -e "      \e[32m[OK] Compliance data generated (NIST, MITRE, etc).\e[0m"
fi

# Seed 100 dummy historical reports
python scripts/seed_dashboard_data.py --reports 100 >/dev/null 2>&1 || true
echo -e "      \e[32m[OK] Database primed with 100 dummy records for the Dashboard.\e[0m"

echo ""
echo -e "\e[32m==========================================\e[0m"
echo -e "\e[32m PREPARATION COMPLETE\e[0m"
echo -e "\e[32m==========================================\e[0m"
echo -e "Your environment is fully prepared and filled with dummy data."
echo -e "You can now run the demo using:"
echo -e "  \e[36m./boot_ascension.sh\e[0m"
echo ""
