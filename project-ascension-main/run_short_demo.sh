#!/bin/bash
# ==========================================
# PROJECT ASCENSION | 15-MINUTE DEMO LAUNCHER (LINUX)
# Target: Executive & Client Demonstrations
# ==========================================

set -e

echo -e "\e[32m==========================================\e[0m"
echo -e "\e[32m INITIALIZING 15-MINUTE SHORT DEMO...\e[0m"
echo -e "\e[32m==========================================\e[0m"

# 1. Check Virtual Environment
if [ ! -f "venv/bin/python" ]; then
    echo -e "\e[31mCRITICAL: venv not found. Please run prepare_demo.sh first.\e[0m"
    exit 1
fi
PYTHON_EXE="venv/bin/python"
STREAMLIT_EXE="venv/bin/streamlit"

# 2. Seed Dashboard Data (Silently)
echo -e "\e[36m [1/3] Fast-seeding Historical ROI Dashboard Data...\e[0m"
# Generate test files if they don't exist
$PYTHON_EXE generate_test_data.py >/dev/null 2>&1 || true
# Generate compliance data if it doesn't exist
$PYTHON_EXE data/generate_compliance_data.py >/dev/null 2>&1 || true
# Seed 100 reports
$PYTHON_EXE seed_dashboard_data.py --reports 100 >/dev/null 2>&1 || true
echo -e "\e[32m       [OK] Database primed with 100 records.\e[0m"

# 3. Start Background Services
echo -e "\e[36m [2/3] Launching Live Feed & CLIO Simulation Services...\e[0m"

# Start Bridge (Passive Data Store)
$PYTHON_EXE -m modules.bridge > bridge.log 2> bridge_err.log &
BRIDGE_PID=$!

# Start War Room Sim (Active Event Generator to simulate CLIO traffic)
$PYTHON_EXE -m modules.sim_war_room > sim.log 2> sim_err.log &
SIM_PID=$!

echo -e "\e[32m       [OK] Background services (Bridge + CLIO Sim) online.\e[0m"

# Function to clean up background processes on exit
cleanup() {
    echo -e "\n\e[33mShutting down background services...\e[0m"
    kill $BRIDGE_PID 2>/dev/null || true
    kill $SIM_PID 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# 4. Boot Streamlit
echo -e "\e[36m [3/3] Booting Streamlit Interface...\e[0m"
echo ""
echo -e "\e[32m==========================================\e[0m"
echo -e "\e[32m SYSTEM ONLINE at http://localhost:8501\e[0m"
echo -e "\e[32m To cleanly shut down, press Ctrl+C.\e[0m"
echo -e "\e[32m==========================================\e[0m"
echo ""

# Run Streamlit Headless
$STREAMLIT_EXE run main.py --server.headless true
