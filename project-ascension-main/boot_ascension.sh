#!/usr/bin/env bash
# ==============================================================================
# PROJECT ASCENSION | LINUX LAUNCHER
# Target: ASUS Ascent GX10
# Mode: Air-Gapped / Single-User Security
# ==============================================================================

set -eo pipefail

echo "================================================================================"
echo "PROJECT ASCENSION | LOCAL LAUNCHER"
echo "Target: ASUS Ascent GX10"
echo "Mode: Air-Gapped / Single-User Security"
echo "================================================================================"
echo ""

# These only take effect if INFERENCE_ENGINE=ollama (default is 'llamacpp_server',
# which talks to an externally-run `llama-server` process serving Ternary Bonsai
# 27B -- see README.md "Deployment Instructions" for how to build and start it).
export OLLAMA_FLASH_ATTENTION=1
export OLLAMA_KV_CACHE_TYPE="fp8"
export TRANSFORMERS_VERBOSITY="error"

if [ -f "$HOME/Downloads/Combined_pem.pem" ]; then
    export PIP_CERT="$HOME/Downloads/Combined_pem.pem"
    export REQUESTS_CA_BUNDLE="$HOME/Downloads/Combined_pem.pem"
    export SSL_CERT_FILE="$HOME/Downloads/Combined_pem.pem"
fi

# Locate Python executable
PYTHON_EXE=""
if [ -f "venv/bin/python" ]; then
    PYTHON_EXE="venv/bin/python"
elif [ -f "venv/Scripts/python.exe" ]; then
    PYTHON_EXE="venv/Scripts/python.exe"
elif command -v python3 &>/dev/null; then
    PYTHON_EXE="python3"
elif command -v python &>/dev/null; then
    PYTHON_EXE="python"
else
    echo "[CRITICAL] Python runtime not found. Create or activate a virtual environment first."
    exit 1
fi

# Explicit offline setup check
if [ "$1" = "--setup" ] || [ "$1" = "--offline-setup" ]; then
    echo "[INFO] Running offline setup workflow..."
    "$PYTHON_EXE" scripts/preflight_check.py --offline-setup
    exit $?
fi

# Run preflight check
"$PYTHON_EXE" scripts/preflight_check.py "$@"
PREFLIGHT_STATUS=$?

if [ $PREFLIGHT_STATUS -ne 0 ]; then
    echo ""
    echo "[CRITICAL] Preflight verification failed. Startup aborted."
    exit $PREFLIGHT_STATUS
fi

# Launch Streamlit bound to local interface only
echo "[INFO] Preflight checks passed. Launching UI Orchestrator..."
echo "[INFO] Binding to localhost (127.0.0.1:8501) for single-user local access."
echo ""

"$PYTHON_EXE" -m streamlit run main.py --server.headless true --server.address 127.0.0.1 --server.port 8501 --browser.gatherUsageStats false
