#!/usr/bin/env bash
# ==============================================================================
# PROJECT ASCENSION | LIVE CONSOLE LAUNCHER
# Standalone interactive web interface: AI chat, recordable terminal,
# session-to-report generation, and the AI Debug panel.
# Mode: Air-Gapped / Localhost-Only
# ==============================================================================

set -eo pipefail

echo "================================================================================"
echo "PROJECT ASCENSION | LIVE CONSOLE"
echo "Mode: Localhost-only (binds to 127.0.0.1) -- never expose this port externally."
echo "================================================================================"
echo ""

# Locate Python executable (same resolution order as boot_ascension.sh)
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

echo "[INFO] Launching Live Console at http://127.0.0.1:${PORT:-8799} ..."
echo ""

"$PYTHON_EXE" run_console.py
