"""Project ASCENSION | Live Console Entry Point.

Launches the standalone Live Console web server (see `console/backend/server.py`).
This is a separate process from the main Streamlit app (`main.py`); both read
and write the same `data/` directory (SQLite database, live feed JSON), so
activity in either one is reflected in the other.

Usage:
    python run_console.py
    PORT=9000 python run_console.py
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from console.backend.server import run_server
from modules.config import Config


if __name__ == "__main__":
    host = os.environ.get("CONSOLE_HOST", Config.CONSOLE_HOST)
    port = int(os.environ.get("PORT", os.environ.get("CONSOLE_PORT", str(Config.CONSOLE_PORT))))
    run_server(host=host, port=port)
