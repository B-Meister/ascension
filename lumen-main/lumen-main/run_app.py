import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from backend.server import run_server

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8765"))
    run_server(host="127.0.0.1", port=port)
