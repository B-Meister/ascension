#!/usr/bin/env bash
# Project ASCENSION - one-click start, Qwen-only (macOS / Linux).
# Same as start.sh, but downloads and serves only Qwen2.5 3B Instruct (~2.1 GB) and never
# fetches Ternary Bonsai 27B (~7.6 GB). Much faster and lighter, but less capable.
# Extra options pass through, e.g.:  ./start-qwen.sh --backend vulkan
# Run with `bash start-qwen.sh` if the file isn't marked executable.
set -euo pipefail
exec bash "$(dirname "${BASH_SOURCE[0]}")/start.sh" --profile qwen "$@"
