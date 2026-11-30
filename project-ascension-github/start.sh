#!/usr/bin/env bash
# Project ASCENSION - one-click start (macOS / Linux).
# Needs only bash + curl + tar (present on stock macOS and mainstream Linux).
# Everything is downloaded into this folder (.runtime and models); delete them to uninstall.
# First run needs internet and downloads about 14 GB.
#
# AIR-GAPPED MACHINES: if an "offline-bundle" folder sits next to this file, nothing is
# downloaded and no network is used. Build the bundle once on a connected machine with:
#   ./start.sh --prepare-offline
#
# Options pass through, e.g.:  ./start.sh --ctx 8192
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
ROOT="$(pwd)"
RT="$ROOT/.runtime"
BUNDLE="$ROOT/offline-bundle"
UV_VERSION="0.13.9"

export UV_CACHE_DIR="$RT/uv-cache"
export UV_PYTHON_INSTALL_DIR="$RT/python"
export UV_PYTHON_PREFERENCE="only-managed"
export UV_SYSTEM_CERTS=1

# Offline bundle present: uv may only read the bundled Python archive (file:// mirror), never the network.
# --prepare-offline needs the network, so it is exempt.
WANT_ONLINE=""
for arg in "$@"; do [ "$arg" = "--prepare-offline" ] && WANT_ONLINE=1; done
OFFLINE=""
if [ -z "$WANT_ONLINE" ] && [ -f "$BUNDLE/manifest.json" ]; then
  OFFLINE=1
  echo "[offline] Using offline-bundle. No network will be used."
  export UV_OFFLINE=1
  BP="${BUNDLE// /%20}"
  export UV_PYTHON_INSTALL_MIRROR="file://$BP/python"
fi

if [ ! -x "$RT/uv/uv" ]; then
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)  TRIPLE="x86_64-unknown-linux-gnu";  SHA="a7fbaff2b9a271d85c1bdb540941090fd1ce011797b4abeb48e4dcd39c2471d5" ;;
    Linux-aarch64) TRIPLE="aarch64-unknown-linux-gnu"; SHA="0797542018e541a9288855df555c8077eed06f7a47d206362030480e8ecc9f3d" ;;
    Darwin-arm64)  TRIPLE="aarch64-apple-darwin";      SHA="5aeca67f2283f75235de40d0bd9c0a5bbc5fce23b6d48b3bf9fa1b2db08382ca" ;;
    Darwin-x86_64) TRIPLE="x86_64-apple-darwin";       SHA="617a3211261b0fc739562f0071aa34e9739797c510208ede8e2977c30903d041" ;;
    *) echo "[ERROR] Unsupported platform: $(uname -s)-$(uname -m)" >&2; exit 1 ;;
  esac
  ARCHIVE="uv-$TRIPLE.tar.gz"
  mkdir -p "$RT/dl" "$RT/uv"
  if [ -n "$OFFLINE" ]; then
    if [ ! -f "$BUNDLE/uv/$ARCHIVE" ]; then
      echo "[ERROR] The offline bundle has no uv for this CPU type ($ARCHIVE). Rebuild it on a matching connected machine." >&2
      exit 1
    fi
    echo "[setup] Using uv from the offline bundle..."
    cp "$BUNDLE/uv/$ARCHIVE" "$RT/dl/$ARCHIVE"
  else
    echo "[setup] Downloading uv $UV_VERSION (small Python manager, ~15 MB)..."
    curl -fL --retry 3 -o "$RT/dl/$ARCHIVE" "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/$ARCHIVE"
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    GOT="$(sha256sum "$RT/dl/$ARCHIVE" | cut -d' ' -f1)"
  else
    GOT="$(shasum -a 256 "$RT/dl/$ARCHIVE" | cut -d' ' -f1)"
  fi
  if [ "$GOT" != "$SHA" ]; then
    echo "[ERROR] Checksum mismatch for the uv archive (expected $SHA, got $GOT)." >&2
    rm -f "$RT/dl/$ARCHIVE"
    exit 1
  fi
  tar -xzf "$RT/dl/$ARCHIVE" -C "$RT/uv" --strip-components=1
  chmod +x "$RT/uv/uv"
  rm -rf "$RT/dl"
fi

# uv run will not fetch Python while offline, so install it from the bundle explicitly (no shims in $HOME).
if [ -n "$OFFLINE" ]; then
  "$RT/uv/uv" python install --no-bin 3.12
fi

exec "$RT/uv/uv" run --no-project --python 3.12 "$ROOT/scripts/launcher.py" "$@"
