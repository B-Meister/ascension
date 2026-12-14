#!/usr/bin/env python3
"""
Project ASCENSION - one-click launcher.

Run via Start.bat (Windows) or ./start.sh (macOS / Linux). Those scripts fetch `uv` and an
isolated Python 3.12 into ./.runtime, then run this file. Nothing is installed system-wide;
deleting the .runtime and models folders removes everything this script downloaded.

First run (needs internet; afterwards everything works offline):
  1. Python dependencies    -> .runtime/venv           (uv, from requirements.txt)
  2. llama.cpp llama-server -> .runtime/llama.cpp      (pinned release, SHA-256 verified)
  3. Language model         -> models/                 (--profile; default Gemma 4 E4B ~4.2 GB, SHA-256 verified)
  4. RAG embedding models   -> .runtime/hf             (~5 GB, for the Knowledge Base)
Then it starts llama-server and the Streamlit UI and opens http://127.0.0.1:8501.

Standard library only: this file must run before any dependency is installed.
"""
import argparse
import ctypes
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
import webbrowser
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RT = ROOT / ".runtime"
MODELS_DIR = ROOT / "models"
LOGS_DIR = RT / "logs"
PY_VERSION = "3.12"  # requirements.txt pins pandas 3.x (needs >=3.11); preflight allows <=3.13
IS_WIN = os.name == "nt"
UA = "ProjectAscension-Launcher"

# --------------------------------------------------------------------------- pinned downloads
# llama.cpp b12530 was tested with this model. Builds older than b11556 load the Q2_0 file
# without error and then output garbage, so do not pin anything older.
LLAMA_TAG = "b12530"
LLAMA_BASE = "https://github.com/ggml-org/llama.cpp/releases/download/" + LLAMA_TAG + "/"
LLAMA_ASSETS = {
    "win-cpu": ("llama-b12530-bin-win-cpu-x64.zip",
                "867042a9cc4bc0c1b60a6f7d8fe35d4e54286ad38ddd49165ffc873cf85534c7"),
    "win-vulkan": ("llama-b12530-bin-win-vulkan-x64.zip",
                   "f248e8489012e757d8972ccc6674bc7f147d2528631c050fe9def89d988fbda7"),
    "win-cuda": ("llama-b12530-bin-win-cuda-12.4-x64.zip",
                 "3cad1060de4c81f79c990d62b2708b24755836b4699fdf105cf689ccfd5f179e"),
    "win-cuda-rt": ("cudart-llama-bin-win-cuda-12.4-x64.zip",
                    "8c79a9b226de4b3cacfd1f83d24f962d0773be79f1e7b75c6af4ded7e32ae1d6"),
    "mac-arm64": ("llama-b12530-bin-macos-arm64.tar.gz",
                  "e612467e0a1385e846187b3032fea959152b5d3b4b7b915adea1739a2279fc4d"),
    "mac-x64": ("llama-b12530-bin-macos-x64.tar.gz",
                "0d1681c3319d5da22da6eb81887fdef9e280a8548fafc5c2d1f3569b86539252"),
    "linux-cpu": ("llama-b12530-bin-ubuntu-x64.tar.gz",
                  "2a2f2eccee82deae28df7e544f7fe83a0674a094f8d04cb034ce346457c2b9c4"),
    "linux-vulkan": ("llama-b12530-bin-ubuntu-vulkan-x64.tar.gz",
                     "2d295bdc9eed2bbba0c938e36b6ab771a0e78a557b78e7132e2f6cc9932ffa35"),
}

# Language models, selectable with --profile (default: gemma4). All are permissively licensed,
# run on upstream llama.cpp and are SHA-256 verified on download. "reasoning" is the default
# --reasoning-effort for thinking models (None = the flag is not passed).
PROFILES = {
    "gemma4": {
        "file": "gemma-4-E4B-it-qat-UD-Q4_K_XL.gguf",
        "url": "https://huggingface.co/unsloth/gemma-4-E4B-it-qat-GGUF/resolve/main/gemma-4-E4B-it-qat-UD-Q4_K_XL.gguf",
        "sha256": "df0fd4ee07072c607c29a0a1cb4f98918426cca12f45a2776bdd6ee6d09a4de3",
        "size": 4215695776, "alias": "Gemma-4-E4B", "label": "Gemma 4 E4B (Google, Apache-2.0)",
        "reasoning": None, "ctx": 8192,
    },
    "phi4mini": {
        "file": "Phi-4-mini-instruct-Q4_K_M.gguf",
        "url": "https://huggingface.co/unsloth/Phi-4-mini-instruct-GGUF/resolve/main/Phi-4-mini-instruct-Q4_K_M.gguf",
        "sha256": "88c00229914083cd112853aab84ed51b87bdf6b9ce42f532d8c85c7c63b1730a",
        "size": 2491874272, "alias": "Phi-4-mini", "label": "Phi-4-mini (Microsoft, MIT)",
        "reasoning": None, "ctx": 8192,
    },
    "granite": {
        "file": "granite-4.0-micro-Q4_K_M.gguf",
        "url": "https://huggingface.co/ibm-granite/granite-4.0-micro-GGUF/resolve/main/granite-4.0-micro-Q4_K_M.gguf",
        "sha256": "97c417dcc0534b0737c74016fb2af083cb17c3b51eaac621192d23961b7024eb",
        "size": 2099502528, "alias": "Granite-4.0-Micro", "label": "Granite 4.0 Micro (IBM, Apache-2.0)",
        "reasoning": None, "ctx": 8192,
    },
}
DEFAULT_PROFILE = "gemma4"

# Module-level defaults; apply_profile() rebinds them from the chosen profile before use.
MODEL_FILE = PROFILES[DEFAULT_PROFILE]["file"]
MODEL_URL = PROFILES[DEFAULT_PROFILE]["url"]
MODEL_SHA256 = PROFILES[DEFAULT_PROFILE]["sha256"]
MODEL_SIZE = PROFILES[DEFAULT_PROFILE]["size"]
MODEL_ALIAS = PROFILES[DEFAULT_PROFILE]["alias"]  # what the app calls it (Config.MODEL_NAME)
MODEL_LABEL = PROFILES[DEFAULT_PROFILE]["label"]


def apply_profile(name):
    """Point the model constants (read at call time by ensure_model, bundling, etc.) at a profile."""
    global MODEL_FILE, MODEL_URL, MODEL_SHA256, MODEL_SIZE, MODEL_ALIAS, MODEL_LABEL
    p = PROFILES[name]
    MODEL_FILE, MODEL_URL, MODEL_SHA256, MODEL_SIZE = p["file"], p["url"], p["sha256"], p["size"]
    MODEL_ALIAS, MODEL_LABEL = p["alias"], p["label"]
    STATE["profile"] = name

# uv: the only thing Start.bat / start.sh fetch themselves (same version + hashes as in those scripts).
UV_VERSION = "0.13.9"
UV_ASSETS = {
    "windows-x86_64": ("uv-x86_64-pc-windows-msvc.zip",
                       "edd61f7f5728a56cc62455386661860bdfc7bab65872f39b0c25bdcc1d8e1beb"),
    "windows-arm64": ("uv-aarch64-pc-windows-msvc.zip",
                      "72eed595983a4d7d22d79f21065b0f4479cc7e5c7a89104bb410c8f47559a878"),
    "linux-x86_64": ("uv-x86_64-unknown-linux-gnu.tar.gz",
                     "a7fbaff2b9a271d85c1bdb540941090fd1ce011797b4abeb48e4dcd39c2471d5"),
    "linux-arm64": ("uv-aarch64-unknown-linux-gnu.tar.gz",
                    "0797542018e541a9288855df555c8077eed06f7a47d206362030480e8ecc9f3d"),
    "darwin-arm64": ("uv-aarch64-apple-darwin.tar.gz",
                     "5aeca67f2283f75235de40d0bd9c0a5bbc5fce23b6d48b3bf9fa1b2db08382ca"),
    "darwin-x86_64": ("uv-x86_64-apple-darwin.tar.gz",
                      "617a3211261b0fc739562f0071aa34e9739797c510208ede8e2977c30903d041"),
}

# Offline bundle (see README "Air-gapped install"): built once on a connected machine with
# `--prepare-offline`, then carried to the isolated machine inside the project folder.
BUNDLE = ROOT / "offline-bundle"
STATE = {"offline": False, "profile": DEFAULT_PROFILE}  # offline: True when installing/running from the bundle: no network calls at all


def say(msg=""):
    print(msg, flush=True)


def step(n, total, msg):
    say("\n[%d/%d] %s" % (n, total, msg))


def die(msg, code=1):
    print("\n[ERROR] " + msg + "\n", file=sys.stderr, flush=True)
    sys.exit(code)


def warn(msg):
    say("[WARN] " + msg)


# --------------------------------------------------------------------------- helpers
def sha256_file(path, label=None):
    h = hashlib.sha256()
    size = Path(path).stat().st_size
    done = 0
    last = time.time()
    with open(path, "rb") as f:
        while True:
            b = f.read(8 * 1024 * 1024)
            if not b:
                break
            h.update(b)
            done += len(b)
            if label and size > 200e6 and time.time() - last > 2:
                print("\r    verifying %s %3d%%" % (label, done * 100 // size), end="", flush=True)
                last = time.time()
    if label and size > 200e6:
        print("\r" + " " * 60 + "\r", end="", flush=True)
    return h.hexdigest()


def fmt_bytes(n):
    return "%.1f GB" % (n / 1e9) if n >= 1e9 else "%.1f MB" % (n / 1e6)


CURL = "curl.exe" if IS_WIN else "curl"


def is_ssl_error(e):
    return isinstance(e, ssl.SSLError) or isinstance(getattr(e, "reason", None), ssl.SSLError)


def curl_download(url, part):
    """Download (or resume) url into part with curl. Returns True if curl exited cleanly."""
    curl = shutil.which(CURL)
    if not curl:
        return False
    r = subprocess.run([curl, "-fL", "-sS", "--retry", "3", "-C", "-", "-o", str(part), url])
    # 33 = server can't resume because the partial file is already complete; the hash check decides.
    return r.returncode == 0 or (r.returncode == 33 and Path(part).exists())


def download(url, dest, sha256, label, expected_size=None):
    """Resumable download to dest (via dest.part), verified against sha256."""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    complete = False
    use_curl = bool(os.environ.get("ASCENSION_FORCE_CURL"))
    for attempt in range(1, 7):
        if use_curl:
            if curl_download(url, part):
                complete = True
                break
            warn("curl download attempt %d failed" % attempt)
            time.sleep(min(2 * attempt, 10))
            continue
        have = part.stat().st_size if part.exists() else 0
        headers = {"User-Agent": UA}
        if have:
            headers["Range"] = "bytes=%d-" % have
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
                if have and r.status != 206:
                    have = 0  # server ignored Range: start over
                remaining = int(r.headers.get("Content-Length") or 0)
                total = have + remaining if remaining else (expected_size or 0)
                with open(part, "ab" if have else "wb") as f:
                    got = have
                    t0 = time.time()
                    last_print = 0.0
                    base = have
                    while True:
                        chunk = r.read(1024 * 1024)
                        if not chunk:
                            break
                        f.write(chunk)
                        got += len(chunk)
                        now = time.time()
                        if now - last_print > 1.0:
                            last_print = now
                            rate = (got - base) / max(now - t0, 0.001)
                            pct = (" %3d%%" % (got * 100 // total)) if total else ""
                            print("\r    %s: %s / %s%s  %.1f MB/s   " % (
                                label, fmt_bytes(got), fmt_bytes(total) if total else "?", pct, rate / 1e6),
                                end="", flush=True)
                print("\r" + " " * 78 + "\r", end="", flush=True)
            complete = True
            break
        except urllib.error.HTTPError as e:
            if e.code == 416 and part.exists():  # already have all bytes
                complete = True
                break
            warn("download attempt %d failed: HTTP %s" % (attempt, e.code))
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            if is_ssl_error(e) and shutil.which(CURL):
                # Python's TLS can't build the certificate chain on some machines (e.g. a fresh Windows
                # install that hasn't fetched an intermediate certificate yet, or a TLS-inspecting proxy).
                # curl uses the operating system's certificate store and usually succeeds.
                warn("Python's certificate check failed; switching to curl, which uses the system certificate store.")
                use_curl = True
                continue
            warn("download attempt %d failed: %s" % (attempt, e))
        time.sleep(min(2 * attempt, 10))
    if not complete:
        die("Could not download %s from %s\nCheck your internet connection / proxy and run again; "
            "the partial download is kept and will resume." % (label, url))
    got_hash = sha256_file(part, label)
    if sha256 and got_hash != sha256:
        part.unlink(missing_ok=True)
        die("Checksum mismatch for %s (got %s, expected %s). The file was deleted; run again." % (
            label, got_hash, sha256))
    os.replace(part, dest)
    return got_hash


def extract(archive, dest):
    dest.mkdir(parents=True, exist_ok=True)
    if str(archive).endswith(".zip"):
        with zipfile.ZipFile(archive) as z:
            z.extractall(dest)
    else:
        with tarfile.open(archive) as t:
            t.extractall(dest, filter="data")


def run(cmd, **kw):
    r = subprocess.run([str(c) for c in cmd], **kw)
    if r.returncode != 0:
        die("Command failed (exit %d): %s" % (r.returncode, " ".join(str(c) for c in cmd)))


def port_open(port, host="127.0.0.1"):
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


_LOCAL = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never route localhost via a proxy


def http_ok(url, want=None, timeout=3):
    try:
        with _LOCAL.open(url, timeout=timeout) as r:
            body = r.read(200).decode("utf-8", "replace")
            return r.status == 200 and (want is None or want in body)
    except Exception:
        return False


def total_ram_gb():
    try:
        if IS_WIN:
            class MS(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("sullAvailExtendedVirtual", ctypes.c_ulonglong)]
            m = MS()
            m.dwLength = ctypes.sizeof(m)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
            return m.ullTotalPhys / 2 ** 30
        if sys.platform == "darwin":
            return int(subprocess.check_output(["sysctl", "-n", "hw.memsize"])) / 2 ** 30
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2 ** 30
    except Exception:
        return None


def nvidia_cuda_version():
    """Returns (major, minor) of the CUDA version the NVIDIA driver supports, or None."""
    exe = shutil.which("nvidia-smi")
    if not exe:
        return None
    try:
        out = subprocess.run([exe], capture_output=True, text=True, timeout=15).stdout
        m = re.search(r"CUDA Version:\s*(\d+)\.(\d+)", out)
        return (int(m.group(1)), int(m.group(2))) if m else None
    except Exception:
        return None


def check_long_paths():
    if not IS_WIN:
        return
    enabled = 0
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\FileSystem") as k:
            enabled = winreg.QueryValueEx(k, "LongPathsEnabled")[0]
    except OSError:
        pass
    if not enabled and len(str(ROOT)) > 60:
        warn("This folder path is long (%d characters) and Windows long paths are off. If the Python package\n"
             "       install fails with 'path too long', move the project closer to the drive root\n"
             "       (for example C:\\ascension) and run Start.bat again." % len(str(ROOT)))


# --------------------------------------------------------------------------- step 1: python deps
def find_uv():
    cand = [os.environ.get("UV"), str(RT / "uv" / ("uv.exe" if IS_WIN else "uv")), shutil.which("uv")]
    for c in cand:
        if c and Path(c).is_file():
            return c
    die("uv was not found. Run Start.bat (Windows) or ./start.sh (macOS/Linux) instead of launcher.py directly.")


def venv_python():
    return RT / "venv" / ("Scripts/python.exe" if IS_WIN else "bin/python")


def torch_cpu_args():
    # Default Linux torch wheels pull ~2.5 GB of CUDA libraries the app does not need.
    if sys.platform.startswith("linux"):
        return ["--extra-index-url", "https://download.pytorch.org/whl/cpu", "--index-strategy", "unsafe-best-match"]
    return []


def ensure_python_env():
    uv = find_uv()
    py = venv_python()
    req = ROOT / "requirements.txt"
    frozen = BUNDLE / "wheels" / "requirements.frozen.txt"
    offline = STATE["offline"]
    want = hashlib.sha256(req.read_bytes()).hexdigest() + "|" + PY_VERSION
    if offline:
        want += "|bundle:" + hashlib.sha256(frozen.read_bytes()).hexdigest()
    stamp = RT / "venv.stamp"
    if py.is_file() and stamp.is_file() and stamp.read_text() == want:
        say("    Python environment is ready.")
        return py
    check_long_paths()
    if offline:
        say("    Installing Python %s and the app's packages from the offline bundle (no network)..." % PY_VERSION)
        if not py.is_file():
            run([uv, "venv", RT / "venv", "--python", PY_VERSION, "--allow-existing"])
        # Exact versions that were tested, taken only from the bundled wheels.
        run([uv, "pip", "install", "--offline", "--no-index", "--find-links", BUNDLE / "wheels",
             "--python", py, "-r", frozen])
    else:
        say("    Installing Python %s and the app's packages (first run only, a few minutes)..." % PY_VERSION)
        if not py.is_file():
            run([uv, "venv", RT / "venv", "--python", PY_VERSION, "--seed", "--allow-existing"])
        run([uv, "pip", "install", "--python", py, "-r", req] + torch_cpu_args())
    stamp.write_text(want)
    return py


# --------------------------------------------------------------------------- step 2: llama.cpp
def choose_llama(backend):
    system, machine = platform.system(), platform.machine().lower()
    x64 = machine in ("amd64", "x86_64")
    if system == "Windows":
        if not x64:
            die("Windows on ARM isn't covered by the automatic download. Download llama.cpp %s yourself and "
                "pass --server PATH_TO\\llama-server.exe" % LLAMA_TAG)
        cuda = nvidia_cuda_version()
        if backend == "auto":
            if cuda and cuda >= (12, 4):
                backend = "cuda"
            elif cuda:
                backend = "vulkan"  # NVIDIA GPU, but the driver is too old for the CUDA build: Vulkan works on any driver
                say("    NVIDIA driver supports CUDA %d.%d only; using the Vulkan GPU build (use --backend cpu to disable)." % cuda)
            else:
                backend = "cpu"
        if backend == "cuda" and not (cuda and cuda >= (12, 4)):
            warn("No NVIDIA driver with CUDA 12.4+ detected; using the CPU build instead.")
            backend = "cpu"
        keys = {"cpu": ["win-cpu"], "vulkan": ["win-vulkan"], "cuda": ["win-cuda", "win-cuda-rt"]}[backend]
        return backend, keys
    if system == "Darwin":
        return "metal" if machine == "arm64" else "cpu", ["mac-arm64" if machine == "arm64" else "mac-x64"]
    if system == "Linux" and x64:
        backend = "cpu" if backend in ("auto", "cuda") else backend
        return backend, ["linux-vulkan" if backend == "vulkan" else "linux-cpu"]
    die("Unsupported platform %s/%s. Download llama.cpp for it and pass --server PATH." % (system, machine))


def ensure_llama(backend, explicit):
    exe_name = "llama-server.exe" if IS_WIN else "llama-server"
    if explicit:
        p = Path(explicit).expanduser().resolve()
        p = p / exe_name if p.is_dir() else p
        if not p.is_file():
            die("--server not found: %s" % p)
        return p, "custom"
    backend, keys = choose_llama(backend)
    offline = STATE["offline"]
    if offline and not all((BUNDLE / "llama" / LLAMA_ASSETS[k][0]).is_file() for k in keys):
        warn("The offline bundle has no llama.cpp '%s' build; using its CPU build instead." % backend)
        backend, keys = choose_llama("cpu")
        if not all((BUNDLE / "llama" / LLAMA_ASSETS[k][0]).is_file() for k in keys):
            die("The offline bundle contains no llama.cpp build for this machine. Rebuild it with "
                "--prepare-offline on a connected machine of the same OS and CPU type.")
    target = RT / "llama.cpp" / (LLAMA_TAG + "-" + backend)
    found = next(iter(sorted(target.rglob(exe_name))), None) if target.is_dir() else None
    if found:
        # Re-apply on every run, not just right after extraction: an interrupted first run (e.g. out of
        # disk space) can leave the binary extracted but without its execute bit, and this early return
        # would otherwise skip the chmod below forever ("Permission denied" on every later launch).
        if not IS_WIN:
            for f in found.parent.iterdir():
                if f.is_file() and not f.suffix:
                    f.chmod(f.stat().st_mode | 0o111)
        return found, backend
    for key in keys:
        name, sha = LLAMA_ASSETS[key]
        if offline:
            arc = BUNDLE / "llama" / name  # integrity already checked by verify_bundle()
        else:
            arc = RT / "downloads" / name
            if not arc.is_file():
                say("    Downloading %s ..." % name)
                download(LLAMA_BASE + name, arc, sha, name)
        extract(arc, target)
    found = next(iter(sorted(target.rglob(exe_name))), None)
    if not found:
        die("Downloaded llama.cpp but %s was not inside it." % exe_name)
    if not IS_WIN:
        for f in found.parent.iterdir():
            if f.is_file() and not f.suffix:
                f.chmod(f.stat().st_mode | 0o111)
    shutil.rmtree(RT / "downloads", ignore_errors=True)
    return found, backend


def llama_build(server):
    try:
        out = subprocess.run([str(server), "--version"], capture_output=True, text=True, timeout=60,
                             errors="replace")
        text = (out.stdout or "") + (out.stderr or "")
    except Exception:
        return None
    m = re.search(r"\bbuild[\s:]+(\d{3,6})\b", text) or re.search(r"version:\s*(\d{4,6})\b", text)
    return int(m.group(1)) if m else None


# --------------------------------------------------------------------------- offline bundle
def platform_key():
    m = platform.machine().lower()
    m = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}.get(m, m)
    return "%s-%s" % (platform.system().lower(), m)


def verify_bundle():
    """Check the bundle fits this machine and arrived intact (full hash check, once). Returns the manifest."""
    text = (BUNDLE / "manifest.json").read_text(encoding="utf-8")
    mf = json.loads(text)
    if mf.get("platform") != platform_key():
        die("This offline bundle was built for %s, but this machine is %s.\n"
            "Build a bundle on a connected machine of the same OS and CPU type (Start.bat --prepare-offline)."
            % (mf.get("platform"), platform_key()))
    mid = hashlib.sha256(text.encode("utf-8")).hexdigest()
    stamp = RT / "bundle.verified"
    if stamp.is_file() and stamp.read_text() == mid:
        say("    Offline bundle already verified.")
        return mf
    files = mf["files"]
    say("    Verifying %d bundle files (once; catches damaged copies)..." % len(files))
    for rel, info in files.items():
        p = BUNDLE / rel
        if not p.is_file():
            die("The offline bundle is incomplete: %s is missing. Copy the whole folder again." % rel)
        if p.stat().st_size != info["size"] or sha256_file(p, p.name) != info["sha256"]:
            die("The offline bundle is damaged: %s does not match its checksum. Copy the folder again." % rel)
    RT.mkdir(parents=True, exist_ok=True)
    stamp.write_text(mid)
    return mf


def link_or_copy(src, dst):
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() and dst.stat().st_size == Path(src).stat().st_size:
        return
    try:
        os.link(src, dst)  # same volume: no second 7 GB copy
    except OSError:
        shutil.copy2(src, dst)


def build_bundle(py, model, backends):
    """Collect everything an isolated machine needs into ./offline-bundle (run on a connected machine)."""
    from urllib.parse import unquote
    uv = find_uv()
    BUNDLE.mkdir(exist_ok=True)
    say("    Collecting everything into %s" % BUNDLE)

    say("\n    - uv (%s)" % UV_VERSION)
    asset = UV_ASSETS.get(platform_key())
    if not asset:
        die("No uv build is pinned for %s." % platform_key())
    name, sha = asset
    dest = BUNDLE / "uv" / name
    if not (dest.is_file() and sha256_file(dest) == sha):
        download("https://github.com/astral-sh/uv/releases/download/%s/%s" % (UV_VERSION, name), dest, sha, name)

    say("    - Python %s" % PY_VERSION)
    raw = subprocess.run([str(uv), "python", "list", PY_VERSION, "--output-format", "json"],
                         capture_output=True, text=True)
    entries = json.loads(raw.stdout or "[]")
    cands = [e for e in entries if e.get("implementation") == "cpython" and e.get("url")
             and e.get("variant", "default") == "default"]
    if not cands:
        die("uv did not report a downloadable CPython %s." % PY_VERSION)
    url = cands[0]["url"]
    m = re.search(r"/releases/download/([^/]+)/([^/]+)$", url)
    if not m:
        die("Unexpected Python download URL from uv: %s" % url)
    tag, fname = m.group(1), unquote(m.group(2))
    pdest = BUNDLE / "python" / tag / fname
    if not pdest.is_file():
        download(url, pdest, None, fname)

    say("    - Python packages (wheels)")
    wh = BUNDLE / "wheels"
    shutil.rmtree(wh, ignore_errors=True)
    wh.mkdir(parents=True)
    freeze = subprocess.run([str(uv), "pip", "freeze", "--python", str(py)], capture_output=True, text=True)
    lines = [ln.strip() for ln in freeze.stdout.splitlines() if ln.strip() and not ln.startswith("#")]
    if not any(ln.lower().startswith("pip==") for ln in lines):
        pv = re.match(r"pip (\S+)", subprocess.run([str(py), "-m", "pip", "--version"],
                                                     capture_output=True, text=True).stdout or "")
        if pv:
            lines.append("pip==" + pv.group(1))
    frozen = wh / "requirements.frozen.txt"
    frozen.write_text("\n".join(lines) + "\n", encoding="utf-8")
    cmd = [py, "-m", "pip", "download", "--no-deps", "--only-binary=:all:", "--disable-pip-version-check",
           "-r", frozen, "-d", wh]
    if sys.platform.startswith("linux"):
        cmd += ["--extra-index-url", "https://download.pytorch.org/whl/cpu"]
    run(cmd)

    say("    - llama.cpp %s" % LLAMA_TAG)
    (BUNDLE / "llama").mkdir(exist_ok=True)
    seen = set()
    for b in backends:
        _, keys = choose_llama(b)
        for k in keys:
            if k in seen:
                continue
            seen.add(k)
            n, s = LLAMA_ASSETS[k]
            d = BUNDLE / "llama" / n
            if not (d.is_file() and sha256_file(d) == s):
                download(LLAMA_BASE + n, d, s, n)

    say("    - language model")
    link_or_copy(model, BUNDLE / "models" / MODEL_FILE)

    say("    - embedding + reranker models")
    shutil.rmtree(BUNDLE / "hf", ignore_errors=True)
    src = RT / "hf" / "hub"
    dst = BUNDLE / "hf" / "hub"
    for mdir in sorted(src.glob("models--*")):
        ref = mdir / "refs" / "main"
        keep = ref.read_text().strip() if ref.is_file() else None  # offline loads resolve through refs/main
        for sub in mdir.iterdir():
            if sub.name == "blobs":
                continue  # snapshots hold the real files here; blobs would only duplicate them
            if sub.name == "snapshots":
                for snap in sub.iterdir():
                    if keep is None or snap.name == keep:
                        shutil.copytree(snap, dst / mdir.name / "snapshots" / snap.name)
            elif sub.is_dir():
                shutil.copytree(sub, dst / mdir.name / sub.name)
            else:
                (dst / mdir.name).mkdir(parents=True, exist_ok=True)
                shutil.copy2(sub, dst / mdir.name / sub.name)

    say("    - checksums")
    files = {}
    for p in sorted(BUNDLE.rglob("*")):
        if p.is_file() and p.name not in ("manifest.json", "README.txt") and not p.name.endswith(".part"):
            files[p.relative_to(BUNDLE).as_posix()] = {"size": p.stat().st_size, "sha256": sha256_file(p, p.name)}
    manifest = {"format": 1, "created": time.strftime("%Y-%m-%dT%H:%M:%S"), "platform": platform_key(),
                "python": cands[0].get("version"), "uv": UV_VERSION, "llama": LLAMA_TAG, "model": MODEL_FILE,
                "files": files}
    (BUNDLE / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    (BUNDLE / "README.txt").write_text(
        "Project ASCENSION offline bundle (%s).\n"
        "Copy this whole project folder to the isolated machine (same OS and CPU type) and run\n"
        "Start.bat (Windows) or ./start.sh (macOS/Linux). No internet is used.\n"
        "The .runtime and models folders are rebuilt from this bundle, so they need not be copied.\n"
        % platform_key(), encoding="utf-8")
    total = sum(f["size"] for f in files.values())
    say("\n    Bundle ready: %d files, %s." % (len(files), fmt_bytes(total)))


# --------------------------------------------------------------------------- step 3: model
def ensure_model(explicit):
    cands = []
    if explicit:
        p = Path(explicit).expanduser().resolve()  # llama-server runs from its own folder: a relative path would break
        if not p.is_file():
            die("--model not found: %s" % p)
        return p
    if os.environ.get("ASCENSION_MODEL"):
        cands.append(Path(os.environ["ASCENSION_MODEL"]).expanduser().resolve())
    cands.append(MODELS_DIR / MODEL_FILE)
    cands.append(BUNDLE / "models" / MODEL_FILE)  # used in place (no 7 GB copy); verified with the bundle
    for c in cands:
        if c.is_file():
            ok = MODELS_DIR / (MODEL_FILE + ".verified")
            if c.parent == MODELS_DIR and c.stat().st_size == MODEL_SIZE and not ok.is_file():
                say("    Verifying model checksum (once)...")
                if sha256_file(c, "model") != MODEL_SHA256:
                    die("%s is corrupt (checksum mismatch). Delete it and run again." % c)
                ok.write_text(MODEL_SHA256)
            return c
    if STATE["offline"]:
        die("The offline bundle has no language model (%s). Rebuild it with --prepare-offline." % MODEL_FILE)
    free = shutil.disk_usage(ROOT).free
    if free < MODEL_SIZE + 2e9:
        die("Not enough disk space for the model: need ~%s free, have %s." % (fmt_bytes(MODEL_SIZE + 2e9), fmt_bytes(free)))
    say("    Downloading %s (%s, first run only; safe to Ctrl+C and resume)..." % (MODEL_LABEL, fmt_bytes(MODEL_SIZE)))
    dest = MODELS_DIR / MODEL_FILE
    download(MODEL_URL, dest, MODEL_SHA256, "model", MODEL_SIZE)
    (MODELS_DIR / (MODEL_FILE + ".verified")).write_text(MODEL_SHA256)
    return dest


# --------------------------------------------------------------------------- run
def pick_ctx(requested):
    if requested:
        return requested
    ram = total_ram_gb()
    if ram is None:
        return 16384
    want = PROFILES[STATE["profile"]].get("ctx")
    if ram < MODEL_SIZE / 1e9 + 4:
        warn("Only %.1f GB RAM detected. The model alone needs ~%.0f GB; expect swapping or a failed load."
             % (ram, MODEL_SIZE / 1e9 + 1))
        return 4096
    if want:
        return want
    return 32768 if ram >= 32 else 16384 if ram >= 16 else 8192


def tail(path, n=25):
    try:
        return "\n".join(Path(path).read_text(errors="replace").splitlines()[-n:])
    except Exception:
        return "(no log)"


def _make_job():
    """Windows: a job object that kills its processes when this launcher dies, so a crashed or killed
    launcher can't leave a 9 GB llama-server or Streamlit running in the background."""
    if not IS_WIN:
        return None
    try:
        from ctypes import wintypes
        k = ctypes.windll.kernel32
        k.CreateJobObjectW.restype = wintypes.HANDLE
        k.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]

        class Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class IoCounters(ctypes.Structure):
            _fields_ = [(n, ctypes.c_uint64) for n in (
                "ReadOps", "WriteOps", "OtherOps", "ReadBytes", "WriteBytes", "OtherBytes")]

        class Extended(ctypes.Structure):
            _fields_ = [("Basic", Basic), ("Io", IoCounters), ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        job = k.CreateJobObjectW(None, None)
        info = Extended()
        info.Basic.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not job or not k.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
            return None
        return job
    except Exception:
        return None


_JOB = _make_job()


def adopt(proc):
    """Tie a child process's lifetime to this launcher (best effort; Windows only)."""
    if _JOB:
        try:
            ctypes.windll.kernel32.AssignProcessToJobObject(_JOB, int(proc._handle))
        except Exception:
            pass


def stop(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def prefetch_embeddings(py):
    """Download the RAG embedding + reranker models the way the app loads them.

    The app loads the embedding model while the page first renders; without this step a new
    user stares at a blank spinner for several minutes during a ~2+ GB download."""
    stamp = RT / "hf" / ".prefetched"
    if stamp.is_file():
        say("    Embedding models already downloaded.")
        return
    if STATE["offline"]:
        say("    Copying embedding + reranker models from the offline bundle...")
        shutil.copytree(BUNDLE / "hf", RT / "hf", dirs_exist_ok=True)
        stamp.parent.mkdir(parents=True, exist_ok=True)
        stamp.write_text("ok")
        return
    say("    Downloading embedding + reranker models for the Knowledge Base (first run only, ~5 GB)...")
    code = (
        "import warnings; warnings.filterwarnings('ignore')\n"
        "from modules.config import Config\n"
        "from sentence_transformers import SentenceTransformer, CrossEncoder\n"
        "print('  embedding model:', Config.EMBEDDING_MODEL, flush=True)\n"
        "SentenceTransformer(Config.EMBEDDING_MODEL)\n"
        "if Config.RERANKER_ENABLED and getattr(Config, 'RERANKER_TYPE', 'cross-encoder') != 'decoder':\n"
        "    print('  reranker model:', Config.RERANKER_MODEL, flush=True)\n"
        "    CrossEncoder(Config.RERANKER_MODEL)\n")
    run([py, "-c", code], cwd=ROOT, env=app_env(8080))
    stamp.parent.mkdir(parents=True, exist_ok=True)
    stamp.write_text("ok")


def app_env(llm_port):
    env = dict(os.environ)
    pem = Path.home() / "Downloads" / "Combined_pem.pem"  # enterprise CA bundle, as in boot_ascension.bat
    if pem.is_file():
        for k in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "PIP_CERT"):
            env.setdefault(k, str(pem))
    env.update({
        "PYTHONUTF8": "1",
        "INFERENCE_ENGINE": "llamacpp_server",
        "INFERENCE_ENGINE_FALLBACK": "",
        "LLAMACPP_SERVER_ENDPOINT": "http://127.0.0.1:%d/v1" % llm_port,
        "HF_HOME": str(RT / "hf"),
        "ASCENSION_PROFILE": STATE["profile"],
        "HF_HUB_DISABLE_TELEMETRY": "1",
        "HF_HUB_DISABLE_SYMLINKS_WARNING": "1",
        "TRANSFORMERS_VERBOSITY": "error",
        "STREAMLIT_BROWSER_GATHER_USAGE_STATS": "false",
    })
    # Every role the app routes to resolves to the one model llama-server has loaded; leaving the
    # per-role defaults would only produce "cannot switch models at runtime" warnings.
    for k in ("MODEL_NAME", "MODEL_NAME_HEAVY", "MODEL_NAME_LIGHT", "MODEL_NAME_FALLBACK",
              "MODEL_NAME_CODER", "MODEL_NAME_WEB", "MODEL_NAME_IOT", "MODEL_NAME_VISION", "MODEL_NAME_CLOUD"):
        env[k] = MODEL_ALIAS
    # The app talks to llama-server on localhost; a configured HTTP(S)_PROXY (common on locked-down networks)
    # must never be used for that, or every model call fails.
    for k in ("NO_PROXY", "no_proxy"):
        env[k] = ",".join(x for x in (env.get(k, ""), "127.0.0.1", "localhost", "::1") if x)
    # Once the embedding models are cached (or when running from the bundle), never touch the network:
    # without this the libraries retry the Hugging Face hub with long timeouts on an isolated machine.
    if (STATE["offline"] or (RT / "hf" / ".prefetched").is_file()) and not os.environ.get("ASCENSION_ALLOW_NETWORK"):
        env.update({"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "HF_DATASETS_OFFLINE": "1"})
    return env


def main():
    ap = argparse.ArgumentParser(description="Project ASCENSION one-click launcher")
    ap.add_argument("--model", help="use this .gguf instead of downloading (also: env ASCENSION_MODEL)")
    ap.add_argument("--server", help="use this llama-server (file or folder) instead of downloading llama.cpp")
    ap.add_argument("--backend", default="auto", choices=["auto", "cpu", "cuda", "vulkan"],
                    help="llama.cpp build to download (default auto: CUDA if an NVIDIA GPU is found, else CPU)")
    ap.add_argument("--ctx", type=int, help="llama-server context tokens (default: chosen from your RAM)")
    ap.add_argument("--llm-port", type=int, default=8080)
    ap.add_argument("--ui-port", type=int, default=8501)
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--setup-only", action="store_true", help="download/install everything, then exit")
    ap.add_argument("--skip-embeddings", action="store_true",
                    help="don't pre-download the RAG embedding + reranker models (the app then downloads them "
                         "itself while the first page loads, with no progress shown)")
    ap.add_argument("--check-downloads", action="store_true", help="verify the pinned download URLs, then exit")
    ap.add_argument("--prepare-offline", action="store_true",
                    help="CONNECTED machine: download everything and assemble ./offline-bundle for an "
                         "air-gapped machine (same OS and CPU type)")
    ap.add_argument("--bundle-backends", default="auto,cpu",
                    help="with --prepare-offline: llama.cpp builds to include, e.g. cpu,cuda,vulkan "
                         "(default: auto = CUDA if an NVIDIA GPU is present, plus cpu)")
    ap.add_argument("--reasoning-effort", default=None, choices=["low", "medium", "high", "xhigh", "default"],
                    help="for thinking models only (none of the bundled profiles need it)")
    ap.add_argument("--profile", default=os.environ.get("ASCENSION_PROFILE", DEFAULT_PROFILE), choices=sorted(PROFILES),
                    help="which language model to download and serve: gemma4 = Gemma 4 E4B (default, 4.2 GB, "
                         "best quality of the bundled models); phi4mini = Phi-4-mini (2.5 GB, fastest, MIT); "
                         "granite = Granite 4.0 Micro (2.1 GB, smallest, Apache-2.0). Also: env ASCENSION_PROFILE")
    a = ap.parse_args()
    apply_profile(a.profile)

    os.environ.setdefault("UV_CACHE_DIR", str(RT / "uv-cache"))
    os.environ.setdefault("UV_PYTHON_INSTALL_DIR", str(RT / "python"))
    os.environ.setdefault("UV_SYSTEM_CERTS", "1")
    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    # An offline-bundle folder next to this script means "air-gapped install": no network calls at all.
    STATE["offline"] = (not a.prepare_offline) and (BUNDLE / "manifest.json").is_file()
    if STATE["offline"]:
        os.environ["UV_OFFLINE"] = "1"

    if a.check_downloads:
        bad = 0
        for label, url, size in [("model", MODEL_URL, MODEL_SIZE)] + [
                (k, LLAMA_BASE + v[0], None) for k, v in LLAMA_ASSETS.items()]:
            try:
                req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=30) as r:
                    n = int(r.headers.get("Content-Length") or 0)
                    ok = r.status == 200 and (size is None or n == size)
                    say("  %-12s %s  %s" % (label, "OK  " if ok else "BAD ", fmt_bytes(n)))
                    bad += 0 if ok else 1
            except Exception as e:
                say("  %-12s FAIL %s" % (label, e))
                bad += 1
        sys.exit(1 if bad else 0)

    say("=" * 70)
    say(" PROJECT ASCENSION  |  one-click launcher")
    say("=" * 70)
    total = 5

    if STATE["offline"]:
        say("\n[offline] Installing from ./offline-bundle. No network will be used.")
        verify_bundle()

    step(1, total, "Python environment")
    py = ensure_python_env()

    step(2, total, "llama.cpp (llama-server)")
    server, backend = ensure_llama(a.backend, a.server)
    build = llama_build(server)
    say("    %s  [%s build%s]" % (server, backend, ", b%d" % build if build else ""))
    if build is not None and build < 11556 and not a.server:
        die("llama.cpp b%d is too old for this model (needs b11556+)." % build)

    step(3, total, "Language model")
    model = ensure_model(a.model)
    say("    %s (%s)" % (model, fmt_bytes(model.stat().st_size)))

    step(4, total, "Embedding models (Knowledge Base)")
    if a.skip_embeddings and not a.prepare_offline:
        say("    skipped (--skip-embeddings).")
    else:
        prefetch_embeddings(py)

    if a.prepare_offline:
        say("\n[bundle] Building the offline bundle...")
        build_bundle(py, model, [b.strip() for b in a.bundle_backends.split(",") if b.strip()])
        say("\nDone. To use it on the air-gapped machine, copy this whole project folder there (same OS and\n"
            "CPU type; the .runtime and models folders need not be copied) and run Start.bat / ./start.sh.")
        return

    if a.setup_only:
        say("\nSetup complete. Run Start.bat / start.sh to launch.")
        return

    step(5, total, "Starting services")
    llama = None
    st = None
    llm_url = "http://127.0.0.1:%d" % a.llm_port
    ui_url = "http://127.0.0.1:%d" % a.ui_port
    try:
        if http_ok(llm_url + "/health"):
            say("    llama-server already running on port %d - reusing it." % a.llm_port)
        else:
            if port_open(a.llm_port):
                die("Port %d is in use by another program. Use --llm-port to pick another." % a.llm_port)
            ctx = pick_ctx(a.ctx)
            cmd = [str(server), "-m", str(model), "-c", str(ctx), "--host", "127.0.0.1",
                   "--port", str(a.llm_port), "--jinja", "-np", "1", "--alias", MODEL_ALIAS, "-fa", "on"]
            if backend == "cpu":
                cmd += ["-ngl", "0"]  # GPU backends: leave -ngl unset so llama.cpp fits layers to free VRAM
            effort = a.reasoning_effort or PROFILES[a.profile]["reasoning"]
            if effort and effort != "default":
                cmd += ["--reasoning-effort", effort]
            log = LOGS_DIR / "llama-server.log"
            say("    Loading the model (context %d tokens, log: %s)..." % (ctx, log))
            llama = subprocess.Popen(cmd, stdout=open(log, "w"), stderr=subprocess.STDOUT, cwd=str(server.parent))
            adopt(llama)
            t0 = time.time()
            while not http_ok(llm_url + "/health"):
                if llama.poll() is not None:
                    die("llama-server exited (code %s). Last log lines:\n%s\n\nIf this is a GPU build, try "
                        "--backend cpu. If it ran out of memory, try --ctx 8192." % (llama.returncode, tail(log)))
                if time.time() - t0 > 900:
                    die("Timed out waiting for llama-server. See %s" % log)
                time.sleep(1)
            say("    llama-server ready (%.0fs)." % (time.time() - t0))

        if port_open(a.ui_port):
            die("Port %d is in use (is ASCENSION already running?). Use --ui-port to pick another." % a.ui_port)
        log = LOGS_DIR / "streamlit.log"
        st = subprocess.Popen(
            [str(py), "-m", "streamlit", "run", "main.py", "--server.headless", "true",
             "--server.address", "127.0.0.1", "--server.port", str(a.ui_port),
             "--browser.gatherUsageStats", "false"],
            cwd=str(ROOT), env=app_env(a.llm_port), stdout=open(log, "w"), stderr=subprocess.STDOUT)
        adopt(st)
        t0 = time.time()
        while not http_ok(ui_url + "/_stcore/health", want="ok"):
            if st.poll() is not None:
                die("The web UI exited (code %s). Last log lines:\n%s" % (st.returncode, tail(log)))
            if time.time() - t0 > 180:
                die("Timed out waiting for the web UI. See %s" % log)
            time.sleep(1)

        say("\n" + "=" * 70)
        say(" ASCENSION is running:  %s" % ui_url)
        say(" Model server:          %s" % llm_url)
        say(" KEEP THIS WINDOW OPEN. Closing it (or Ctrl+C) stops the app.")
        say(" Runs fully on this machine. No internet is needed or used.")
        say(" If the browser says \"Is Streamlit still running?\" or \"Are you connected")
        say(" to the internet?\", that is Streamlit's wording for \"this window was")
        say(" closed\". Run Start.bat again, then reload the page.")
        say("=" * 70)
        if not a.no_browser:
            webbrowser.open(ui_url)
        while True:
            time.sleep(1)
            if st.poll() is not None:
                say("The web UI stopped (the browser will now show a connection error).\n"
                    + tail(LOGS_DIR / "streamlit.log", 10))
                break
            if llama is not None and llama.poll() is not None:
                say("llama-server stopped unexpectedly.\n" + tail(LOGS_DIR / "llama-server.log", 10))
                break
    except KeyboardInterrupt:
        say("\nStopping...")
    finally:
        stop(st)
        stop(llama)


if __name__ == "__main__":
    main()
