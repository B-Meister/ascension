#!/usr/bin/env python3
"""
Project ASCENSION - Preflight Readiness & Offline Setup Validator
Ensures that runtime requirements, directories, Ollama services, models,
and artifact caches are verified before application launch.
"""

import sys
import os
import argparse
import subprocess
import urllib.request
import json
from pathlib import Path


def log_ok(msg: str) -> None:
    print(f"  [OK] {msg}")


def log_warn(msg: str) -> None:
    print(f"  [WARN] {msg}")


def log_fail(msg: str) -> None:
    print(f"  [FAIL] {msg}")


def check_python_version() -> bool:
    print("[1/5] Checking Python runtime...")
    major, minor = sys.version_info.major, sys.version_info.minor
    if major == 3 and 10 <= minor <= 13:
        log_ok(f"Python {major}.{minor}.{sys.version_info.micro} detected.")
        return True
    log_fail(f"Unsupported Python version: {major}.{minor}. Expected Python 3.10 to 3.13 (3.11 recommended).")
    return False


def check_dependencies() -> bool:
    print("[2/5] Checking installed dependencies & dependency health...")
    # 1. Pip check
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pip", "check"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            log_fail(f"pip check detected broken requirements:\n{proc.stdout or proc.stderr}")
            return False
        log_ok("Dependency graph is consistent (pip check passed).")
    except Exception as e:
        log_fail(f"Unable to run pip check: {e}")
        return False

    # 2. Check essential imports
    required_modules = [
        "streamlit",
        "pandas",
        "plotly",
        "ollama",
        "sentence_transformers",
        "qdrant_client",
        "pypdf",
        "docx",
        "reportlab",
        "lxml",
        "jinja2",
        "pydantic",
        "pydantic_settings",
        "dotenv",
        "nh3",
        "requests",
        "watchfiles",
        "puremagic",
    ]
    missing = []
    for mod in required_modules:
        try:
            __import__(mod)
        except ImportError:
            missing.append(mod)

    if missing:
        log_fail(f"Missing core modules: {', '.join(missing)}. Run: python scripts/preflight_check.py --offline-setup")
        return False

    log_ok("All core application packages successfully verified.")
    return True


def check_writable_paths(base_dir: Path) -> bool:
    print("[3/5] Checking storage paths and filesystem write permissions...")
    data_dir = base_dir / "data"
    logs_dir = base_dir / "logs"

    data_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    test_targets = [data_dir, logs_dir]
    for target in test_targets:
        test_file = target / ".write_test.tmp"
        try:
            test_file.write_text("preflight_check", encoding="utf-8")
            test_file.unlink()
            log_ok(f"Writable: {target}")
        except Exception as e:
            log_fail(f"Cannot write to required directory {target}: {e}")
            return False

    return True


def check_artifacts(base_dir: Path) -> bool:
    print("[4/5] Checking offline data artifacts & embedding caches...")
    cache_path = base_dir / "data" / "compliance" / "cache" / "compliance_embeddings.json"
    remediation_path = base_dir / "data" / "remediation_times.json"
    prompts_path = base_dir / "data" / "prompts.json"

    all_ok = True
    if cache_path.is_file():
        log_ok(f"Pre-computed compliance embedding cache found: {cache_path.name}")
    else:
        log_warn(f"Compliance cache missing: {cache_path}. RAG compliance search will recompute locally.")

    if remediation_path.is_file():
        log_ok(f"Remediation database found: {remediation_path.name}")
    else:
        log_warn(f"Remediation times missing: {remediation_path}")

    if prompts_path.is_file():
        log_ok(f"System prompt library found: {prompts_path.name}")
    else:
        log_fail(f"Prompt library missing: {prompts_path}")
        all_ok = False

    return all_ok


def _check_openai_compatible_endpoint(engine: str, endpoint_env: str, default_endpoint: str) -> bool:
    """Checks that an OpenAI-compatible inference server is reachable.

    Used for engines ('llamacpp_server', 'vllm', 'sglang', 'atlas') that are served
    by an externally-run process exposing a `/v1/models` (or equivalent) endpoint,
    rather than by Ollama's own API.
    """
    endpoint = os.environ.get(endpoint_env, default_endpoint).rstrip("/")
    models_url = f"{endpoint}/models"
    try:
        req = urllib.request.Request(models_url, headers={"User-Agent": "ProjectASCENSION-Preflight"})
        with urllib.request.urlopen(req, timeout=3):
            log_ok(f"{engine} server reachable at {endpoint}")
            return True
    except Exception as e:
        log_fail(
            f"{engine} server unreachable at {models_url} ({e}).\n"
            f"         Start the server before launching, or set ASCENSION_SKIP_MODEL_CHECK=1 to bypass.\n"
            f"         (For Ternary Bonsai 27B: build the PrismML llama.cpp fork and run "
            f"'llama-server -m Ternary/Ternary-Bonsai-27B-PQ2_0.gguf --port 8080' — see README.md.)"
        )
        return False


def check_ollama_and_models(skip_model_check: bool = False) -> bool:
    print("[5/5] Checking inference engine and target model availability...")
    if skip_model_check or os.environ.get("ASCENSION_SKIP_MODEL_CHECK") == "1":
        log_warn("Model connectivity check skipped via --skip-model-check or ASCENSION_SKIP_MODEL_CHECK=1.")
        return True

    engine = os.environ.get("INFERENCE_ENGINE", "llamacpp_server").lower()

    if engine == "llamacpp_server":
        return _check_openai_compatible_endpoint(
            "llama-server", "LLAMACPP_SERVER_ENDPOINT", "http://localhost:8080/v1"
        )
    if engine == "vllm":
        return _check_openai_compatible_endpoint("vLLM", "VLLM_ENDPOINT", "http://localhost:8000/v1")
    if engine == "sglang":
        return _check_openai_compatible_endpoint("SGLang", "SGLANG_ENDPOINT", "http://localhost:30000/v1")
    if engine == "atlas":
        return _check_openai_compatible_endpoint("Atlas", "ATLAS_ENDPOINT", "http://localhost:8080/v1")
    if engine == "llamacpp":
        model_path = os.environ.get("LLAMACPP_MODEL_PATH", "")
        if model_path and os.path.isfile(model_path):
            log_ok(f"GGUF model file found for in-process llamacpp engine: {model_path}")
            return True
        log_fail(
            f"LLAMACPP_MODEL_PATH '{model_path}' not found.\n"
            "         Set LLAMACPP_MODEL_PATH to a valid GGUF file, or switch INFERENCE_ENGINE."
        )
        return False

    # Default / explicit 'ollama' engine: check the local Ollama daemon and model registry.
    ollama_url = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    tags_url = f"{ollama_url.rstrip('/')}/api/tags"

    try:
        req = urllib.request.Request(tags_url, headers={"User-Agent": "ProjectASCENSION-Preflight"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            log_ok("Ollama service active on " + ollama_url)
    except Exception as e:
        log_fail(
            f"Ollama service unreachable on {tags_url} ({e}).\n"
            "         Start Ollama with 'ollama serve' or start your configured inference provider before launching."
        )
        return False

    target_model = os.environ.get("MODEL_NAME", "Ternary-Bonsai-27B")
    models = [m.get("name") for m in data.get("models", [])]

    # Check for direct or partial match
    model_found = any(target_model in m for m in models if m)
    if model_found:
        log_ok(f"Target model verified in local Ollama repository: {target_model}")
        return True

    log_fail(
        f"Required model '{target_model}' not found in local Ollama models ({models}).\n"
        f"         Note: Ternary Bonsai 27B's vendor-specific GGUF architecture cannot be loaded by "
        f"Ollama at all — use INFERENCE_ENGINE=llamacpp_server instead (the default).\n"
        "         For local demo with a different Ollama-compatible model, pull it or launch with "
        "ASCENSION_SKIP_MODEL_CHECK=1 to bypass."
    )
    return False


def run_offline_setup(base_dir: Path) -> int:
    print("================================================================================")
    print("PROJECT ASCENSION - OFFLINE SETUP WORKFLOW")
    print("================================================================================")

    wheelhouse_dir = base_dir / "wheelhouse"
    requirements_file = base_dir / "requirements.txt"

    if not requirements_file.is_file():
        log_fail(f"Missing {requirements_file}")
        return 1

    if wheelhouse_dir.is_dir() and any(wheelhouse_dir.glob("*.whl")):
        print(f"Found offline wheelhouse at {wheelhouse_dir}. Installing packages offline...")
        cmd = [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-index",
            f"--find-links={wheelhouse_dir}",
            "-r",
            str(requirements_file),
        ]
        res = subprocess.run(cmd)
        if res.returncode != 0:
            log_fail("Offline pip install failed.")
            return res.returncode
        log_ok("Offline wheelhouse packages installed successfully.")
    else:
        log_warn(
            f"Wheelhouse directory '{wheelhouse_dir}' not found or empty.\n"
            "       Ensure wheels are placed in 'wheelhouse/' for air-gapped installation."
        )

    # Verify directories
    (base_dir / "data").mkdir(exist_ok=True)
    (base_dir / "logs").mkdir(exist_ok=True)
    log_ok("Directories ensured.")

    print("\nRunning preflight checks on environment after setup...")
    success = run_all_checks(base_dir, skip_model_check=True)
    return 0 if success else 1


def run_all_checks(base_dir: Path, skip_model_check: bool = False) -> bool:
    print("================================================================================")
    print("PROJECT ASCENSION - PREFLIGHT READINESS CHECK")
    print("================================================================================")

    checks = [
        check_python_version(),
        check_dependencies(),
        check_writable_paths(base_dir),
        check_artifacts(base_dir),
        check_ollama_and_models(skip_model_check),
    ]

    print("--------------------------------------------------------------------------------")
    if all(checks):
        print("RESULT: ALL PREFLIGHT CHECKS PASSED. SYSTEM READY TO LAUNCH.")
        print("================================================================================")
        return True
    else:
        print("RESULT: PREFLIGHT CHECK FAILED. CORRECT THE ISSUES ABOVE BEFORE LAUNCHING.")
        print("================================================================================")
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="ASCENSION Preflight & Offline Setup Utility")
    parser.add_argument("--skip-model-check", action="store_true", help="Skip checking Ollama service and models")
    parser.add_argument("--offline-setup", action="store_true", help="Execute offline setup using local wheelhouse")
    args = parser.parse_args()

    base_dir = Path(__file__).resolve().parent.parent

    if args.offline_setup:
        code = run_offline_setup(base_dir)
        sys.exit(code)

    passed = run_all_checks(base_dir, skip_model_check=args.skip_model_check)
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
