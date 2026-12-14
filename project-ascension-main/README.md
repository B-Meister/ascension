# PROJECT ASCENSION | System Manifest

**Version:** 2.5 (Production)
**Status:** Production (Air-Gapped)
**Hardware Target:** ASUS Ascent GX10 (128GB Unified Memory)
**Role:** Automated Penetration Testing Reporting & Operation Orchestration
**Strict Constraints:** No Cloud APIs (local inference only — llama.cpp/Ollama/vLLM/SGLang/Atlas), No Emojis, Thread-Safe SQLite.
**Default Model:** Gemma 4 E4B (Google, Apache-2.0) — a ~4B-effective-parameter model in a 4.2 GB GGUF; served locally via `llama-server`. Alternatives: Phi-4-mini (Microsoft, MIT) and Granite 4.0 Micro (IBM, Apache-2.0) via `--profile` (see § Choosing the model).

---

## Quick Start (nothing to install first)

Download or clone this repository, then:

| OS | Run |
|----|-----|
| Windows 10/11 | double-click **`Start.bat`** |
| macOS / Linux | `./start.sh` |

That is the whole setup. On first run it downloads and verifies everything into this folder, then
opens the app at **http://127.0.0.1:8501**:

1. `uv` (a single ~15 MB binary) and an isolated Python 3.12; your system Python is not touched
2. The Python packages from `requirements.txt`
3. A prebuilt `llama-server` from llama.cpp (CUDA build if an NVIDIA GPU is found, otherwise CPU)
4. The language model (default Gemma 4 E4B, ~4.2 GB, resumable, SHA-256 verified) into `models/`
5. The Knowledge Base's embedding and reranker models (~5 GB) into `.runtime/hf`

Requirements: internet for the first run (about 10 GB total), ~15 GB free disk, and **16 GB RAM or
more** (the model needs ~8 GB). Later runs start in under a minute and need no internet.

Useful options (append to the command): `--backend cpu|cuda|vulkan`, `--ctx 8192` (less memory),
`--model PATH` (use an existing `.gguf`), `--ui-port 8502`, `--setup-only` (download, don't launch),
`--skip-embeddings` (skip step 5; the app then downloads them itself while the first page loads).
Logs are in `.runtime/logs/`. To uninstall, delete the `.runtime` and `models` folders. Ctrl+C in the
window stops everything. CPU-only machines run the 27B model slowly (a few tokens per second).
On Windows, if the package install reports "path too long", move the folder closer to the drive
root (for example `C:\ascension`).

The macOS/Linux path (`start.sh`) mirrors the Windows one but has not been tested on those systems.

### Choosing the model

The launcher downloads and serves one language model, chosen with `--profile` (or the
`ASCENSION_PROFILE` environment variable). Every model is run by upstream `llama-server`,
verified by SHA-256 and fully local.

| Profile | Model | Size | License | Notes |
|---|---|---|---|---|
| `gemma4` (default) | Gemma 4 E4B (Google) | 4.2 GB | Apache-2.0 | Best quality of the three in our tests: correct CVSS vectors and ATT&CK mappings. About 30 tokens/s on a 4 GB laptop GPU. |
| `phi4mini` | Phi-4-mini (Microsoft) | 2.5 GB | MIT | Fastest to finish structured reports, never invented an ATT&CK ID in testing. A bit less detailed. |
| `granite` | Granite 4.0 Micro (IBM) | 2.1 GB | Apache-2.0 | Smallest download; good for very constrained disks or air-gapped transfers. |

```bash
./start.sh                      # default: gemma4
./start.sh --profile phi4mini   # Windows: Start.bat --profile phi4mini
```

The launcher picks the fastest backend automatically: CUDA if your NVIDIA driver supports 12.4+,
otherwise the Vulkan GPU build on NVIDIA systems (works with any driver), otherwise CPU. Force a
choice with `--backend cpu|vulkan|cuda`. All three models are small enough to run on CPU only,
just slower. Models are 3-4B-class: review CVSS scores, ATT&CK mappings and generated text
before they go in a client report.

### MITRE ATT&CK analysis page

The **MITRE ATT&CK** page maps your findings (current scan plus saved reports) to techniques from
the official [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data)
Enterprise dataset (706 techniques and sub-techniques, 178 groups, 44 mitigations; v20.1 as shipped):

- **Findings mapping:** Auto-map (known vulnerability classes plus keyword matching), AI-assisted
  mapping (the model's technique IDs are checked against the real dataset, so none are invented),
  and manual editing per finding.
- **Matrix:** the full ATT&CK matrix as a heat-map of your findings, with platform filters and an
  optional threat-group overlay.
- **Technique explorer:** search any technique for its description, detection guidance,
  mitigations, groups and software.
- **Threats & mitigations:** mitigations ranked by how many of your techniques they address, and the
  threat groups whose known techniques overlap your findings most.
- **Export:** ATT&CK Navigator layer (JSON), CSV, Markdown, or append the analysis to the report notes.

It runs fully offline from `data/mitre/attack_enterprise.json` (1.8 MB, shipped in the repo). To
refresh it from GitHub (needs internet once): `python scripts/build_mitre_data.py --download`.

### Air-gapped install (no internet on the target machine)

The model and Python packages are far too large for git (GitHub caps files at 100 MB), so git carries
the code and launcher, and one command on a **connected** machine gathers everything else:

1. On a connected machine, pull this repository and run:
   `Start.bat --prepare-offline` (macOS/Linux: `./start.sh --prepare-offline`).
   This downloads everything once and writes `offline-bundle/` (about 12 GB: Python, all packages,
   llama.cpp, the language model, the embedding models) with a SHA-256 checksum for every file.
   On Windows, add `--bundle-backends cpu,cuda` to also include the NVIDIA GPU build of llama.cpp.
   Kali / Linux field guide: [docs/KALI_AIRGAPPED.md](docs/KALI_AIRGAPPED.md).
2. Copy the whole project folder, including `offline-bundle/`, to the isolated machine by USB drive,
   disc or file transfer. You can leave out `.runtime/` and `models/`; they are rebuilt from the bundle.
3. On the isolated machine run `Start.bat` (or `./start.sh`). When `offline-bundle/` is present it
   verifies the checksums once (so a damaged copy is caught), installs from the bundle, and starts the
   app. It makes no network connections: package install is `--offline --no-index`, Python comes from
   the bundle, and Hugging Face access is switched off.

The bundle only works on the same OS and CPU type it was built on (for example Windows x64 to
Windows x64). Build one bundle per target platform. To change the embedding model in `.env` later,
set `ASCENSION_ALLOW_NETWORK=1` once on a connected machine so the new model can download.

---

## 1. Executive Summary & Objective

Project ASCENSION is a local, AI-driven platform designed to automate the reporting lifecycle of a penetration test. It fulfills the requirement for a "Working Prototype Chatbot" trained on security data to automate vulnerability reporting, remediation guidance, and compliance mapping.

> [!IMPORTANT]
> **New to the project?** Start here: [Junior Developer Onboarding Guide](docs/JUNIOR_ONBOARDING.md)

It consolidates four core views in an MVP architecture into a single Streamlit application:
1.  **Live Ops (Tab 1):** Vulnerability ingestion from XML/JSON, Swarm batch processing, real-time log feed.
2.  **Analyst Workbench (Tab 2):** Chatbot-driven interface for report generation and refinement.
3.  **Director Dashboard (Tab 3):** ROI, efficiency tracking, and program-level metrics.
4.  **Knowledge Base (Tab 4):** Document ingestion and RAG-powered knowledge management.

*(Note: Experimental modules and prototype tabs reside in `_archive/`)*

---

## 2. Capability Implementation Map

This section maps the specific requirements to the codebase implementation.

### A. Remediation & Hardening
*Implemented in: `modules/ai_engine.py` (System Prompts)*
*   **Step-by-Step Hardening:** The configured LLM (Gemma 4 E4B by default; see `Config.MODEL_NAME`) is prompted to provide specific CLI commands and config edits.
*   **Defense Failure Analysis:** The AI analyzes *why* the defense failed (e.g., "Bypassed AV via memory injection").
*   **Time Estimates:** The AI estimates "Time to Fix" based on the complexity of the finding (e.g., "2 hours").
*   **Cleanup:** The report structure includes a mandatory "Cleanup" section for removing artifacts.

### B. Compliance & Framework Mapping
*Implemented in: `modules/ai_engine.py` (RAG & Logic) & `modules/compliance.py`*
*   **RMF & Cybersecurity Mapping:** The RAG system ingests NIST 800-53 PDFs via Qdrant to map findings to specific Control IDs (e.g., RA-5, SI-4).
*   **MITRE/CAPEC/CWE:** The AI is strictly instructed to tag every finding with T-Codes (MITRE), CAPEC IDs, and CWE numbers.
*   **CVSS Calculation:** `modules/parsers.py` extracts existing vectors; `modules/cvss_calculator.py` computes v3.1/v4.0 scores if missing.

### C. Attack Documentation
*Implemented in: `modules/parsers.py` & `ui/tabs/ops.py`*
*   **Scenario Documentation:** The system ingests scan files from multiple tools to document findings.
*   **Exploitation Workflow:** "Swarm Mode" allows the user to select a batch of successful exploits and auto-generate the documentation for the "Failure in Defense".

### D. ROI & Efficiency Metrics
*Implemented in: `modules/reporting/` & `ui/tabs/director.py`*
*   **Baseline:** Hardcoded baseline of 4.0 hours per manual report.
*   **Time Savings:** Calculated as `(Manual_Baseline - AI_Speed) * Total_Findings`. AI Speed is ~0.08 hours.
*   **Cost Savings:** Calculated using a standard rate of $200/hour.
*   **Schedule Acceleration:** Metrics display total hours removed from the critical path per contract.

### E. Pentest Cycle Dashboard (Customer-Facing)
*Implemented in: `ui/tabs/ops.py` & `modules/bridge.py`*
*   **Real-Time Logging:** The "Live Ops" tab reads `live_feed.json` to show a scrolling feed of actions (Initial Access, Actions on Objectives).
*   **CLIO Integration:** `modules/bridge.py` and `modules/clio_client.py` act as connectors. They parse external logs (or simulate them) into a standardized format compatible with the dashboard.
*   **Visuals:**
    *   **Findings Tested vs Exploited:** Gauge Chart.
    *   **Defense Effectiveness:** Pie Chart (Blocked vs Bypassed).
    *   **Operational Impact:** Highlights "Critical" findings that affect mission logic.

### F. Internal Director Dashboard
*Implemented in: `ui/tabs/director.py`*
*   **Program Header:** Sidebar inputs for "Program Name" and "Contract ID".
*   **Efficiency Tracking:** Global metrics for "Total Hours Returned" and "% Efficiency Gain".
*   **Timeline Analytics:** Plotly charts showing cumulative findings over time.
*   **Aesthetics:** One master theme: a dark, sharp-cornered operations-console look with hairline borders and a single amber accent (`ui/styles.py`, `.streamlit/config.toml`). There is no theme switcher.

---

## 3. Architecture & File Map

### Core Orchestration
*   **`main.py`**: Entry point that delegates to `ui/app.py`.
*   **`ui/app.py`**: Main Streamlit application with session state initialization and tab routing.
*   **`ui/sidebar.py`**: Sidebar rendering and configuration controls.
*   **`ui/styles.py`**: The single master theme (CSS and Plotly template).
*   **`ui/pentestpad.py`**: Navigation rail, top bar and the Dashboard home page.
*   **`ui/tabs/`**: 4-Tab MVP implementations:
    *   **`ops.py` (Tab 1):** Ingestion (XML/JSON), Swarm Logic, Real-time Log Feed.
    *   **`analyst.py` (Tab 2):** Interactive Chatbot for report refinement and RAG querying.
    *   **`director.py` (Tab 3):** Financial and Operational metrics with Plotly charts.
    *   **`knowledge_base.py` (Tab 4):** Document ingestion and RAG-powered knowledge management.
*   **`_archive/`**: Archived experimental modules (`_archive/modules/`), prototype tabs (`_archive/ui_tabs/`: RE Lab, Vision, War Room, Kanban, Campaigns, CISO), extended demo data, and tests.
*   **`boot_ascension.sh`**: Startup script. Checks for Ollama models, creates venv, and launches the application.

### Backend Modules (`modules/`)
*   **`config.py`**: Central configuration (Pydantic Settings). Defines paths for `data/`, database locations, inference-engine selection, RAG tuning, and ROI constants.
*   **`ai_engine.py`**:
    *   Manages the local model context via a pluggable inference provider (`llamacpp_server` by default, talking to an externally-run `llama-server`; Ollama/vLLM/SGLang/Atlas also supported).
    *   Delegates all vector retrieval to `rag_engine.py`.
    *   Implements streaming report generation, model routing by severity/content, and structured-output extraction (`schemas.py`).
    *   Enforces the "Senior Penetration Tester" persona.
*   **`rag_engine.py`**: Qdrant-backed hybrid (dense + sparse) retrieval, reranking, parent-child chunking, and CRAG/HyDE support.
*   **`inference_provider.py`**: Abstraction over Ollama, vLLM, SGLang, llama.cpp, and Atlas inference backends.
*   **`bridge.py`**: Live feed aggregation (atomic JSON writes) with optional CLIO dispatch.
*   **`clio_client.py`**: CLIO API integration client (buffered, dead-letter-queue backed).
*   **`parsers.py`**:
    *   **Nmap:** XML Parsing with NSE script extraction.
    *   **Nessus:** XML Parsing with CVSS vector extraction.
    *   **Burp Suite:** XML Parsing for web application findings.
    *   **ZAP:** JSON Parsing for OWASP ZAP alerts.
*   **`compliance.py`**: NIST/MITRE/CWE/CAPEC mapping engine (keyword + semantic/embedding search).
*   **`cvss_calculator.py`**: CVSS v3.1 and v4.0 scoring.
*   **`schema.py`**: DataFrame schema validation for scan data.
*   **`schemas.py`**: Pydantic structured-output models (ActionPlan, CVSS/MITRE extraction, JiraTicket, ITSMTicket, BoardReport, etc.) used for LLM structured generation.
*   **`kb_manager.py`**: Knowledge Base document store (hybrid FTS5 + vector search, categorization, summaries) backing the Knowledge Base tab.
*   **`file_monitor.py`**: watchfiles-based file monitoring for `data/monitored/`.
*   **`session_manager.py`**: Session persistence (anti-F5 logic).
*   **`offline_ingestor.py`**: ExploitDB offline integration.
*   **`error_handling.py`**: Error utilities and decorators.
*   **`logger.py`**: Structured logging infrastructure.
*   **`utils.py`**: Helper functions (HTML sanitization, timestamps, safe DataFrame accessors).
*   **`staging.py`**: Secure temp-file staging for uploaded documents.
*   **`embedding_cache.py`** / **`semantic_cache.py`**: Caching layers for embeddings and full LLM responses to reduce redundant inference.

### Reserved / Not Yet Active
The following are **referenced by name in `Config`** (feature flags default to disabled) but their client implementations currently live only in `_archive/modules/` and are **not imported anywhere in the active app**. Flipping their `*_ENABLED` flag has no effect until the corresponding module is restored to `modules/` and wired up:
*   `ghostwriter_client.py` — Ghostwriter GraphQL API client for finding sync.
*   `vectr_client.py` — VECTR purple team assessment outcome tracking.
*   `redeye_exporter.py` — RedEye C2 log export for Cobalt Strike/Brute Ratel.
*   `action_logger.py` — Internal activity audit trail.
*   `integration_dispatcher.py` — Central hub for dispatching events to configured integrations.
*   `exploit_runner.py` — Live exploit execution with auto-healing. **Intentionally excluded from the active build** for security/liability/scope reasons — see `Purpose.md` § Implementation Notes.
*   `sim_war_room.py` — War room event simulation (superseded by live CLIO/bridge ingestion).

### Reporting Subpackage (`modules/reporting/`)
*   **`database.py`**: SQLite operations with WAL mode and thread-safe access.
*   **`word_export.py`**: DOCX generation via python-docx.
*   **`pdf_export.py`**: PDF generation via ReportLab.
*   **`html_export.py`**: HTML export with XSS sanitization.
*   **`dashboard.py`**: Dashboard HTML generation for all three dashboard types.
*   **`analytics.py`**: ROI analytics and trend calculations.

---

## 4. Real-Time Logging & Data Schema

### The Bridge (CLIO Integration)
The system uses an atomic file-swap mechanism to handle high-frequency logging without locking the UI.

**File:** `data/live_feed.json`
**Format:**
```json
[
  {
    "timestamp": "14:00:01",
    "event": "Initial Access: SMB Exec",
    "status": "BYPASSED",
    "source": "192.168.1.50"
  },
  {
    "timestamp": "14:00:05",
    "event": "Defense Evasion: AMSI Bypass",
    "status": "BLOCKED",
    "source": "192.168.1.50"
  }
]
```

### The Database (ROI & History)
**File:** `data/pentest.db` (SQLite, WAL mode; schema managed by `modules/reporting/database.py:migrate_schema`)
**Table:** `reports`
*   **`program_name`** / **`contract_id`**: Grouping/billing keys for the Director Dashboard and ROI calculations (foreign keys to `programs`/`contracts`).
*   **`finding`** / **`severity`** / **`host`** / **`finding_id`**: Identity of the finding this report covers.
*   **`status`**: Remediation workflow status (e.g. Tested, Exploited, Blocked, Remediated).
*   **`review_status`** / **`reviewed_by`** / **`reviewed_at`**: Human-in-the-loop sign-off tracking — reports default to `"AI Draft — Analyst Review Required"` until explicitly verified.
*   **`saved_hours`** / **`cost_saved`**: The ROI metrics, computed from measured `ai_duration_seconds` where available (falls back to the `SEVERITY_HOURS` baseline otherwise). Only `generation_status == "success"` rows contribute non-zero savings.

---

## 5. Deployment Instructions

This deployment serves **one locally hosted model** through `llama-server`. Ollama is **not used
and is not required**: `INFERENCE_ENGINE=llamacpp_server` is the configured default, and
`INFERENCE_ENGINE_FALLBACK` is left empty on purpose so there is no automatic fallback to Ollama
(or any other engine): if `llama-server` is unreachable, requests fail clearly instead of
silently routing to a different model. (If you ever want a different model via Ollama instead,
see § 5.6 — but it is not part of this deployment's default configuration.)

**The easy path is the one-click launcher** (`Start.bat` / `./start.sh`, see Quick Start): it does
everything in Step 2 below for you. The manual steps are for when you want to run `llama-server`
yourself.

This is a complete, from-zero, step-by-step guide for both **Windows** and **Linux/macOS**.
Jump to § 5.1 (Windows) or § 5.2 (Linux/macOS).

---

### 5.1 Windows — Step by Step

**Prerequisites:** Windows 10/11, PowerShell. Check what you already have:
```powershell
python --version   # need 3.10-3.13 (3.11 recommended)
git --version
```
If either is missing, install via [winget](https://learn.microsoft.com/windows/package-manager/winget/):
```powershell
winget install -e --id Python.Python.3.11
winget install -e --id Git.Git
```
Restart your terminal after installing so `PATH` updates take effect.

#### Step 1 — Clone the repo (skip if you already have this folder)
```powershell
git clone <this-repository-url> project-ascension
cd project-ascension
```

#### Step 2 — Start `llama-server` with a model
```powershell
# 1. Download a prebuilt upstream llama.cpp for Windows from
#    https://github.com/ggml-org/llama.cpp/releases (release b12530: llama-b12530-bin-win-cpu-x64.zip,
#    or the -vulkan- build for GPU acceleration on any NVIDIA/AMD/Intel GPU) and unzip it.
# 2. Download a model, for example Gemma 4 E4B (4.2 GB):
#    https://huggingface.co/unsloth/gemma-4-E4B-it-qat-GGUF/resolve/main/gemma-4-E4B-it-qat-UD-Q4_K_XL.gguf
#    and save it in .\models\
# 3. Start llama-server from the project-ascension root
.\llama.cpp\llama-server.exe `
    -m models\gemma-4-E4B-it-qat-UD-Q4_K_XL.gguf `
    --host 127.0.0.1 --port 8080 -c 8192 --jinja --alias Gemma-4-E4B -fa on
# Leave this window open -- this is the model server the app talks to.
# Config.LLAMACPP_SERVER_ENDPOINT (default http://localhost:8080/v1) must match this host/port.
```

#### Step 3 — Python environment
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -r requirements-dev.txt   # optional: needed for tests/lint/type-checking/HTML docs
```
> If PowerShell blocks the activation script with an execution-policy error, run once:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then retry.

#### Step 4 — Configure
```powershell
Copy-Item .env.example .env
```
The defaults in `.env.example` already point at `llamacpp_server` on port 8080 — no
changes needed unless you used a different port in Step 2, in which case edit
`LLAMACPP_SERVER_ENDPOINT` in `.env` to match.

#### Step 5 — Preflight check (optional but recommended)
```powershell
python scripts\preflight_check.py
```
This confirms Python version, dependencies, writable `data/`/`logs/` paths, and that
`llama-server` is actually reachable on `LLAMACPP_SERVER_ENDPOINT` — before the app tries to use it.

#### Step 6 — Launch
```powershell
.\boot_ascension.ps1
```
(If you see an execution-policy error here too, use the same `Set-ExecutionPolicy` command from
Step 3, or run `.\boot_ascension.bat` instead, which needs no PowerShell policy change.)

The app opens at **http://127.0.0.1:8501**. See § 5.3 for usage.

---

### 5.2 Linux / macOS — Step by Step

**Prerequisites:**
```bash
python3 --version   # need 3.10-3.13 (3.11 recommended)
git --version
```
On Debian/Ubuntu, if missing: `sudo apt install python3 python3-venv git build-essential cmake`
On macOS with [Homebrew](https://brew.sh/): `brew install python@3.11 git cmake`

#### Step 1 — Clone the repo (skip if you already have this folder)
```bash
git clone <this-repository-url> project-ascension
cd project-ascension
```

#### Step 2 — Start `llama-server` with a model
```bash
# 1. Download a prebuilt upstream llama.cpp for your OS from
#    https://github.com/ggml-org/llama.cpp/releases (release b12530; e.g. the ubuntu-x64 or macos
#    archive), extract it, and `chmod +x llama-server`.
# 2. Download a model, for example Gemma 4 E4B (4.2 GB), into ./models:
mkdir -p models && curl -L -C - -o models/gemma-4-E4B-it-qat-UD-Q4_K_XL.gguf \
  https://huggingface.co/unsloth/gemma-4-E4B-it-qat-GGUF/resolve/main/gemma-4-E4B-it-qat-UD-Q4_K_XL.gguf
# 3. Start llama-server from the project-ascension root
./llama.cpp/llama-server \
    -m models/gemma-4-E4B-it-qat-UD-Q4_K_XL.gguf \
    --host 127.0.0.1 --port 8080 -c 8192 --jinja --alias Gemma-4-E4B -fa on
# Leave this running in its own terminal/service -- this is the model server the app talks to.
# Config.LLAMACPP_SERVER_ENDPOINT (default http://localhost:8080/v1) must match this host/port.
```

#### Step 3 — Python environment
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
pip install -r requirements-dev.txt   # optional: needed for tests/lint/type-checking/HTML docs
```

#### Step 4 — Configure
```bash
cp .env.example .env
```
The defaults already point at `llamacpp_server` on port 8080 — no changes needed unless
you used a different port in Step 2.

#### Step 5 — Preflight check (optional but recommended)
```bash
python scripts/preflight_check.py
```

#### Step 6 — Launch
```bash
chmod +x boot_ascension.sh
./boot_ascension.sh
```
The app opens at **http://127.0.0.1:8501**.

---

### 5.3 Usage (both platforms)

*   **Import:** Upload Nmap/Nessus/Burp/ZAP files via Tab 1 sidebar.
*   **Chat:** Select a finding in Tab 2 to engage the Chatbot for remediation advice.
*   **Visualize:** Watch the Live Feed in Tab 1 populate (simulated or imported).
*   **Report:** Check Tab 3 for the efficiency calculations and ROI metrics.
*   **Live Console (optional):** a second, standalone interactive web UI — see § 8 below.
    Windows: `.\start_console.ps1`. Linux/macOS: `./start_console.sh`.

### 5.4 Troubleshooting

| Symptom | Fix |
|---|---|
| `preflight_check.py` fails with "server unreachable" | Start `llama-server` first — see § 5.1/5.2 Step 2. |
| PowerShell: "running scripts is disabled on this system" | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, or use the `.bat` launcher instead. |
| `llama-server` fails to load the model | Check that the `.gguf` path is correct and fully downloaded (the launcher verifies a SHA-256). On low RAM, add `--ctx 4096`; on a GPU error, add `--backend cpu`. |
| `llama-server` crashes mid-session | Requests will fail clearly (no silent fallback to Ollama or any other engine — see the note at the top of this section). Restart `llama-server` and retry. |
| Want to skip model checks temporarily | `python scripts/preflight_check.py --skip-model-check`, or launch with `ASCENSION_SKIP_MODEL_CHECK=1` set. |

### 5.5 Switching Models/Engines Later

The app only cares about three `.env` values, so changing models or engines never requires a
reinstall:
```
INFERENCE_ENGINE=llamacpp_server    # or ollama / vllm / sglang / atlas
MODEL_NAME=Gemma-4-E4B              # or any name your chosen engine recognizes
LLAMACPP_SERVER_ENDPOINT=http://localhost:8080/v1   # only read when INFERENCE_ENGINE=llamacpp_server
```

### 5.6 Alternative: Using a Different Model via Ollama

This is **not** part of the default configuration and is **not required** — it exists only if
you specifically want to run a model that is not one of the bundled `--profile` choices.

```bash
# Linux/macOS:
curl -fsSL https://ollama.com/install.sh | sh
# Windows:
winget install -e --id Ollama.Ollama

ollama pull llama3.1:8b   # or any model you prefer
ollama serve               # leave running
```
Then in `.env`: `INFERENCE_ENGINE=ollama` and `MODEL_NAME=llama3.1:8b` (matching whatever you
pulled). Everything else in § 5.1/5.2 is unaffected.

---

## 6. Testing

Run the comprehensive test suite:
```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest tests/
```

The project includes 60+ test files (385 tests) covering parsers, AI integration, database operations, export formats, UI components, security hardening, and the Live Console backend. All tests are fully mocked against Ollama/Qdrant/sentence-transformers/llama-server, so the suite runs without a live model or GPU.

---

## 7. Documentation

The entire codebase is fully documented and adheres strictly to Google-style docstrings and PEP 257 standards. Every single file, class, method, and function provides a clear, purpose-driven description along with explicit `Args:` and `Returns:` typing annotations.

For detailed documentation, see:
*   **[CLAUDE.md](CLAUDE.md)**: AI Assistant Guide with complete codebase reference
*   **[CONTRIBUTING.md](CONTRIBUTING.md)**: Development setup and coding standards
*   **[Purpose.md](Purpose.md)**: Requirements specification
*   **[docs/](docs/)**: Architecture documentation

**Browsable HTML docs:** every Markdown file in this repository (including this one) can be
converted into standalone, offline-viewable HTML via:
```bash
pip install -r requirements-dev.txt   # provides the 'markdown' and 'pygments' packages
python scripts/generate_html_docs.py
```
Then open `docs/html/index.html` directly in any web browser (no server required).

---

## 8. Live Console (Interactive Web Interface)

`console/` provides a second, standalone local web application — separate from the main
Streamlit app, architecturally modeled on the **Lumen** reference tool (a single stdlib
`http.server` process serving both a JSON REST API and its own vanilla HTML/JS/CSS frontend
on one port, with an AI request/error debug panel). It gives you:

*   **A browser-based terminal** that runs real shell commands on your machine (exactly like a
    local terminal — see the security note below) and displays live output.
*   **Start/Stop recording** of that terminal session. Only commands run while recording is
    active are captured into the session transcript.
*   **One-click report generation** from the recorded transcript, which calls the *same*
    `modules.ai_engine.AIEngine.generate_report()` and `modules.reporting.save_report()` pipeline
    the main Streamlit app uses — the report lands in the same SQLite database and immediately
    appears in the Director Dashboard and Analyst Workbench. No separate reporting logic exists.
*   **Live synergy with the main app:** recorded command activity is mirrored into the same
    `modules.bridge` live feed (`data/live_feed.json`) that drives the Streamlit Live Ops tab, so
    activity started in the Live Console shows up there in real time, and vice versa.
*   **A direct chat panel** to talk to the configured local AI model (`Config.MODEL_NAME` via
    `Config.INFERENCE_ENGINE`) without going through the report pipeline.
*   **An AI Debug panel** (the "AI debug feature"): every AI request/response/retry is logged to
    a debug feed, and whenever the server catches an unhandled exception — or you paste an error
    into the panel yourself — it asks the configured AI model to explain the error and suggest a
    fix. If the AI model itself is unreachable, a rule-based heuristic explanation is shown
    instead, so diagnosis can never itself crash from a broken AI backend.

> **Security:** the Live Console executes whatever command you submit, exactly like opening a
> terminal. It binds to `127.0.0.1` only and must never be exposed beyond localhost — anyone who
> can reach the port can run commands as the user running the server.

### Running it

```bash
# From the project root, with your venv active:
chmod +x start_console.sh   # once, on Linux/macOS
./start_console.sh          # or start_console.ps1 / start_console.bat on Windows
# Opens at http://127.0.0.1:8799 (configurable via Config.CONSOLE_PORT or the PORT env var)
```

It can run at the same time as the main Streamlit app (`./boot_ascension.sh`) — they are
independent processes sharing the same `data/` directory, which is exactly how activity in one
shows up in the other.

---

**End of Manifest.**
*This document serves as the ground truth for the functionality and requirements of Project ASCENSION.*
