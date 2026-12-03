# CLAUDE.md - AI Assistant Guide for Project ASCENSION

## Project Overview

**Project ASCENSION** is a local, AI-driven penetration testing report automation platform. It automates vulnerability reporting, remediation guidance, compliance mapping, and provides real-time engagement visibility through integrated dashboards.

**Version:** 2.5 (Production)
**Hardware Target (Reference):** ASUS Ascent GX10 (128GB Unified Memory)
**Status:** Production (Air-Gapped)

### Core Purpose

The system consolidates four core MVP views into a single Streamlit application:

1. **Live Ops (Tab 1):** Vulnerability ingestion from XML/JSON, Swarm batch processing, real-time log feed
2. **Analyst Workbench (Tab 2):** Chatbot-driven interface for report generation and refinement
3. **Director Dashboard (Tab 3):** ROI, efficiency tracking, and program-level metrics
4. **Knowledge Base (Tab 4):** Document ingestion and RAG-powered knowledge management

*(Note: Experimental modules and prototype tabs reside in `_archive/`)*

---

## Tech Stack & Critical Constraints

### Technologies

- **Frontend:** Streamlit (modular UI architecture)
- **AI Backend:** Pluggable inference provider (`modules/inference_provider.py`); default is
  `llamacpp_server`, an HTTP client for an externally-run `llama-server` process. Ollama,
  vLLM, SGLang, and Atlas are also supported.
- **Model:** Ternary Bonsai 27B (PrismML, built from Qwen3.6-27B) — `Config.MODEL_NAME`,
  served from `Ternary/Ternary-Bonsai-27B-PQ2_0.gguf` via the PrismML llama.cpp fork's
  `llama-server` (vendor-specific GGUF architecture/quantization; **not** loadable by Ollama
  or stock `llama-cpp-python` — see `README.md` § Deployment Instructions). Dual-model
  strategy with `MODEL_NAME_HEAVY` for Critical/High findings (currently the same model;
  no separate heavy variant ships with Bonsai).
- **Prompts:** JSON templates (`data/prompts.json`)
- **Embeddings:** HuggingFace `BAAI/bge-m3` (1024-dim dense, 8192 token context, multilingual)
- **Vector DB:** Qdrant (embedded mode, Rust-based) via `rag_engine.py`
- **Reranker:** `BAAI/bge-reranker-v2-m3` (8192 token limit)
- **Document Loaders:** Direct (pypdf, python-docx, lxml) — no LangChain loader dependencies
- **Database:** SQLite with WAL mode
- **Visualization:** Plotly
- **Export:** python-docx (DOCX), ReportLab (PDF), Jinja2 (HTML)
- **HTML Sanitization:** nh3 (Rust-based, replaces deprecated bleach)
- **Config:** Pydantic Settings (type-safe, validated, IDE support) via python-dotenv
- **Testing:** pytest

### Hard Constraints

1. **No Cloud APIs** - All inference must be local via Ollama
2. **No Emojis** - Keep output professional for security reporting
3. **Thread-Safe SQLite** - Use WAL mode and retry decorators for concurrent access
4. **Air-Gapped Deployment** - System designed for disconnected environments

---

## Codebase Structure

This is the actual top-level layout (no `Prototype/` wrapper directory — all paths are
resolved dynamically via `os.path` relative to the repo root, see `modules/config.py:_BASE_DIR`).

```
.                                  # repo root
├── main.py                        # Entry point (delegates to ui/app.py)
├── cli.py                         # Headless daemon entry point (no UI)
├── boot_ascension.sh/.ps1/.bat    # Startup scripts (preflight check, then streamlit run)
├── requirements.txt               # Core runtime dependencies
├── requirements-dev.txt           # pytest/flake8/mypy/pdoc3 for local development
├── requirements-optional.txt      # Optional inference backends (vLLM/SGLang via openai client)
├── scripts/preflight_check.py     # Validates Python/deps/paths/Ollama before boot
│
├── _archive/                      # Frozen/retired code — NOT imported by the active app.
│   ├── demo_data/                 # Extended demo datasets
│   ├── modules/                   # Retired modules: exploit_runner.py (live exploitation —
│   │                               #   intentionally excluded, see Purpose.md), sim_war_room.py,
│   │                               #   integration_dispatcher.py, ghostwriter_client.py,
│   │                               #   vectr_client.py, redeye_exporter.py, action_logger.py,
│   │                               #   and ~35 experimental modules (agent_swarm, bm25_index, etc.)
│   ├── tests/                     # Tests for archived modules only (excluded from pytest via
│   │                               #   pytest.ini `norecursedirs`)
│   └── ui_tabs/                   # Archived tabs (re_lab, vision, war_room, kanban, campaigns, ciso, guide)
│
├── ui/                            # Frontend orchestration
│   ├── app.py                     # Main Streamlit app: session state, theme, 4-tab routing
│   ├── sidebar.py                 # Sidebar rendering & theme engine
│   ├── styles.py                  # Shared CSS/theme constants
│   └── tabs/                      # 4-Tab MVP implementations
│       ├── ops.py                 # Tab 1: Live Ops
│       ├── analyst.py             # Tab 2: Analyst Workbench
│       ├── director.py            # Tab 3: Director Dashboard
│       └── knowledge_base.py      # Tab 4: Knowledge Base
│
├── modules/                       # Core backend logic (active modules only)
│   ├── __init__.py                # Package marker
│   ├── config.py                  # Central configuration (Pydantic Settings)
│   ├── ai_engine.py                # LLM orchestration, prompts, report generation, structured outputs
│   ├── rag_engine.py               # RAG pipeline (Qdrant hybrid dense+sparse search, reranking, CRAG/HyDE)
│   ├── inference_provider.py       # Pluggable backends: Ollama, vLLM, SGLang, llama.cpp, Atlas
│   ├── bridge.py                   # Live feed aggregation (atomic JSON writes) + optional CLIO dispatch
│   ├── clio_client.py              # CLIO API client (buffered, dead-letter-queue backed)
│   ├── parsers.py                  # Nmap/Nessus/Burp/ZAP parsers
│   ├── schema.py                   # DataFrame schema validation for scan data
│   ├── schemas.py                  # Pydantic structured-output models (ActionPlan, JiraTicket, etc.)
│   ├── compliance.py                # Compliance mapping engine (NIST/MITRE/CWE/CAPEC)
│   ├── cvss_calculator.py           # CVSS v3.1 & v4.0 calculator
│   ├── kb_manager.py                # Knowledge Base document store (hybrid FTS5 + vector search)
│   ├── file_monitor.py              # watchfiles-based file monitoring
│   ├── session_manager.py           # Session persistence (anti-F5 logic)
│   ├── offline_ingestor.py          # Offline ExploitDB integration
│   ├── staging.py                   # Secure temp-file staging for uploads
│   ├── embedding_cache.py           # Embedding vector cache (model+dimension keyed)
│   ├── semantic_cache.py            # Full-response LLM cache (scope + template-hash keyed)
│   ├── error_handling.py            # Error utilities & decorators
│   ├── logger.py                    # Structured logging infrastructure
│   ├── utils.py                     # Helper functions
│   │
│   └── reporting/                 # Reporting subpackage (7 modules)
│       ├── __init__.py            # Exports: init_db, save_report, generate_*
│       ├── database.py            # SQLite operations, WAL mode, threading
│       ├── word_export.py         # DOCX generation
│       ├── pdf_export.py          # PDF generation (ReportLab)
│       ├── html_export.py         # HTML export
│       ├── dashboard.py           # Dashboard HTML generation
│       └── analytics.py           # ROI analytics and trend calculations
│
├── tests/                         # Active test suite (60+ files, 349 tests, all passing —
│   │                               #   verified against requirements.txt + requirements-dev.txt)
│   ├── conftest.py                # Pytest configuration & fixtures
│   ├── test_*.py                  # Unit & integration tests
│   └── verify_*.py                # Verification scripts
│
├── benchmarks/                    # Performance benchmarking
│   ├── __init__.py
│   ├── benchmark_baselines.json   # Baseline performance thresholds
│   ├── benchmark_compliance.py    # Compliance mapping benchmarks
│   ├── benchmark_db.py            # Database operation benchmarks
│   ├── benchmark_parsers.py       # Parser performance metrics
│   ├── benchmark_rag.py           # RAG pipeline benchmarks
│   ├── benchmark_results.json     # Benchmark results data
│   └── run_benchmarks.py          # Benchmark runner
│
├── data/                          # Runtime data directory
│   ├── pentest.db                 # SQLite database (ROI metrics, reports)
│   ├── live_feed.json             # Real-time event feed
│   ├── prompts.json               # Custom prompt library
│   ├── remediation_times.json     # Remediation time estimates
│   ├── qdrant_db/                 # Qdrant vector store for RAG
│   └── compliance/                # Compliance framework data
│       ├── nist_800_53.json       # NIST 800-53 controls
│       ├── cwe.json               # CWE mappings
│       ├── capec.json             # CAPEC attack patterns
│       ├── mitre_attack.json      # MITRE ATT&CK framework
│       └── cache/                 # Embedding cache
│
├── templates/                     # HTML dashboard templates
│   ├── director-dashboard.html    # Director metrics dashboard
│   ├── pentest-cycle-dashboard.html # Live ops dashboard
│   └── warroom-dashboard.html     # War room dashboard
│
├── assets/                        # Static assets
│   ├── logo.png                   # Project logo
│   ├── css/fonts.css              # Font styles
│   └── js/                        # JavaScript libraries
│       ├── chart-minimal.js
│       └── lucide-icons.js
│
├── docs/                          # Architecture documentation
│   ├── index.md
│   ├── handoff_deck.md            # AI Team architectural handoff presentation
│   ├── user_manual.md             # Operator user manual
│   └── architecture/
│       ├── system_overview.md
│       ├── data_flow.md
│       ├── module_dependencies.md
│       └── rag_pipeline.md
│
├── CLAUDE.md                      # This file
├── README.md                      # Main documentation
├── CONTRIBUTING.md                # Contribution guidelines
├── Purpose.md                     # Requirements specification
└── TODO.md                        # Original development backlog (completed)
```

---

## Key Modules Architecture

### `main.py` - Entry Point

Minimal entry point that delegates to the UI layer:
```python
from ui.app import main
if __name__ == "__main__":
    main()
```

### `ui/app.py` - Frontend Orchestrator

Primary Streamlit application with:
- Session state initialization (AIEngine, SessionManager, FileMonitor)
- Single master theme (`ui/styles.py` + `.streamlit/config.toml`): dark, 2px corners, hairline borders, one amber accent. No theme switcher.
- Page routing via the sidebar navigation rail (`ui/pentestpad.py`): Dashboard plus the core pages in ui/tabs/ (Live Ops, Analyst Workbench, MITRE ATT&CK, Director Dashboard, Knowledge Base); only the active page renders (experimental tabs archived in `_archive/ui_tabs/`)
- Periodic auto-save functionality

### `ui/sidebar.py` - Sidebar & Theme Engine

- Engagement context inputs (program name, contract ID)
- AI parameter controls (temperature, model selection)
- Policy document upload for RAG
- Prompt library management
- Theme selection with CSS injection

### `ui/tabs/` - Tab Implementations

| Tab | File | Purpose |
|-----|------|---------|
| Live Ops | `ops.py` | Vulnerability ingestion, Swarm batch processing, real-time log feed |
| Analyst Workbench | `analyst.py` | Interactive report generation, refinement, CVSS calculator |
| Director Dashboard | `director.py` | ROI metrics, efficiency charts, audit ledger |
| Knowledge Base | `knowledge_base.py` | Document ingestion and RAG-powered knowledge management |

*(Note: Experimental tabs `re_lab.py`, `vision.py`, `war_room.py`, `kanban.py`, `campaigns.py`, `ciso.py`, and `guide.py` reside in `_archive/ui_tabs/`)*

### `modules/config.py` - Configuration Manager (Pydantic Settings)

Type-safe, validated configuration using Pydantic Settings with `.env` overrides:

```python
from pydantic_settings import BaseSettings

class Config(BaseSettings):
    # AI Configuration
    MODEL_NAME: str = "Ternary-Bonsai-27B"
    MODEL_NAME_HEAVY: str = "Ternary-Bonsai-27B"  # For Critical/High findings
    INFERENCE_ENGINE: str = "llamacpp_server"  # talks to an external `llama-server`
    LLAMACPP_SERVER_ENDPOINT: str = "http://localhost:8080/v1"
    OLLAMA_MAX_REQUESTS_PER_MINUTE: int = 10

    # Embedding & RAG
    EMBEDDING_MODEL: str = "BAAI/bge-m3"
    RERANKER_MODEL: str = "BAAI/bge-reranker-v2-m3"

    # Filesystem Paths (resolved dynamically at runtime)
    # _BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # All paths below are computed via os.path.join(_BASE_DIR, ...)
    DATA_DIR: str       # -> os.path.join(_BASE_DIR, "data")
    DB_PATH: str        # -> os.path.join(_DATA_DIR, "pentest.db")
    VECTOR_DB_PATH: str # -> os.path.join(_DATA_DIR, "qdrant_db")
    LIVE_FEED_PATH: str # -> os.path.join(_DATA_DIR, "live_feed.json")
    MONITORED_DIR: str  # -> os.path.join(_DATA_DIR, "monitored")
    EXPLOITDB_PATH: str # -> os.path.join(_DATA_DIR, "exploitdb")
    UPDATES_DIR: str    # -> os.path.join(_DATA_DIR, "updates")

    # ROI & Efficiency Metrics
    HOURLY_RATE: float = 200.0
    MANUAL_HOURS_PER_REPORT: float = 4.0
    AI_HOURS_PER_REPORT: float = 0.08
    SEVERITY_HOURS: dict = {"Critical": 8.0, "High": 4.0, "Medium": 2.0, "Low": 1.0, "Info": 0.5}

    # Dashboard & UI
    WORKDAY_HOURS: float = 8.0
    ANNUAL_TESTS_ESTIMATE: int = 50
    SPARKLINE_POINTS: int = 7

    # Security Limits
    MAX_SCAN_FILE_SIZE: int = 100 * 1024 * 1024   # 100MB
    MAX_POLICY_FILE_SIZE: int = 50 * 1024 * 1024  # 50MB
    MAX_SESSION_FILE_SIZE: int = 10 * 1024 * 1024 # 10MB
```

### `modules/ai_engine.py` - AI Core

**Class: `AIEngine`**

Key methods:
- `generate_report(finding, severity, user_notes, ..., stream=False)` - Primary report generator with NIST/MITRE/CAPEC/CWE mapping. Pass `stream=True` to get a generator yielding Ollama-style chunks instead of a `ReportResult`.
- `refine_report(previous_report, feedback, stream=False)` - Iterative report refinement

RAG operations (document ingestion, knowledge base queries, reset) are delegated to `modules/rag_engine.py:RAGEngine`.

**Class: `RateLimiter`** - Prevents Ollama overload

### `modules/rag_engine.py` - RAG Pipeline

**Class: `RAGEngine`**

Key methods:
- `ingest_document(file_path)` - PDF/DOCX/TXT/HTML/CSV ingestion to Qdrant (using direct pypdf, python-docx, lxml loaders)
- `query_knowledge_base(query_text)` - Dense vector retrieval via Qdrant + reranking with bge-reranker-v2-m3
- `reset_knowledge_base()` - Wipes Qdrant collection for client separation

**Class: `NISTControlSplitter`** - Semantic chunking for compliance documents

**Error Handling:** Distinguishes between connection errors, timeout errors, and model-not-found errors for better user feedback.

### `modules/parsers.py` - Data Ingestion

- `parse_nmap(file_content)` - Parses Nmap XML with NSE script extraction
- `parse_nessus(file_content)` - Parses Nessus XML with CVSS/vector extraction
- `parse_burp(file_content)` - Parses Burp Suite XML export
- `parse_zap(file_content)` - Parses OWASP ZAP JSON export
- `map_severity(sev_id)` - Numeric to text severity mapping
- `estimate_cvss_from_severity(severity)` - Estimates CVSS v3.1/v4.0 from severity level
- `_determine_nse_severity(script_id, output)` - Intelligent NSE script severity classification based on known vulnerability patterns

### `modules/schema.py` - DataFrame Validation

Enforces consistent DataFrame schema across all parsers:
```python
SCAN_DATA_SCHEMA = {
    "Host": str,      # IP or hostname
    "Port": str,      # Port/protocol (e.g., "445/tcp")
    "Service": str,   # Service name
    "Finding": str,   # Vulnerability name
    "Severity": str,  # "Critical", "High", "Medium", "Low", "Info"
    "CVSS": str,      # CVSS v3.1 Score
    "CVSS_v4": str,   # CVSS v4.0 Score
    "Details": str    # Technical evidence
}
```

### `modules/reporting/` - Reporting Subpackage

| Module | Purpose |
|--------|---------|
| `database.py` | SQLite operations, WAL mode, `@retry_db_op()` decorator |
| `word_export.py` | `generate_word_doc()` - DOCX generation |
| `pdf_export.py` | `generate_pdf_doc()` - PDF generation via ReportLab |
| `html_export.py` | `generate_html_doc()` - HTML export |
| `dashboard.py` | Dashboard HTML generation for all three dashboard types |

Key functions (exported via `__init__.py`):
- `init_db()` - Creates SQLite schema with WAL mode
- `save_report(program, contract, finding, severity, content)` - Persists report
- `get_metrics()` - Returns aggregated metrics for Director Dashboard
- `generate_director_dashboard(program_name)` - Director Dashboard HTML
- `generate_pentest_dashboard(scan_df, program_name, contract_id)` - Pentest Dashboard HTML
- `generate_warroom_dashboard(scan_df, events, program_name, contract_id)` - War Room HTML

### `modules/compliance.py` - Compliance Engine

Maps findings to compliance frameworks:
- NIST 800-53 controls
- MITRE ATT&CK techniques
- CWE weakness categories
- CAPEC attack patterns

### `modules/cvss_calculator.py` - CVSS Calculator

**Classes:**
- `CVSSv31Calculator` - CVSS v3.1 scoring
- `CVSSv4Calculator` - CVSS v4.0 scoring

### Additional Modules

| Module | Purpose |
|--------|---------|
| `clio_client.py` | CLIO API integration (buffered, DLQ-backed) |
| `inference_provider.py` | Pluggable inference backends (Ollama/vLLM/SGLang/llama.cpp/Atlas) |
| `kb_manager.py` | Knowledge Base document store (hybrid FTS5 + vector search) |
| `file_monitor.py` | watchfiles-based directory monitoring |
| `session_manager.py` | Session persistence (JSON-based) |
| `offline_ingestor.py` | ExploitDB offline integration |
| `staging.py` | Secure temp-file staging for uploads |
| `error_handling.py` | `UserFacingError`, `@handle_errors` decorator |
| `logger.py` | Structured logging with `get_logger()` |
| `bridge.py` | Live feed aggregation + optional CLIO dispatch |
| `utils.py` | Helper functions |

**Archived (not active — `_archive/modules/`):** `exploit_runner.py`, `sim_war_room.py`,
`integration_dispatcher.py`, `ghostwriter_client.py`, `vectr_client.py`, `redeye_exporter.py`,
`action_logger.py`. `Config` still defines feature flags for the Ghostwriter/VECTR/RedEye/Action
Logging integrations (default-disabled) for forward compatibility, but flipping them has no
runtime effect until the corresponding client module is restored to `modules/`.

### `modules/file_monitor.py` - File Monitor (watchfiles-based)

- `FileMonitorHandler` - Watchdog event handler for scan file ingestion
- `start_monitor()` - Starts background file monitoring on `Config.MONITORED_DIR` (`data/monitored/` by default)
- Uses a stabilization delay (`Config.FILE_MONITOR_STABILIZATION_DELAY`) to avoid reading files still being written

### `modules/session_manager.py` - Session Persistence

- `SessionManager` - Handles session state persistence to disk
- `save_session()` - Saves session state to JSON
- `load_session()` - Restores session with validation
- Validates CVSS fields, DataFrames, and prevents corrupted state loading

### `modules/compliance.py` - Compliance Engine

- `ComplianceEngine` - Maps findings to compliance frameworks
- Provides NIST 800-53, MITRE ATT&CK, CAPEC, and CWE mappings
- Used by AI engine to enrich report generation

### `modules/cvss_calculator.py` - CVSS Scoring

- `CVSSv31Calculator` - Calculates CVSS v3.1 scores from vectors using the official FIRST formula
- `CVSSv4Calculator` - Calculates CVSS v4.0 scores via the `cvss` library's `CVSS4` implementation
  (falls back to `"Unknown"`/error only if the `cvss` package is unavailable)
- `severity_from_score()` - Converts numeric scores to severity strings
- `validate_cvss_vector()` - Strict FIRST-spec validation (ordering, duplicates, allowed metric values)

### `_archive/modules/exploit_runner.py` - Exploitation Engine (ARCHIVED, not active)

- `ExploitRunner` - Manages exploit script execution (requires live_fire mode)
- `check_target_availability()` - Verifies target is reachable
- Safety controls prevent accidental execution
- **Not imported anywhere in the active app.** `Purpose.md` § Implementation Notes documents the
  deliberate decision to exclude live exploitation automation from the shipped build for
  security/liability/scope reasons. Treat this as reference code only; it has its own tests in
  `_archive/tests/` which are excluded from the main `pytest` run.

### `modules/offline_ingestor.py` - Offline Data Sources

- `OfflineIngestor` - Ingests data from offline sources (ExploitDB, etc.)
- Used for air-gapped environments without internet access

### `modules/logger.py` - Logging System

- `get_ui_logger()` - Returns logger for UI operations
- `get_session_logger()` - Returns logger for session operations
- Custom formatters for Streamlit compatibility

---

## `console/` — Live Console (Interactive Web Interface)

A second, standalone local web app (separate process from the Streamlit `main.py`), modeled on
the Lumen reference tool: one stdlib `http.server` process serves both a JSON REST API and its
own vanilla HTML/JS/CSS frontend on a single localhost-only port (`Config.CONSOLE_PORT`, default
8799). Launch with `./start_console.sh` / `.ps1` / `.bat` or `python run_console.py`.

- `console/backend/session_recorder.py` — `SessionRecorder`: runs shell commands in background
  threads, exposes start/stop recording, and builds a transcript of recorded commands + output.
- `console/backend/report_bridge.py` — turns a recorded transcript into a report by calling the
  *existing* `AIEngine.generate_report()` + `reporting.save_report()` (no separate pipeline), and
  mirrors activity into `modules.bridge`'s live feed so the Streamlit Live Ops tab reflects it.
- `console/backend/ai_debugger.py` — `AIDebugger`: ring-buffer debug event log plus
  `diagnose_error()`, which asks the configured AI model to explain an error and suggest a fix,
  falling back to a rule-based heuristic if the model is unreachable.
- `console/backend/server.py` — `ThreadingHTTPServer` + `BaseHTTPRequestHandler` routing; every
  route's exception handler feeds the error to `AIDebugger.diagnose_error()` automatically.
- `console/frontend/` — `index.html` / `app.js` / `styles.css`: polling-based (no WebSocket, to
  stay stdlib-only on the backend), reuses the same dark indigo color tokens as `ui/app.py` for
  visual consistency with the main app.

**Security:** executes whatever command is submitted, exactly like a terminal. Must stay bound to
`127.0.0.1`; never expose this port beyond localhost.

---

## Development Workflow

### Starting the Application

```bash
# Option 1: Full startup with Ollama checks
chmod +x boot_ascension.sh
./boot_ascension.sh

# Option 2: Direct Streamlit launch (assumes venv active, preflight already passed)
source venv/bin/activate
streamlit run main.py

# Option 3: Headless daemon (no UI) — watches a directory and auto-generates
# Action Plans for High/Critical findings
python3 cli.py --watch auto_ingest_scans
```

### Running Tests

```bash
# Run all tests
pytest tests/

# Run specific test file
pytest tests/test_parsers.py

# Run with verbose output
pytest tests/ -v

# Run specific test
pytest tests/test_parsers.py::test_nmap_parser
```

### Running Benchmarks

```bash
python3 -m benchmarks.run_benchmarks
```

### Generating Test Data

```bash
python3 scripts/generate_test_data.py
# Creates: demo_nmap.xml, demo_nessus.xml, demo_burp.xml, demo_zap.json
```

### Adding New Parsers

1. Add parser function in `modules/parsers.py`
2. Follow existing pattern: return `pd.DataFrame` with standard columns
3. Use `modules/schema.py:validate_scan_data()` to enforce schema
4. Add file type detection in `ui/tabs/ops.py` upload handler
5. Add tests in `tests/test_parsers.py`

---

## Code Conventions

### Python Style

- Use type hints where practical
- Docstrings for all functions
- Error handling with try/except blocks
- Use Config class paths, not hardcoded strings
- Use `modules.logger.get_logger()` for logging

### Session State Keys

```python
# Core State
st.session_state.ai_engine          # AIEngine instance
st.session_state.session_manager    # SessionManager instance (per-session, see ui/app.py:_create_session_manager)
st.session_state.kb_manager         # KnowledgeBaseManager instance
st.session_state.file_monitor_stop_event  # threading.Event used to stop the process-level watchdog monitor

# Scan Data
st.session_state.scan_data          # DataFrame of current scan
st.session_state.current_finding    # Selected finding name
st.session_state.current_sev        # Selected severity
st.session_state.current_notes      # Context notes

# Report State
st.session_state.current_report     # Generated report text
st.session_state.report_history     # List of past reports

# CVSS State
st.session_state.cvss_vector        # CVSS vector string
st.session_state.cvss_score         # Calculated score

# UI State
st.session_state.chart_theme        # Plotly template name ("ascension")
st.session_state.nav_page           # Active page in the sidebar navigation
st.session_state['ai_temp']         # Model temperature setting
st.session_state.program_name       # Engagement program name
st.session_state.contract_id        # Contract identifier
```

### Database Operations

- Always use `Config.DB_PATH` for database path
- Wrap write operations with `@retry_db_op()` decorator
- Use `check_same_thread=False` for SQLite connections
- Close connections in `finally` blocks
- Import from `modules.reporting` (not direct module imports)

### DataFrame Column Standards

All parser outputs must follow this schema (enforced by `modules/schema.py`):
```python
{
    "Host": str,        # IP or hostname
    "Port": str,        # Port/protocol (e.g., "445/tcp")
    "Service": str,     # Service name
    "Finding": str,     # Vulnerability name
    "Severity": str,    # "Critical", "High", "Medium", "Low", "Info"
    "CVSS": str,        # CVSS v3.1 Score or "0.0"
    "CVSS_v4": str,     # CVSS v4.0 Score or "0.0"
    "Details": str      # Technical evidence (includes CVSS vectors)
}
```

**Runtime Columns** (added during scan processing):
```python
{
    "Status": str       # "Tested", "Exploited", "Blocked", "Remediated"
}
```

---

## Important Constants

```python
# ROI Calculation Baselines (modules/config.py)
MANUAL_HOURS_PER_REPORT = 4.0
AI_HOURS_PER_REPORT = 0.08      # ~5 minutes
HOURLY_RATE = 200               # USD

# Severity Time Savings (hours)
SEVERITY_HOURS = {
    "Critical": 8.0,
    "High": 4.0,
    "Medium": 2.0,
    "Low": 1.0,
    "Info": 0.5
}

# RAG Configuration (modules/config.py, consumed by modules/rag_engine.py)
RAG_CHUNK_SIZE_DEFAULT = 2000
RAG_CHUNK_SIZE_NIST = 4000      # Larger chunks for NIST control text (avoids splitting controls)
RAG_CHUNK_OVERLAP = 200
RAG_SEARCH_K = 4
RAG_QUERY_K = 6
RAG_PARENT_CHUNK_SIZE = 2000    # Parent-child hierarchical RAG (RAG_USE_PARENT_CHILD)
RAG_CHILD_CHUNK_SIZE = 400

# Bridge Buffer (modules/bridge.py)
MAX_LOG_ENTRIES = 50

# Security Limits
MAX_SCAN_FILE_SIZE = 100MB
MAX_POLICY_FILE_SIZE = 50MB
MAX_SESSION_FILE_SIZE = 10MB
```

---

## Test Suite

The project includes a comprehensive test suite with 60+ test files:

### Core Functionality Tests
- `test_parsers.py`, `test_parsers_extended_coverage.py`, `test_parsers_integration.py`
- `test_ai_connection.py`, `test_ai_stats.py`, `test_ai_engine.py`
- `test_cvss_integration.py`, `test_cvss_v4.py`, `test_cvss_canonical.py`, `test_cvss_validation.py`, `test_cvss_calculator_comprehensive.py`
- `test_compliance.py`, `test_semantic_compliance.py`, `test_compliance_evidence.py`
- `test_schema.py`, `test_schema_warning.py`

### Database & Export Tests
- `test_db.py`, `test_database_concurrency.py`
- `test_pdf_export.py`, `test_word_export.py`
- `test_reporting_trends.py`, `test_reporting_xss.py`

### Integration Tests
- `test_e2e_workflow.py`
- `test_integration_rag_pipeline.py`
- `test_integration_scan_workflow.py`
- `test_integration_workflow.py`
- `test_clio_integration.py`

### UI & Session Tests
- `test_ui_refactor.py`
- `test_session_manager.py`
- `test_dashboard_compliance_accuracy.py`
- `test_dashboard_dynamic.py`

### Additional Tests
- `test_monitor.py`, `test_file_monitor.py`
- `test_bridge.py`
- `test_chunking.py`, `test_smart_chunking.py`, `test_rag_parent_child.py`
- `test_rag_ingestion.py`, `test_embedding_cache.py`
- `test_security_fixes.py`, `test_streaming_errors.py`, `test_pipeline_stabilization.py`
- `test_offline_ingestor.py`, `test_remediation_logic.py`
- `test_logger.py`, `test_utils.py`, `test_fixes.py`

**Archived test files (excluded from `pytest tests/` via `pytest.ini` `norecursedirs = _archive`):**
`test_exploit_runner.py`, `test_exploit_gen.py`, `test_exploit_refinement.py`, `test_auto_healing.py`,
`test_sim_war_room.py`, `test_integration_exploit_workflow.py`, `test_ghostwriter_client.py`,
`test_vectr_client.py`, `test_action_logger.py`, `test_integration_dispatcher.py`, and others under
`_archive/tests/` corresponding to `_archive/modules/`.

### Verification Scripts
- `verify_dashboards.py`, `verify_monitor.py`, `verify_remediation.py`

---

## Common Operations

### Reset Knowledge Base
```python
# Via UI: Sidebar -> "Reset Knowledge Base" button
# Programmatically:
st.session_state.ai_engine.reset_knowledge_base()
```

### Ingest Policy Document
```python
# Via UI: Sidebar -> Upload Policy (PDF)
# Programmatically:
success, msg = st.session_state.ai_engine.ingest_document("/path/to/doc.pdf")
```

### Generate Single Report
```python
report = st.session_state.ai_engine.generate_report(
    finding="CVE-2021-44228 Log4Shell",
    severity="Critical",
    user_notes="Affected host: 10.0.0.25, Port 8080",
    temperature=0.3
)
```

### Generate Streaming Report
```python
for chunk in st.session_state.ai_engine.generate_report(
    finding="CVE-2021-44228 Log4Shell",
    severity="Critical",
    user_notes="Affected host: 10.0.0.25, Port 8080",
    temperature=0.3,
    stream=True,
):
    print(chunk["message"]["content"], end="", flush=True)
```

### Batch Processing (Swarm Mode)
Located in Tab 1 - select multiple High/Critical findings and click "Engage Swarm"

### Validate Scan Data
```python
from modules.schema import validate_scan_data
validated_df = validate_scan_data(raw_df)
```

---

## Notes for AI Assistants

### When Making Changes

1. **Read existing code first** - Understand patterns before modifying
2. **Preserve thread-safety** - Use existing decorators and connection patterns
3. **Keep local-only** - Never introduce cloud API dependencies
4. **Match DataFrame schema** - Use `modules/schema.py` for validation
5. **Use Config paths** - Reference `Config.DB_PATH`, etc., not strings
6. **Test with demo files** - Use `scripts/generate_test_data.py` for parser testing
7. **Use the logger** - `from modules.logger import get_logger`

### When Adding Features

1. New parsers go in `modules/parsers.py` with schema validation
2. New database tables need schema in `modules/reporting/database.py:init_db()`
3. New session state keys should be initialized in `ui/app.py:init_session_state()`
4. New UI tabs go in `ui/tabs/` and are wired in `ui/app.py`
5. New tests go in `tests/test_<module>.py`

### Import Patterns

```python
# Correct - use package exports
from modules import reporting
reporting.init_db()
reporting.save_report(...)

# Correct - use Config
from modules.config import Config
db_path = Config.DB_PATH

# Correct - use logger
from modules.logger import get_logger
logger = get_logger("ascension.mymodule")
```

### Security Considerations

- This is a legitimate penetration testing tool for authorized security assessments
- No data exfiltration or malicious functionality
- Air-gapped design prioritizes client data isolation
- Knowledge base reset ensures client separation
- File size limits prevent resource exhaustion

---

## Quick Reference

| Task | Location | Command/Method |
|------|----------|---------------|
| Start app (with preflight) | Root | `./boot_ascension.sh` |
| Run UI only | Root | `streamlit run main.py` |
| Run headless daemon | Root | `python3 cli.py --watch <dir>` |
| Start Live Console | Root | `./start_console.sh` (or `.ps1`/`.bat`) -> `http://127.0.0.1:8799` |
| Run tests | Root | `pytest tests/` |
| Run benchmarks | Root | `python3 -m benchmarks.run_benchmarks` |
| Generate test data | Root | `python3 scripts/generate_test_data.py` |
| Preflight check | Root | `python3 scripts/preflight_check.py` |
| Install deps | venv | `pip install -r requirements.txt` |
| Start model server | System | `llama-server -m Ternary/Ternary-Bonsai-27B-PQ2_0.gguf --port 8080 -ngl 99` (PrismML llama.cpp fork) |
| Generate API docs | Root | `python3 scripts/generate_docs.py` |
| Convert all `.md` -> browsable HTML | Root | `python3 scripts/generate_html_docs.py` (output: `docs/html/index.html`) |

---

## Completed Development Tasks

All 10 tasks from the original TODO.md have been implemented:

### Stream A: Frontend & UX
1. **Token streaming** - Implemented via `generate_report(..., stream=True)` in `ai_engine.py`
2. **Session state persistence** - Implemented via `modules/session_manager.py`
3. **Customizable prompt library** - Implemented in sidebar with `data/prompts.json`

### Stream B: Data Ingestion
4. **Burp Suite XML parser** - Implemented in `modules/parsers.py:parse_burp()`
5. **ZAP JSON parser** - Implemented in `modules/parsers.py:parse_zap()`

### Stream C: Backend & Logic
6. **Watchdog file monitor** - Implemented in `modules/file_monitor.py`
7. **Semantic RAG chunking** - Implemented via `NISTControlSplitter` in `rag_engine.py`
8. **PDF export engine** - Implemented in `modules/reporting/pdf_export.py`

### Stream D: Analytics & QA
9. **Timeline analytics** - Implemented in `ui/tabs/director.py` with Plotly charts
10. **Unit test suite** - Implemented in `tests/` with 60+ test files
