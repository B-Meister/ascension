# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.5.0] - 2026-11-18 — Default Model Migration to Ternary Bonsai 27B

### Major Changes
- **Model Migration:** Replaced Qwen3.8-27B-GGUF (via Ollama) with **Ternary Bonsai 27B**
  (PrismML, built from Qwen3.6-27B) as the default `MODEL_NAME`/`MODEL_NAME_HEAVY` — a
  ~27B-class model compressed into a ~7.2GB ternary (2-bit) GGUF (`Ternary/` directory).
- **New Inference Provider:** Added `LlamaCppServerProvider` (`modules/inference_provider.py`)
  and a new `INFERENCE_ENGINE=llamacpp_server` option (now the default), an OpenAI-compatible
  HTTP client for an externally-run `llama-server` process.
- **Compatibility Finding:** Verified via direct GGUF header inspection (`scripts/inspect_gguf.py`)
  that Ternary Bonsai 27B uses a vendor-specific `general.architecture` (`qwen35`) and custom
  ggml tensor type IDs (42/142, outside the standard range) — it **cannot be loaded by Ollama or
  stock `llama-cpp-python`**, only by the [PrismML llama.cpp fork](https://github.com/PrismML-Eng/llama.cpp)'s
  `llama-server`. `INFERENCE_ENGINE` default changed from `ollama` to `llamacpp_server`
  accordingly; `INFERENCE_ENGINE_FALLBACK` remains `ollama` for graceful degradation if the
  Bonsai server is unreachable.
- **Config Additions:** `LLAMACPP_SERVER_ENDPOINT`, `BONSAI_MODEL_DIR`, `BONSAI_MODEL_FILE`.
- **Preflight Check Update:** `scripts/preflight_check.py` now branches its model-availability
  check on `INFERENCE_ENGINE` (OpenAI-compatible `/v1/models` probe for `llamacpp_server`/`vllm`/
  `sglang`/`atlas`; local file check for `llamacpp`; Ollama tags check for `ollama`).
- **Documentation:** Updated `README.md`, `CLAUDE.md`, `SBOM.md`, `CONTRIBUTING.md`,
  `SECURITY.md`, demo guides, and boot scripts to reflect the new model and required
  `llama-server` setup.

## [2.4.0] - 2026-06-02 — RAG Pipeline Overhaul & Configuration Modernization

### Major Changes
- **Embedding Upgrade:** Upgraded from `BAAI/bge-large-en-v1.5` (512 token ctx) to `BAAI/bge-m3` (8192 token ctx, multilingual, dense+sparse)
- **Vector DB Migration:** Replaced ChromaDB with Qdrant (embedded mode, Rust-based, native hybrid search)
- **Reranker Upgrade:** Replaced `cross-encoder/ms-marco-MiniLM-L-6-v2` (512 token limit) with `BAAI/bge-reranker-v2-m3` (8192 token limit)
- **Configuration Modernization:** Migrated config.py from plain os.getenv() class attributes to Pydantic Settings with type safety, validation, and IDE support
- **AIEngine Refactoring:** Extracted ~400 lines of RAG logic into modules.rag_engine.RAGEngine
- **LangChain Surface Reduction:** Removed langchain-chroma, langchain-community, langchain-huggingface, langchain-experimental (kept only langchain-text-splitters and langchain-core)
- **Direct Document Loaders:** Replaced langchain_community document loaders with direct pypdf, python-docx, lxml implementations
- **BM25 Index Elimination:** Removed custom BM25 keyword index (200 lines) — hybrid search now handled by Qdrant
- **Dual-Model Bug Fix:** Fixed inference_provider.py to properly accept model parameter, enabling MODEL_NAME_HEAVY for Critical/High findings

## [2.3.0] - 2026-06-02

### Added
- **Model Migration:** Transitioned from Llama 3.3 to Qwen 3.6 27B (`qwen3.6-27b`) for improved accuracy.
- **Embedding Upgrade:** Upgraded RAG embeddings from `all-MiniLM-L6-v2` to `BAAI/bge-large-en-v1.5`.
- **Integration Hub:** Added `integration_dispatcher.py` for centralized multi-platform event dispatch.
- **Ghostwriter Integration:** Added `ghostwriter_client.py` for GraphQL-based finding sync.
- **VECTR Integration:** Added `vectr_client.py` for purple team outcome tracking.
- **RedEye Integration:** Added `redeye_exporter.py` for C2 log export.
- **Action Logger:** Added `action_logger.py` for internal activity audit trail.
- **Embedding Cache:** Added `embedding_cache.py` for RAG performance optimization.
- **RE Lab:** Added Tab 4 (`re_lab.py`) for reverse engineering analysis.
- **ROI Analytics:** Added `reporting/analytics.py` for trend calculations and export.
- **Director Dashboard:** Comprehensive dashboard for tracking ROI, efficiency, and reporting metrics.
- **AI Engine:** Local LLM integration (Ollama) for report generation and RAG.
- **Offline Ingestor:** Support for air-gapped ingestion of ExploitDB and updates.
- **File Monitor:** Real-time monitoring of scan files (Nmap, Nessus, Burp, ZAP).
- **Session Persistence:** Robust session management with file locking and error recovery.
- **Accessibility:** ARIA labels, skip links, and high-contrast colors for the dashboard.
- **Security Hardening:** Input validation, rate limiting, HTML escaping, path traversal protection.
- **Benchmark Suite:** Added `benchmarks/` with parser, compliance, database, and RAG benchmarks.
- **Handoff Deck:** Added `docs/handoff_deck.md` for AI Team architectural transition.
- **User Manual:** Added `docs/user_manual.md` for operator guidance.

### Changed
- Refactored `dashboard.py` to use dynamic calculations for all metrics.
- Updated `database.py` to enforce foreign key constraints, WAL mode, and thread-safe retry logic.
- Improved concurrency handling in `offline_ingestor.py`, `file_monitor.py`, and `session_manager.py`.
- Standardized API return types in `ai_engine.py`.
- Updated `compliance.py` for case-insensitive control ID matching and bounded result sets.
- Moved Config values from module-level capture to call-time access for test compatibility.

### Fixed
- Fixed iframe regex targeting in `utils.py` (was duplicating style tag removal).
- Fixed temp file race condition in `sim_war_room.py` (UUID-based unique filenames).
- Fixed Windows path traversal false positives in `ai_engine.py`.
- Fixed stale Config capture in `database.py` retry decorator.
- Fixed HTML content crash in `pdf_export.py` (added HTML escaping).
- Fixed cumulative findings count in `get_timeline_data` (was per-severity, now global).
- Fixed flaky watchdog test timing on Windows.
- Resolved race conditions in global state management.
- Corrected various hardcoded values and magic strings.

### Security
- Added `html.escape()` to PDF export content body to prevent ReportLab XML parser crashes.
- Hardened path traversal detection to check for `..` segments instead of fragile normpath comparison.
- Added defensive type coercion for Config values accessed during testing.

## [2.2.0] - 2026-03-15

### Added
- Initial CLIO integration (`clio_client.py`) with dead-letter queue and exponential backoff.
- War Room event simulation (`sim_war_room.py`).
- CVSS v4.0 calculator alongside v3.1.

## [2.1.0] - 2026-01-20

### Added
- Exploit Runner with auto-healing loop.
- Swarm Mode batch processing in Live Ops tab.
- Session Manager with anti-F5 persistence logic.

## [2.0.0] - 2025-11-01

### Added
- Complete UI refactor to modular tab architecture (ops, analyst, director).
- ChromaDB-based RAG pipeline for NIST 800-53 compliance grounding.
- SQLite database with WAL mode for concurrent access.
- Multi-format export: DOCX, PDF, HTML.
