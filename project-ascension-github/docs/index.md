# Project ASCENSION | Documentation

## Overview

Project ASCENSION is a local, AI-driven platform designed to automate the reporting lifecycle of a penetration test.

This documentation provides comprehensive information about the system architecture and development guidelines.

> **Prefer a web browser?** Run `python scripts/generate_html_docs.py` (after
> `pip install -r requirements-dev.txt`) to convert every Markdown file in this repository,
> including this one, into standalone HTML pages under `docs/html/`. Open
> `docs/html/index.html` to browse all of it offline.

## Documentation Sections

### Demonstration & Presentation

- [**Demo Guide**](DEMO_GUIDE.md) - **Comprehensive A-to-Z demonstration guide** with expected outputs, dummy data walkthrough, and audience-specific tracks
- [Demo Playbook](DEMO_PLAYBOOK.md) - Detailed step-by-step playbook with architecture deep-dive (Steps A-Z, 90 minutes)
- [Demo Quick Reference](DEMO_QUICK_REFERENCE.md) - Condensed presenter card with timings and talking points
- [Handoff Deck](handoff_deck.md) - Architectural deep-dive slides for AI team handoff
- **Demo Prep Script**: Run `.\prepare_demo.ps1` from project root to auto-validate and seed the environment

### Architecture Documentation

- [System Overview](architecture/system_overview.md) - High-level architecture and component interaction
- [Module Dependencies](architecture/module_dependencies.md) - Module relationships and dependency graph
- [RAG Pipeline](architecture/rag_pipeline.md) - Retrieval-Augmented Generation workflow
- [Data Flow](architecture/data_flow.md) - Data ingestion and processing pipeline

### Module Reference

Active backend modules in `modules/`:

| Module | Description |
|--------|-------------|
| `ai_engine.py` | LLM orchestration, prompts, report generation, structured outputs |
| `rag_engine.py` | Qdrant-backed hybrid (dense+sparse) RAG retrieval, reranking, CRAG/HyDE |
| `inference_provider.py` | Pluggable backends: Ollama, vLLM, SGLang, llama.cpp, Atlas |
| `bridge.py` | Live feed aggregation (atomic writes) + optional CLIO dispatch |
| `clio_client.py` | CLIO API integration client |
| `compliance.py` | NIST/MITRE/CWE/CAPEC mapping engine |
| `config.py` | Central configuration manager (Pydantic Settings) |
| `cvss_calculator.py` | CVSS v3.1 & v4.0 scoring |
| `error_handling.py` | Error utilities & decorators |
| `file_monitor.py` | watchfiles-based directory monitoring |
| `kb_manager.py` | Knowledge Base document store (hybrid FTS5 + vector search) |
| `logger.py` | Structured logging infrastructure |
| `offline_ingestor.py` | ExploitDB offline integration |
| `parsers.py` | Nmap/Nessus/Burp/ZAP parsers |
| `schema.py` | DataFrame schema validation |
| `schemas.py` | Pydantic structured-output models |
| `session_manager.py` | Session persistence (anti-F5 logic) |
| `staging.py` | Secure temp-file staging for uploads |
| `embedding_cache.py` / `semantic_cache.py` | Caching layers for RAG performance |
| `utils.py` | Helper functions |

**Reserved / not active** (see `CLAUDE.md` § "Reserved / Not Yet Active"): `exploit_runner.py`,
`sim_war_room.py`, `integration_dispatcher.py`, `ghostwriter_client.py`, `vectr_client.py`,
`redeye_exporter.py`, `action_logger.py` — these currently live only in `_archive/modules/`.

Reporting subpackage in `modules/reporting/`:

| Module | Description |
|--------|-------------|
| `database.py` | SQLite operations, WAL mode, threading |
| `word_export.py` | DOCX generation |
| `pdf_export.py` | PDF generation (ReportLab) |
| `html_export.py` | HTML export (XSS-safe) |
| `dashboard.py` | Dashboard HTML generation |

### Contributing

- [CONTRIBUTING.md](../CONTRIBUTING.md) - Development setup, coding standards, and workflow

### Additional Resources

- [README.md](../README.md) - System manifest and deployment instructions
- [JUNIOR_ONBOARDING.md](JUNIOR_ONBOARDING.md) - **Start Here** if you are new to the codebase
- [Purpose.md](../Purpose.md) - Requirements and objectives
- [TODO.md](../TODO.md) - Development backlog (all tasks completed)
- [CLAUDE.md](../CLAUDE.md) - AI Assistant guide with complete codebase reference

## Quick Start

1. **Setup**: Follow [CONTRIBUTING.md](../CONTRIBUTING.md) for development environment setup
2. **Architecture**: Review [System Overview](architecture/system_overview.md) to understand the system
3. **Development**: Refer to coding standards in [CONTRIBUTING.md](../CONTRIBUTING.md)
4. **Testing**: Run `pytest tests/` to verify all 60+ test files (349 tests) pass

## Support

For questions or issues, refer to the project documentation or contact the development team.

---

*Last updated: 2026-06-02*
