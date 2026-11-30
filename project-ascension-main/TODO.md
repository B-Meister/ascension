# Project ASCENSION - Development Backlog

**Status:** All tasks completed (v2.3 Production)

---

## Stream A: Frontend & UX

### 1. Implement Token Streaming for AI Responses [COMPLETED]
**Objective:** Eliminate the "frozen UI" state while the 27B model thinks.
**Implementation:** `modules/ai_engine.py:generate_report_stream()` yields generator objects from Ollama, consumed by `ui/tabs/analyst.py` using st.write_stream.

### 2. Session State Persistence (Anti-F5 Logic) [COMPLETED]
**Objective:** Prevent data loss if the browser refreshes.
**Implementation:** `modules/session_manager.py` handles JSON-based persistence of scan_data DataFrame and report_history to local files, with auto-reload on boot.

### 3. Customizable Prompt Library UI [COMPLETED]
**Objective:** Allow operators to change the "System Persona" without editing code.
**Implementation:** `ui/sidebar.py` includes "Prompt Engineering" expander. Prompts stored in `data/prompts.json` with presets like "Strict NIST Auditor" and "Red Team Storyteller".

---

## Stream B: Data Ingestion

### 4. Burp Suite XML Parser [COMPLETED]
**Objective:** Support web application security findings.
**Implementation:** `modules/parsers.py:parse_burp()` maps Burp's issueDetail to Details column. Output normalized to standard DataFrame schema.

### 5. ZAP (Zed Attack Proxy) JSON Parser [COMPLETED]
**Objective:** Support open-source web scanning tools.
**Implementation:** `modules/parsers.py:parse_zap()` handles OWASP ZAP JSON alert structure, mapping to ASCENSION schema with CVSS estimation.

---

## Stream C: Backend & Logic

### 6. Watchdog File Monitor (Real-time Bridge) [COMPLETED]
**Objective:** Replace the random simulation with real file monitoring.
**Implementation:** `modules/file_monitor.py` uses watchdog library to monitor `data/monitored/` directory. Triggers appropriate parser on file creation and updates `live_feed.json`.

### 7. Semantic RAG Chunking [COMPLETED]
**Objective:** Stop cutting NIST controls in half.
**Implementation:** `modules/ai_engine.py:NISTControlSplitter` class uses regex `^[A-Z]{2}-\d+` to split text on control boundaries, ensuring full control descriptions remain in single chunks.

### 8. PDF Export Engine [COMPLETED]
**Objective:** Professional, immutable deliverables.
**Implementation:** `modules/reporting/pdf_export.py:generate_pdf_doc()` uses ReportLab with title page, severity color-coding, and professional formatting matching DOCX output.

---

## Stream D: Analytics & QA

### 9. Timeline Analytics (Director Dashboard) [COMPLETED]
**Objective:** Visualizing the campaign over time.
**Implementation:** `ui/tabs/director.py` includes Plotly line charts showing cumulative findings over time with VECTR detection status color-coding.

### 10. Unit Test Suite (Sanity Check) [COMPLETED]
**Objective:** Prevent regression during the "Gold Master" freeze.
**Implementation:** `tests/` directory contains 60+ test files including `test_parsers.py`, `test_db.py`, and comprehensive coverage of all modules with mocked Ollama responses.

---

*All development tasks from the original backlog have been implemented and verified.*
*See CLAUDE.md for complete implementation details and code references.*
