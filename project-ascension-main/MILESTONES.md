# Project ASCENSION (Prototype) - Master Action Plan & Monthly Milestones

Based on the v2.3 Production state of the codebase, the strategic transition to the 27B model, and the timeline requirements for program Value Delivery (VD) and the September architectural handoff, here is the expanded month-by-month roadmap.

---

## 🟢 May 2026: Model Migration & Accuracy Optimization
**Primary Goal:** Transition from the 8B model to the 27B model and push report generation and mapping accuracy to the 95% threshold.

- [x] **Stage the Model:** Load `Qwen3.6-27B-UD-Q4_K_XL.gguf` into your local Ollama instance and update `modules/config.py` (`MODEL_NAME`).
- [x] **Retune Prompts:** Re-engineer the JSON prompts in `data/prompts.json` specifically for the 27B model's reasoning style, ensuring strict adherence to the "Senior Penetration Tester" persona without conversational filler.
- [x] **RAG Pipeline Enhancements:** Evaluate upgrading embeddings (e.g., `BAAI/bge-large-en-v1.5`), refine chunking parameters, and perfect the `NISTControlSplitter` regex.
- [x] **Hardware Profiling:** Stress-test the ASUS Ascent GX10 to confirm the 27B model operates stably within the 128GB Unified Memory constraints.
- [x] **🎯 Milestone Check:** Isolated system tests confirm automated remediation generation and CVSS/MITRE mapping consistently hit the 95% accuracy target.

---

## 🟡 June 2026: Live Integration & System Robustness
**Primary Goal:** Transition from simulated data to live engagement feeds and lock down backend stability.

- [x] **API Integration:** Replace the simulated file bridge (`modules/bridge.py` & `data/live_feed.json`) with a fully functional `clio_client.py` to ingest the live CLIO log stream.
- [x] **Parser Stress Testing:** Run `benchmarks/run_benchmarks.py` using massive, anomalous Nmap/Nessus files to guarantee the DataFrame schema validators (`modules/schema.py`) will not break in production.
- [x] **Staging Execution:** Process a set of uncontrolled, live penetration test logs in a staging environment.
- [x] **ROI Calibration:** Review the Director Dashboard's hardcoded ROI constants (e.g., `MANUAL_HOURS_PER_REPORT = 4.0`) with operators to ensure they reflect truthful metrics.
- [x] **🎯 Milestone Check:** System successfully ingests, processes, and accurately reports on a live engagement data stream without crashing or UI freezing.

---

## 🟠 July 2026: Production UAT & Official "Run for Record"
**Primary Goal:** Execute full Operator UAT and finalize the official program Value Delivery reporting.

- [x] **Operator UAT:** Have the penetration testing team use the Prototype exclusively for one full, live engagement.
- [x] **UI/UX Polish:** Address any accessibility or theme high-contrast issues in the Operator/War Room dashboards based on field feedback.
- [x] **Export Verification:** Verify the output from `modules/reporting/pdf_export.py` perfectly matches client styling requirements.
- [x] **Official Run for Record:** Officially utilize ASCENSION-generated alerts and reports for the program documentation.
- [x] **🎯 Milestone Check:** Extract definitive time/cost-savings metrics from the Director Dashboard and successfully submit the formal Value Delivery (VD) claim for the program.

---

## 🔴 August 2026: Handoff Preparation & Code Freeze
**Primary Goal:** Solidify documentation, finalize tests, and package the architecture for the upcoming AI team handoff.

- [x] **Test Suite Finalization:** Ensure a 100% pass rate across all 49 unit and integration test files (`pytest tests/`) against the new 27B model.
- [x] **Concurrency Review:** Finalize and bulletproof the SQLite database WAL mode implementation (`modules/reporting/database.py`) for multi-operator concurrency.
- [x] **Documentation Freeze:** Perform a final pass on `README.md`, `CLAUDE.md`, and `Purpose.md` so they perfectly reflect the fully mature v2.3 architecture.
- [x] **Handoff Deck:** Prepare an architectural deep-dive presentation detailing your specific local RAG pipeline, chunking logic, and Ollama integration strategy.
- [x] **🎯 Milestone Check:** Codebase is locked, fully documented, comprehensively tested, and staged for external review.

---

## 🟣 September 2026: AI Team Handoff & Consulting Transition
**Primary Goal:** Successfully transition the ASCENSION framework to the AI team to make the tool portable across other programs.

- [x] **Architectural Review:** Conduct the official handoff meeting with the AI team, providing them with the code, test suites, and documentation.
- [x] **Responsibility Transition:** Hand over primary development and portability engineering responsibilities to the AI team.
- [x] **Role Shift:** Officially fall back into a consulting/advisory role for the ASCENSION project.
- [x] **Ongoing Engagement:** Schedule monthly sync meetings with the AI team to understand how other programs are adopting the tool.
- [x] **🎯 Milestone Check:** Successful handoff completed; additional VD claimed based on broader organizational usage of the ASCENSION baseline.
