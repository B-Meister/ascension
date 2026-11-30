# Project ASCENSION | Technical & Operational User Manual

Welcome to the comprehensive technical and operational user manual for **Project ASCENSION** (Version 2.4). This guide outlines the system architecture, installation steps, interface capabilities, underlying AI engines, data parsing structures, analytics models, reporting modules, and testing suites. 

> **Active vs. Archived Features:** This manual was originally written against an earlier,
> larger module set. Several sections below (notably §7.1 "The Exploit Runner" and the
> Integration Dispatcher / Ghostwriter / VECTR / RedEye / Action Logger sections) describe
> functionality whose implementation currently lives only in `_archive/modules/` and is **not
> wired into the active application** — see `Purpose.md` § Implementation Notes for why live
> exploitation automation is intentionally excluded. Those sections are kept as accurate
> reference material for the archived code, now clearly marked **(ARCHIVED — not active in this
> build)**, rather than instructions for features you can click on today.

---

## 1. System Concept & Architecture

Project ASCENSION is a local, AI-driven penetration testing report automation platform designed for high-security, air-gapped environments. Fulfilling the requirement for a local security chatbot, ASCENSION ingests scan files, enriches vulnerabilities, maps compliance controls, calculates CVSS scores, tracks time-savings ROI, and logs operational timelines.

### Architecture Topology

The application is structured as a modular Streamlit system running on local workstation hardware (referenced to the ASUS Ascent GX10 with 128GB Unified Memory for high-capacity local inference).

```mermaid
graph TD
    A[External Scan Files<br/>Nmap, Nessus, Burp, ZAP] --> B(Data Ingestion Layer<br/>parsers.py, file_monitor.py)
    B --> C[(Storage & Caching<br/>pentest.db, session)]
    C <--> D[(RAG System<br/>Qdrant, NIST PDF)]
    C --> E{Core AI Engine<br/>Ollama (pluggable backend)}
    E --> F[Presentation & Export<br/>Streamlit UI, Word, PDF]
    classDef primary fill:#1f2937,stroke:#3b82f6,stroke-width:2px,color:#fff;
    classDef storage fill:#374151,stroke:#10b981,stroke-width:2px,color:#fff;
    class A,B,E,F primary;
    class C,D storage;
```

### Critical Operational Constraints

To maintain compliance and deployment integrity, the system enforces the following constraints:
1. **Air-Gapped Deployment:** Local execution only. No third-party or cloud API calls are allowed.
2. **Local Inference:** AI generation is handled strictly through a local Ollama instance running the `qwen3.6-27b` model.
3. **Professional Security Tone:** Zero emojis are used across any generated report or system output.
4. **Thread-Safe Data Operations:** All persistent storage accesses must be thread-safe, utilizing SQLite WAL (Write-Ahead Logging) mode and retry decorators to prevent database locking during concurrent reads and writes.

---

## 2. Installation & Deployment Guide

This section explains the steps required to deploy Project ASCENSION on a target local workstation.

### Prerequisites

Ensure the following system resources and packages are available:
*   **Operating System:** Windows, macOS, or Linux (air-gapped target)
*   **Python:** Version 3.10 or higher
*   **Ollama:** Installed and configured locally
*   **Hardware Reference:** ASUS Ascent GX10 or any workstation with sufficient unified memory / GPU VRAM to run a 27B parameter MoE model.

### Step 1: Model Retrieval
Before launching the application, download the required local LLM. Open a terminal and execute:
```bash
ollama pull qwen3.6-27b
```

### Step 2: Environment Configuration
Copy the `.env.example` file to `.env` in the root directory:
```bash
cp .env.example .env
```
Ensure the base paths and model variables point to your local installation directory:
```env
BASE_DIR="C:/Users/Madden/Desktop/Development/20250506/Prototype"
DB_PATH="data/pentest.db"
VECTOR_DB_PATH="data/qdrant_db"
LIVE_FEED_PATH="data/live_feed.json"
MONITORED_DIR="data/monitored"
MODEL_NAME="qwen3.6-27b"
```

### Step 3: Package Installation
Create a Python virtual environment, activate it, and install the required library dependencies:
```bash
python -m venv venv
# Windows PowerShell activation:
.\venv\Scripts\Activate.ps1
# Unix activation:
source venv/bin/activate

pip install -r requirements.txt
```

### Step 4: Booting ASCENSION
You can start the application using the boot shell script or run the Streamlit entrypoint directly.

**Using the Boot Script (Mac/Linux):**
```bash
chmod +x boot_ascension.sh
./boot_ascension.sh
```

**Direct Streamlit Run:**
```bash
streamlit run main.py
```

### Boot Sequence Deep-Dive

The boot scripts automate the full ASCENSION startup sequence across three platforms. Each script performs the same 8-phase initialization with platform-specific tooling.

#### Boot Phases

```mermaid
flowchart TD
    P1[Phase 1: Python Check] --> P2[Phase 2: Ollama Check]
    P2 --> P3[Phase 3: Ollama Service Health<br/>HTTP ping localhost:11434]
    P3 --> P4[Phase 4: Model Verification<br/>Auto-pull if missing]
    P4 --> P5[Phase 5: Virtual Environment<br/>Create/activate venv, pip install]
    P5 --> P6[Phase 6: Data Directory Init<br/>Create data/ if absent]
    P6 --> P7[Phase 7: Bridge Background Launch<br/>Background process]
    P7 --> P8[Phase 8: Streamlit Launch<br/>--server.headless true]
    classDef boot fill:#111827,stroke:#8b5cf6,stroke-width:2px,color:#fff;
    class P1,P2,P3,P4,P5,P6,P7,P8 boot;
```

**Phase Details:**

1.  **Python Check:** Verifies Python 3.10+ is available on the system PATH.
2.  **Ollama Check:** Verifies the Ollama CLI binary is installed and accessible.
3.  **Ollama Service Health:** Sends an HTTP request to `http://localhost:11434/api/tags` to confirm the Ollama inference server is running and responsive. Timeout: 2 seconds.
4.  **Model Verification:** Runs `ollama list` and scans the output for `qwen3.6-27b`. If the model is not found, the script automatically executes `ollama pull qwen3.6-27b`. This is the only phase that requires network connectivity (initial pull only).
5.  **Virtual Environment:** Checks if a `venv/` directory exists. If not, creates one via `python -m venv venv`, activates it, and installs all dependencies from `requirements.txt`.
6.  **Data Directory Init:** Creates the `data/` directory if it does not exist, ensuring the database and feed files have a write target.
7.  **Bridge Background Launch:** Starts the Bridge module (`python -m modules.bridge`) as a background process, redirecting stdout to `bridge.log` and stderr to `bridge_err.log`.
8.  **Streamlit Launch:** Starts the main application via `streamlit run main.py --server.headless true`, exposing the UI at `http://localhost:8501`.

#### Platform Script Comparison

| Feature | `boot_ascension.ps1` | `boot_ascension.sh` | `boot_ascension.bat` |
| :--- | :--- | :--- | :--- |
| Shell | PowerShell 5.1+ | Bash | Windows CMD |
| HTTP Health Check | `Invoke-RestMethod` | `curl` | `curl` |
| Command Check | `Get-Command` | `command -v` | `where` |
| Venv Activation | `.\\venv\\Scripts\\Activate.ps1` | `source venv/bin/activate` | `venv\\Scripts\\activate.bat` |
| Background Process | `Start-Process -NoNewWindow` | `&` (backgrounding) | `start /B` |
| Error Output | Colored `Write-Host` | ANSI color codes | `echo` |
| Lines of Code | 69 | ~65 | ~55 |

#### Error Handling

Each phase includes failure detection with descriptive error messages. If a critical phase fails (Phases 1-3), the script exits immediately with a non-zero exit code and a diagnostic message. Non-critical failures (Phase 4 model pull on air-gapped systems) produce warnings but allow the operator to proceed.

---

Upon successful execution, the Streamlit server launches, exposing the application interface at `http://localhost:8501`.

---

## 3. Interface & Workflow

ASCENSION consolidates the penetration testing lifecycle into three primary workspace views (tabs) managed via a unified Streamlit UI.

### Sidebar Configurations

The left sidebar serves as the system control plane:
*   **Engagement Context:** Define the **Program Name** and **Contract ID**. These strings acts as primary grouping keys for database storage and Director metrics.
*   **AI Inference Settings:** Modify the model temperature (`ai_temp`) and select the inference model.
*   **RAG Knowledge Base Ingestion:** Drag and drop policy documents (NIST 800-53 PDFs, DOCX, plain text guidelines) to embed and store them in Qdrant via `rag_engine.py`.
*   **System Reset Controls:** A "Reset Knowledge Base" button wipes the Qdrant vector store when transition between separate client engagements is necessary to maintain strict data isolation.

### Tab 1: Live Ops Dashboard (Swarm Mode)

The **Live Ops Dashboard** serves as the customer-facing real-time visibility window.

```
┌────────────────────────────────────────────────────────┐
│ [LIVE OPS] Program: Echo Shield                        │
├────────────────────────────────────────────────────────┤
│ Ingestion Panel:                      Live Logs Feed:   │
│ ┌─────────────────────────┐           ┌──────────────┐ │
│ │  Drag & Drop Scan Files │           │ 14:02:11 SMB │ │
│ └─────────────────────────┘           │ 14:02:15 AV  │ │
│                                       └──────────────┘ │
│ Ingested Findings:                                     │
│ [ ] CVE-2021-44228 | Apache Log4j     [CRITICAL]       │
│ [ ] MS17-010       | EternalBlue      [CRITICAL]       │
│                                                        │
│ [ Engage Swarm ] [ Simulate Events ]                   │
└────────────────────────────────────────────────────────┘
```

#### Core Components:
1.  **Vulnerability Ingestion:** Upload scan data XML/JSON files manually, or rely on background directory monitoring.
2.  **Live Log Feed:** Displays play-by-play penetration testing activities read from `data/live_feed.json` (such as compromise alerts, active actions on objectives).
3.  **Swarm Batch Ingestion:** Select one or multiple high-severity findings and select **Engage Swarm**. The system parallelizes the configured LLM operations to generate, enrich, and save vulnerability reports in batch.
4.  **Live Feed Updates:** `modules/bridge.py` aggregates real engagement events into `data/live_feed.json` via an atomic file-swap pattern, with optional dispatch to a configured CLIO endpoint (`Config.CLIO_ENABLED`). The synthetic/demo event generator (`sim_war_room.py`) used in earlier versions is archived and not exposed in the active UI.

### Tab 2: Analyst Workbench (Refine & Interrogate)

The **Analyst Workbench** is the security reporter's editing room. 

*   **Vulnerability Selector:** A dropdown menu lists all parsed and validated scan findings. Selecting a finding loads its host, port, protocol, and details.
*   **Interactive Chat Panel:** An interactive chatbot panel populated with a "Senior Penetration Tester" persona. Ask the model to refine reports, clarify evidence, or alter technical findings.
*   **Streamed Generation:** Report generations stream chunk-by-chunk to avoid UI lockups and provide immediate readability.
*   **Compliance & CVSS Inspector:** A specialized fold-out menu showing the raw CVSS vectors (v3.1 and v4.0) alongside estimated or calculated scores.
*   **RAG Document Search:** Interrogate the loaded policy database (Qdrant) directly. Enter questions (e.g., "What are the rules for AC-2 account management?") to retrieve the top-K chunks with reranking scores without invoking LLM tokens.

### Tab 3: Director Dashboard (ROI & Trends)

The **Director Dashboard** presents executive-level metrics and financial summaries of the penetration testing operation.

*   **Executive Header:** Displays the currently selected program metrics.
*   **Program Savings Cards:**
    *   **Total Hours Returned:** Cumulative difference between manual baseline reporting times and actual AI processing speed.
    *   **Financial Return (ROI):** Calculated directly as `Hours Saved * Hourly Rate ($200/hour)`.
    *   **Efficiency Gain (%):** The percentage of manual overhead eliminated from the reporting lifecycle.
*   **Operations Ledger:** A table showing all completed reports stored in SQLite with full search, sorting, and export capabilities.
*   **Visualizations:** Plotly line charts displaying findings ingested and cumulative hours saved plotted over the operational timeline.

#### Interactive Theme Engine
To accommodate different stakeholders, the UI supports three visual CSS styles:
1.  **Operator (High Contrast Dark):** Dark mode theme with neon green accents, optimal for command centers.
2.  **Director (Clean Light):** Balanced light mode theme with corporate blue accents, optimal for executive briefings.
3.  **War Room (High-Alert Red):** Dark theme with alert-red highlights and glowing borders, designed for incident response.


### Tab 4: RE Lab (Reverse Engineering Workbench)

The RE Lab tab provides an integrated reverse engineering workbench for static binary analysis, indicator-of-compromise extraction, detection rule generation, and file hashing. Implemented in `re_lab.py`, the interface is organized into four sub-tabs — **Binary Analysis**, **IOC Extraction**, **YARA Generator**, and **Quick Hash** — that form a sequential analysis pipeline. An analyst can ingest a suspicious binary, characterize its structure and behavior, extract network and host indicators, generate detection signatures, and produce verification hashes, all without leaving the platform.

```mermaid
flowchart LR
    A[Upload Sample<br/>≤100 MB] --> B(Binary Analysis<br/>Analyzer)
    A --> C(IOC Extraction<br/>Extractor)
    B --> D[(Analysis Results<br/>hashes, entropy, strings,<br/>suspicious patterns, PE info)]
    D --> E(YARA Generator<br/>Rule Authoring)
    D --> F(Quick Hash<br/>MD5/SHA1/SHA256)
    C --> G[Defanged IOCs<br/>STIX 2.1 JSON]
    classDef relab fill:#1e1b4b,stroke:#a855f7,stroke-width:2px,color:#fff;
    class A,B,C,D,E,F,G relab;
```

---

#### 3.5.1 Binary Analysis

The Binary Analysis sub-tab drives the `BinaryAnalyzer` class (defined in `binary_analyzer.py`). The analyst supplies either a file path or raw bytes to the constructor (`__init__(file_path, data)`), and the `_load_file()` method enforces a hard size ceiling of **100 MB** (`MAX_BINARY_ANALYSIS_SIZE`). Calling `analyze()` returns a dictionary containing eight result keys: `file_path`, `file_size`, `hashes`, `entropy`, `entropy_verdict`, `strings`, `suspicious_patterns`, `file_type`, and `pe_info`.

**Hashing.** The `calculate_hashes()` method computes MD5, SHA-1, and SHA-256 digests of the loaded binary.

**Entropy.** Shannon entropy is calculated by `calculate_entropy(data)` on a 0.0–8.0 scale. The `_entropy_verdict()` method maps the numeric value to a human-readable assessment:

| Entropy Range | Verdict |
|---|---|
| ≥ 7.5 | Very High — Likely encrypted or compressed |
| ≥ 7.0 | High — Possibly packed or encrypted |
| ≥ 6.0 | Normal — Typical executable |
| ≥ 4.0 | Low — Contains significant readable data |
| < 4.0 | Very Low — Mostly text or empty space |

**String Extraction.** The `extract_strings()` method (default `min_length=4`, `max_strings=1000`) recovers both ASCII strings (matched via the regex `[\x20-\x7e]{4,}`) and Unicode strings decoded as UTF-16LE. Each result is a dictionary with `offset`, `value`, `type`, and `length` fields, sorted by offset.

**Suspicious Pattern Detection.** The `detect_suspicious_patterns()` method scans for byte-level and string-level indicators across eight categories. Each category is assigned a severity by `_category_severity()`:

| Category | Severity | Pattern Count | Representative Patterns |
|---|---|---|---|
| `anti_debug` | High | 4 | `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`, `OutputDebugString` |
| `process_injection` | High | 5 | `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `NtCreateThreadEx`, `QueueUserAPC` |
| `evasion` | High | 4 | `VirtualProtect`, `Sleep`, `GetTickCount`, `QueryPerformanceCounter` |
| `persistence` | Medium | 5 | `RegSetValueEx`, `CreateService`, `schtasks`, `\\Run\\`, `\\RunOnce\\` |
| `crypto` | Medium | 4 | `CryptAcquireContext`, `CryptEncrypt`, `CryptDecrypt`, `BCryptEncrypt` |
| `network` | Low | 5 | `WSAStartup`, `InternetOpen`, `HttpSendRequest`, `URLDownloadToFile`, `WinHttpOpen` |
| `shellcode` | Low | 11 | NOP sleds, syscall stubs, PEB access sequences |
| `payload_markers` | Low | 10 | `meterpreter`, `beacon_`, `IEX`, `Invoke-Expression`, and others |

**File Type Detection.** The `detect_file_type()` method identifies binaries by comparing leading bytes against nine magic-byte signatures:

| Magic Bytes | Identified Type |
|---|---|
| `MZ` | PE / Windows Executable |
| `\x7fELF` | ELF / Linux Executable |
| Mach-O 32-bit | macOS Mach-O (32-bit) |
| Mach-O 64-bit | macOS Mach-O (64-bit) |
| Mach-O Universal | macOS Universal Binary |
| `PK` | ZIP Archive |
| `\x1f\x8b` | GZIP Archive |
| `Rar!` | RAR Archive |
| `%PDF` | PDF Document |

**PE Header Parsing.** When `_is_pe()` returns true, `parse_pe_header()` extracts COFF header fields: machine type (`0x14c` = x86, `0x8664` = x64, `0xAA64` = ARM64), number of sections, UNIX timestamp, entry point address, image base, and architecture (32-bit or 64-bit, determined by the Optional Header magic value `0x20b` indicating PE32+).

The `get_summary()` method produces a human-readable text block summarizing all analysis results. Two convenience functions — `analyze_file(path)` and `calculate_file_hashes(path)` — wrap the class for single-call usage.

---

#### 3.5.2 IOC Extraction

The IOC Extraction sub-tab is powered by the `IOCExtractor` class (`ioc_extractor.py`). It accepts arbitrary text input and applies twelve compiled regular-expression patterns to identify indicators of compromise:

| IOC Category | Description / Format |
|---|---|
| `ipv4` | Dotted-quad IPv4 addresses |
| `ipv6` | Full and abbreviated IPv6 addresses |
| `url` | HTTP/HTTPS URLs |
| `domain` | Hostnames across 20+ TLDs |
| `email` | RFC-style email addresses |
| `md5` | 32-character hexadecimal hash |
| `sha1` | 40-character hexadecimal hash |
| `sha256` | 64-character hexadecimal hash |
| `registry_key` | Windows registry paths (`HKEY_*`, `HKLM`, `HKCU`, etc.) |
| `windows_path` | Windows file-system paths |
| `unix_path` | UNIX/Linux file-system paths |
| `bitcoin_address` | Bitcoin wallet addresses |
| `cve` | CVE identifiers (`CVE-YYYY-NNNNNNN`) |

The `extract_all()` method returns a dictionary keyed by category, automatically removing any categories with no matches. The `extract_ipv4(exclude_private=True)` method filters addresses matching `PRIVATE_IP_PATTERNS` (the `10.x`, `172.16-31.x`, `192.168.x`, `127.x`, `0.x`, and `255.x` ranges) to reduce false positives from internal network noise.

**Defanging.** The `defang_ioc()` method neutralizes indicators for safe sharing: IP addresses replace `.` with `[.]`, URLs replace `http` with `hxxp` and dots with `[.]`, and email addresses replace `@` with `[@]` and dots with `[.]`. The `ioc_type` parameter defaults to `'auto'`, which infers the type from the value. The `defang_all()` method applies defanging across an entire IOC result dictionary.

**STIX Export.** The `to_stix()` method converts extracted IOCs into STIX 2.1 indicator objects. Each indicator includes a generated UUID, a `pattern_type` of `'stix'`, and a structured pattern expression suitable for ingestion by threat intelligence platforms.

The `get_summary()` method displays the first five entries of each populated category. Convenience functions `extract_iocs(text)` and `extract_from_file(path)` provide streamlined single-call interfaces.

---

#### 3.5.3 YARA Generator

The YARA Generator sub-tab enables automated detection rule authoring through the `YARAGenerator` class (`yara_generator.py`). Rules are built from a `YARA_TEMPLATE` that includes `meta` fields (author set to `ASCENSION Auto-Generator`, description, date, sample hash), a `strings` section, and a `condition` block.

**String Categories.** The generator classifies candidate strings against five built-in categories defined in `YARA_STRING_CATEGORIES`:

| Category | Pattern Count | Purpose |
|---|---|---|
| `suspicious_apis` | 9 | Windows API calls indicative of malicious behavior |
| `anti_analysis` | 8 | Debugger and sandbox detection techniques |
| `persistence` | 8 | Registry, service, and scheduled-task persistence |
| `network` | 9 | Network communication and C2 indicators |
| `crypto_indicators` | 7 | Cryptographic API usage and constants |

**Rule Generation Modes.**

1. **From Strings** — `generate_from_strings(strings, rule_name, description, sample_hash, min_string_length=6, max_strings=20, condition_type='any')` builds a rule from a caller-supplied string list. The `condition_type` parameter controls matching logic (e.g., `any` or `all`).

2. **From Analysis** — `generate_from_analysis(analysis_results)` auto-populates rule content directly from a `BinaryAnalyzer` results dictionary. This mode uses a condition of `3 of them` to require at least three string matches for a hit.

3. **AI-Powered** — `generate_with_ai(analysis_results, additional_context)` delegates rule generation to the AI engine via `ai_engine.generate_exploit_script()`, supplying analysis results and optional context. On failure, the method falls back to standard `generate_from_analysis()`.

**String Filtering and Scoring.** The `_filter_strings()` method excludes common benign strings (e.g., `Microsoft`, `Windows`, `Copyright`, `Version`) and digit-only values. The `_select_best_strings(strings, max_count)` method ranks candidates by a composite score: base string length plus a bonus of 10 for API-like strings and 5 for path-like strings.

**Validation and Export.** The `validate_rule(rule)` method performs structural checks: the `rule` keyword must be present, `strings` and `condition` sections must exist, and braces must be balanced. Validated rules are persisted via `save_rules(file_path)`, which writes a `.yar` file. The convenience function `generate_rule_from_strings(strings, rule_name)` wraps the full workflow for quick one-off generation.

---

#### 3.5.4 Quick Hash

The Quick Hash sub-tab provides lightweight hashing for ad-hoc verification. The analyst can either upload a file or paste text directly. The sub-tab computes **MD5**, **SHA-1**, and **SHA-256** digests of the input and displays all three simultaneously. A one-click **VirusTotal lookup link** is generated from the SHA-256 hash, opening the VirusTotal file report page in the system browser for immediate reputation checking.

---

## 4. Deep Dive into AI Features & RAG Pipeline

ASCENSION implements local RAG (Retrieval-Augmented Generation) to ground the the configured LLM model in organizational security standards. RAG logic is centralized in `modules/rag_engine.py`.

### Retrieval-Augmented Generation Pipeline

```mermaid
flowchart LR
    A[Policy PDF/DOCX] --> B(Direct Loaders<br/>pypdf, docx)
    B --> C(NIST Control Splitter)
    C --> D[(Qdrant Store<br/>Dense Embeddings)]
    E[BAAI/bge-m3] --> D
    D --> F{Dense Search}
    F --> G[Reranker<br/>bge-reranker-v2-m3]
    G --> H[Context Prompt]
    H --> I[Ollama LLM]
    classDef rag fill:#115e59,stroke:#0ea5e9,stroke-width:2px,color:#fff;
    class A,B,C,D,E,F,G,H,I rag;
```

1.  **Ingestion & Parsing:** Uploaded policy documents are processed using direct loaders (pypdf, python-docx, lxml) — LangChain loader dependencies have been removed.
2.  **NIST Control Splitter (`NISTControlSplitter`):** A custom regex-driven text splitter in `rag_engine.py`. Unlike character-limit splitters that chop paragraphs arbitrarily, the `NISTControlSplitter` identifies NIST 800-53 control tags (e.g., `AC-2`, `SI-4 (2)`) and ensures that complete guidelines are grouped within single chunks. The default chunk size is **1000 characters** with an overlap of **200 characters**.
3.  **Embedding Generation:** Chunks are vectorized using the HuggingFace `BAAI/bge-m3` transformer model, producing dense 1024-dimensional embeddings with 8192 token context and multilingual support. The model runs locally on CPU/GPU, ensuring zero data leakage.
4.  **Vector Store (Qdrant):** Embeddings are stored in `data/qdrant_db/` under the `pentest_docs` collection using Qdrant in embedded mode (Rust-based, in-process).
5.  **Reranking:** Top-K candidate chunks are reranked using `BAAI/bge-reranker-v2-m3` (8192 token limit) for improved relevance before injection into the LLM prompt.
6.  **Context Injection:** The reranked top-K compliance chunks (default **k=6**) are appended to the AI context prompt.
6.  **Prompt Libraries:** Custom prompts are managed within `data/prompts.json`. This allows team leaders to adjust model parameters and system personas globally without altering python files.

---

## 5. Parser Engine & Ingestion Layers

ASCENSION features a robust pluggable parsing layer (`modules/parsers.py`) designed to handle and normalize outputs from leading security scanning utilities.

### Ingested Formats and Detection Signatures

| Utility | Format | Detection Element | Normalization Output |
| :--- | :--- | :--- | :--- |
| **Nmap** | XML | Root node `<NmapRun>` | Extracts open ports, services, and NSE script vulnerability outputs. |
| **Nessus** | XML | Root node `<NessusClientData>` | Extracts vulnerability titles, CVE mappings, CVSS base vectors, and descriptions. |
| **Burp Suite** | XML | Root node `<issues>` | Extracts web application vulnerabilities, target URLs, affected parameters, and HTTP request/response proofs. |
| **OWASP ZAP** | JSON | Key `"site"` | Parses ZAP JSON scanner outputs into structured alert arrays mapping hosts and risk levels. |

### Normalized DataFrame Schema (`modules/schema.py`)

All parsers must return data matching the standardized `SCAN_DATA_SCHEMA` format. This guarantees that subsequent database writes and AI processes receive clean data.

```python
SCAN_DATA_SCHEMA = {
    "Host": str,        # Host IP address or domain name
    "Port": str,        # Target port and protocol (e.g., "443/tcp")
    "Service": str,     # Service banner name (e.g., "http", "smb")
    "Finding": str,     # Title of the security finding
    "Severity": str,    # Must map to: "Critical", "High", "Medium", "Low", "Info"
    "CVSS": str,        # CVSS v3.1 score or vector string
    "CVSS_v4": str,     # CVSS v4.0 score or vector string
    "Details": str      # Extended technical proof or observation details
}
```

### The File Monitor

`modules/file_monitor.py` implements a background directory monitor using the Rust-based
`watchfiles` library (`watchfiles.watch()`). It monitors the `data/monitored/` directory in a
dedicated background thread.

```mermaid
flowchart TD
    A[File Copied to data/monitored/] --> B(watchfiles Change Event)
    B --> C{Stabilization Delay<br/>Ensures write complete}
    C -- Valid --> D[Auto-Ingestion & Parsing<br/>Saves findings to Session]
    classDef watchdog fill:#9f1239,stroke:#f43f5e,stroke-width:2px,color:#fff;
    class A,B,C,D watchdog;
```

To prevent race conditions where the system attempts to parse a file before the operating system has finished copying it, the monitor implements a **file-write-lock check**: it waits for the file size to stabilize before initiating parsing.

---

## 6. Calculations & Analytics Models

To deliver bulletproof executive figures, ASCENSION relies on formal calculations and strict data bounds.

### CVSS Calculation Engine

If a scan file lacks CVSS scores or includes incomplete vectors, the engine (`modules/cvss_calculator.py`) calculates them dynamically.

*   **CVSS v3.1 Specification:** Supports full parsing of metric strings (e.g., `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`). It parses metric groups (Base, Temporal, Environmental) to compute the Base Score, Exploitability sub-score, and Impact sub-score.
*   **CVSS v4.0 Specification:** Fully implements the newer v4.0 metrics (Base, Supplemental, Environmental, Temporal) using vector equations to map the 31 metric attributes into high-fidelity threat severity ratings.
*   **Fallback Estimation:** If no vector is provided, the parser implements a fallback estimation mapping based on the scan severity level:
    *   *Critical:* 9.5 CVSS v3.1 / 9.0 CVSS v4.0
    *   *High:* 8.0 CVSS v3.1 / 7.5 CVSS v4.0
    *   *Medium:* 5.5 CVSS v3.1 / 5.0 CVSS v4.0
    *   *Low:* 2.5 CVSS v3.1 / 2.0 CVSS v4.0
    *   *Info:* 0.0 CVSS v3.1 / 0.0 CVSS v4.0

### ROI & Efficiency Metric Engine

The Director metrics rely on specific constants defined in `modules/config.py`:
*   **Hourly Operator Rate:** `$200.00 / hour`
*   **Manual Baseline Report Time:** `4.0 hours`
*   **AI Report Speed Baseline:** `0.08 hours` (5 minutes)

#### Savings Calculations:

$$\text{Time Saved Per Report} = \text{Manual Report Baseline} - \text{Actual AI Generation Time}$$

$$\text{Financial Savings (USD)} = \text{Time Saved} \times \text{Hourly Rate}$$

$$\text{Efficiency Gain (\%)} = \left( \frac{\text{Manual Baseline} - \text{AI Generation Time}}{\text{Manual Baseline}} \right) \times 100$$

To account for complex remediation development, the system integrates a **Severity-Weighted Savings Model** (`SEVERITY_HOURS`):
*   **Critical findings:** Saved hours default to **8.0 hours** of manual development and coordination time.
*   **High findings:** Saved hours default to **4.0 hours**.
*   **Medium findings:** Saved hours default to **2.0 hours**.
*   **Low findings:** Saved hours default to **1.0 hours**.
*   **Info findings:** Saved hours default to **0.5 hours**.

---

## 7. Exploit Engine, Live Logging & The Bridge

Project ASCENSION contains background operational frameworks to execute and monitor penetration testing activity. This section provides a deep technical walkthrough of the (archived) Exploit Runner auto-healing loop and the active Bridge live-feed architecture.

### 7.1 The Exploit Runner (`_archive/modules/exploit_runner.py`) — ARCHIVED, not active in this build

> This module is **not imported anywhere in the active application**. It is intentionally
> excluded from the shipped build — see `Purpose.md` § Implementation Notes for the
> security/liability/scope rationale. The description below is kept as accurate reference
> documentation for the archived code only; there is no "Live Fire" button in the current UI.

The `ExploitRunner` class manages AI-assisted exploit script execution with automatic error correction. It supports two distinct execution modes and persists all attempt history to a local SQLite database.

#### Execution Modes

| Mode | Behavior | Script Execution | Output Source | Use Case |
| :--- | :--- | :--- | :--- | :--- |
| **Simulation** | Deterministic pseudo-random outcome seeded from `hashlib.md5(host + vulnerability)` | None (no subprocess) | Synthetic text | Safe demonstrations, training, air-gapped environments |
| **Live Fire** | Real subprocess execution via interpreter dispatch | `.py` -> `python`, `.sh` -> `bash`, `.rb` -> `ruby` | Actual stdout/stderr | Authorized testing against live targets |

*   **Simulation Success Rate:** Configurable via `SIMULATION_SUCCESS_RATE` (default: 70%). The deterministic seed ensures identical inputs always produce the same outcome, enabling reproducible demonstrations.
*   **Live Fire Timeout:** Configurable via `EXPLOIT_TIMEOUT`. If a script exceeds this threshold, the process is terminated and the error is classified as `timeout`.

#### Auto-Healing Loop

The core innovation of the Exploit Runner is its AI-assisted auto-healing cycle, which attempts to automatically correct failing scripts up to three times (`max_heal_attempts=3`).

```mermaid
flowchart TD
    A([run_exploit]) --> B[execute_script<br/>Secure temp file, subprocess]
    B --> C{Success?}
    C -- Yes --> D[(Log to DB)]
    D --> E((Bridge: DETECTED))
    C -- No --> F[_classify_error<br/>6 error categories]
    F --> G[ai_engine.refine_exploit_script]
    G --> H[strip_markdown_code_blocks]
    H --> I[Re-execute refined script]
    I --> J{Success?}
    J -- Yes --> K((Bridge: Auto-Heal Success))
    J -- No --> L((Bridge: Auto-Heal Failed<br/>Max 3 attempts))
    classDef process fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#fff;
    classDef fail fill:#7f1d1d,stroke:#ef4444,stroke-width:2px,color:#fff;
    class A,B,D,E,G,H,I,K process;
    class F,L fail;
```

**Step-by-step flow:**

1.  **Script Preparation:** The script content is written to a secure temporary file with owner-only read/write permissions (`chmod 600` via `_secure_temp_file()`).
2.  **Execution:** A subprocess runs the script using the appropriate interpreter, bounded by `EXPLOIT_TIMEOUT`.
3.  **Error Classification:** On failure, `_classify_error(stderr)` categorizes the error into one of six types:

| Error Type | Detection Keywords | Typical Cause |
| :--- | :--- | :--- |
| `syntax` | `SyntaxError`, `IndentationError` | Malformed code structure |
| `import` | `ModuleNotFoundError`, `ImportError` | Missing Python packages |
| `network` | `ConnectionRefused`, `timeout`, `socket` | Target unreachable or firewalled |
| `timeout` | `exceeded` | Script exceeded `EXPLOIT_TIMEOUT` |
| `logic` | `TypeError`, `ValueError`, `KeyError` | Runtime logic errors |
| `unknown` | (fallback) | Unrecognized failure pattern |

4.  **AI Correction:** The original script, captured error output, and classified error type are passed to `ai_engine.refine_exploit_script()`. The AI generates a corrected version of the script.
5.  **Output Sanitization:** `_strip_markdown_code_blocks()` removes any Markdown fencing (` ```python ... ``` `) from the AI response to extract clean executable code.
6.  **Re-execution:** The corrected script is executed again. A `_internal_attempt` flag prevents infinite recursion.
7.  **Persistence:** Each attempt is logged to the `exploit_history` SQLite table via `_log_attempt()`.

#### Exploit History Database Schema

```sql
CREATE TABLE exploit_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    finding         TEXT,           -- Vulnerability name
    target_host     TEXT,           -- Target IP/hostname
    timestamp       TEXT,           -- ISO 8601 timestamp
    success         INTEGER,        -- 0 = failure, 1 = success
    output          TEXT,           -- Script stdout/stderr
    script_hash     TEXT,           -- SHA-256 of script content
    error_type      TEXT,           -- Classified error category
    attempt_number  INTEGER         -- 1, 2, or 3
);
```

#### Security Controls

*   **Secure Temp Files:** `_secure_temp_file()` creates temporary script files with `chmod 600` (owner read/write only), preventing other users from reading exploit code on shared systems.
*   **Secure Deletion:** `_secure_delete(path)` overwrites the file contents with null bytes before unlinking, ensuring script content is not recoverable from disk.
*   **Network Pre-Check:** `_check_host_reachable(host, port=80)` performs a socket connect test before live-fire execution to fail fast on unreachable targets.
*   **Pacing Delay:** `EXPLOIT_PACING_DELAY` introduces a configurable delay between execution attempts to avoid overwhelming target systems.

---

### 7.2 The Bridge Module (`bridge.py`)

The `Bridge` class acts as the real-time data conduit between ASCENSION's backend operations and the Live Ops Dashboard feed. It manages the `data/live_feed.json` file with thread-safe atomic writes and input sanitization.

#### Event Sanitization Pipeline

All event fields pass through `_sanitize_field()` before being written to the feed:

```mermaid
flowchart TD
    A[Raw Event Field] --> B[Strip Null Bytes & Control Chars]
    B --> C[Strip HTML/Script Tags]
    C --> D[Enforce Max Length]
    D --> E[Status Whitelist Validation]
    E --> F[Sanitized Event Field]
    classDef sanitize fill:#1e3a8a,stroke:#3b82f6,stroke-width:2px,color:#fff;
    class A,B,C,D,E,F sanitize;
```

**Configurable field length limits:**

| Field | Config Key | Purpose |
| :--- | :--- | :--- |
| Event Type | `BRIDGE_MAX_EVENT_TYPE_LEN` | Operation category name |
| Detail | `BRIDGE_MAX_DETAIL_LEN` | Human-readable description |
| Status | `BRIDGE_MAX_STATUS_LEN` | Event status code |
| Source | `BRIDGE_MAX_SOURCE_LEN` | Originating module |

#### Thread Safety & Atomic Writes

All file I/O operations are guarded by a `threading.Lock()`. The write pattern follows an atomic replacement strategy:

1.  Serialize the event list to JSON.
2.  Write to a temporary file (`live_feed.json.tmp`).
3.  Call `os.replace()` to atomically swap the temp file into place.

This guarantees that the frontend never reads a partially written or corrupted JSON file, even under concurrent access.

#### Single vs. Batch Event Logging

*   **`add_event(event, detail, status, source)`:** Logs a single event. Reads the current feed, prepends the new event (reverse chronological order), truncates to `LIVE_FEED_MAX_ENTRIES`, and performs an atomic write.
*   **`add_events_batch(events)`:** Logs multiple events in a single atomic operation. Uses list concatenation for `O(k+n)` performance (where `k` = new events, `n` = existing events), significantly faster than repeated single inserts at `O(k*n)`.

#### Dual Dispatch Architecture

The Bridge implements a two-tier dispatch model:

```mermaid
flowchart TD
    A[add_event / add_events_batch] --> B{Dispatch}
    B -- Primary --> C[(live_feed.json<br/>Local, always)]
    B -- Secondary --> D[(CLIO Client<br/>Remote, optional)]
    classDef dispatch fill:#0f766e,stroke:#14b8a6,stroke-width:2px,color:#fff;
    class A,B,C,D dispatch;
```

*   **Primary (Local):** Events are always persisted to `data/live_feed.json` for the Live Ops Dashboard.
*   **Secondary (CLIO):** If configured, events are forwarded to the CLIO real-time intelligence platform via `_init_clio()`. CLIO dispatch is non-blocking and failure-tolerant: a failure flag prevents repeated connection attempts after an initial failure.

#### Key API Methods

| Method | Description |
| :--- | :--- |
| `add_event()` | Log a single sanitized event with dual dispatch |
| `add_events_batch()` | Log multiple events in one atomic write |
| `read_feed()` | Return current feed contents (empty list on error) |
| `clear_feed()` | Atomic write of an empty list to reset the feed |

---

## 8. Exporting & Reporting Subpackage

Vulnerability reports must be exported to professional, client-ready formats. ASCENSION houses these modules under the `modules/reporting/` subdirectory.

### 1. Microsoft Word Export (`word_export.py`)
Uses the `python-docx` library to generate custom styled `.docx` reports.
*   **Design Typography:** Uses a clean sans-serif layout (Arial/Calibri), structured table borders, and standard heading hierarchies.
*   **Color Accents:** Employs severity-based highlight styles (Critical: Dark Red, High: Red, Medium: Orange, Low: Green, Info: Gray) for quick scanning.
*   **Content Sections:** Auto-generates sections including the Title Page, Executive Summary, Finding Descriptions, Compliance Matrices (NIST, MITRE), and remediation step-by-step instructions.

### 2. Immutable PDF Export (`pdf_export.py`)
Generates high-fidelity, client-ready `.pdf` files utilizing the `ReportLab` publishing engine.
*   **Layout Flow:** Uses dynamic Flowable elements (`SimpleDocTemplate`) with page numbers, document headers, page buffers, and tables.
*   **XSS Sanitization:** Integrates strict entity escaping to ensure no embedded HTML characters from raw scan logs break the PDF styling.

### 3. Sanitized HTML Export (`html_export.py` & `dashboard.py`)
Translates reports into web-ready HTML formats.
*   **XSS Protection:** The HTML template engine wraps all inputs with escaping filters.
*   **Pre-Built Dashboard Templates:** Located in the `templates/` folder, these support the generation of full static interactive dashboards:
    *   `pentest-cycle-dashboard.html`
    *   `director-dashboard.html`
    *   `warroom-dashboard.html`

---

## 9. Database Concurrency

Data persistence and resilience are critical when managing operational penetration testing records.

### SQLite WAL Mode Concurrency

The SQLite database (`data/pentest.db`) is managed via `modules/reporting/database.py`. To ensure the application remains thread-safe during simultaneous web requests and background `watchfiles`-based parsing events, the SQLite connections are configured with:
*   **Write-Ahead Logging (WAL):** Allows simultaneous readers and writers to operate without blocking.
*   **WAL Connection Setup:**
    ```python
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    ```
*   **Retry Decorator (`@retry_db_op`):** Wraps database write actions to catch any temporary `sqlite3.OperationalError` exceptions, automatically retrying the write transaction up to five times with brief exponential backoffs.

---

## 10. Integration Dispatcher & External Platforms

> **Active vs. archived in this section:** `CLIO_ENABLED` / `CLIOClient` (`modules/clio_client.py`)
> is active and used directly by `modules/bridge.py` today. The `IntegrationDispatcher` class
> itself, and the Ghostwriter/VECTR/RedEye/ActionLogger clients it would route to, currently live
> only in `_archive/modules/` and are **not imported anywhere in the active application** — see
> the "Reserved / Not Yet Active" note in `CLAUDE.md`. `Config` still defines their `*_ENABLED`
> flags (default `False`) for forward compatibility, but setting them to `True` today has no
> effect. The rest of §10 is kept as accurate reference documentation for the archived
> implementation, for whoever restores it to `modules/` in the future.

The Integration Dispatcher (`IntegrationDispatcher` in `integration_dispatcher.py`) serves as the central hub through which every outbound event in ASCENSION would reach external platforms. Rather than requiring individual modules to know about each integration, all dispatch logic is funneled through a single class that lazily initializes only the clients whose `Config` flags are enabled, protected by a `threading.RLock` for thread safety.

### 10.1 Architecture Overview

```
+-----------------------------------------------------------+
|                    ASCENSION  Core                         |
|  (Scan Engine · Report Generator · Dashboard · AI Agent)  |
+----+------------------+-------------------+---------------+
     |                  |                   |
     | dispatch_finding | dispatch_scan_event| dispatch_export_event
     v                  v                   v
+-----------------------------------------------------------+
|               IntegrationDispatcher                       |
|                (integration_dispatcher.py)                |
|                                                           |
|  _clients dict  ──►  lazy-loaded via _lazy_init()         |
|  _lock (RLock)        double-checked locking              |
|  Singleton: get_dispatcher()                              |
+---+--------+--------+--------+--------+------------------+
    |        |        |        |        |
    v        v        v        v        v
+------+ +------+ +------+ +------+ +----------+
| GW   | | VECTR| |RedEye| | CLIO | | Action   |
|Client| |Client| |Export | |Client| | Logger   |
+------+ +------+ +------+ +------+ +----------+
    |        |        |        |        |
    v        v        v        v        v
 Hasura   GraphQL   .redeye  REST    JSON file
 GraphQL  API       + ZIP    Stream  persistence
```

The three dispatch entry points and their routing targets are:

| Dispatch Method            | Ghostwriter | VECTR | RedEye | CLIO | ActionLogger |
|----------------------------|:-----------:|:-----:|:------:|:----:|:------------:|
| `dispatch_finding()`       | x           | x     |        |      | x            |
| `dispatch_scan_event()`    |             |       |        | x    |              |
| `dispatch_export_event()`  |             |       | x      |      | x            |

Each method returns a `List[DispatchResult]` dataclass containing `integration`, `success`, `message`, and optional `data` fields. Failed dispatches are caught per-integration so that one broken client never blocks delivery to the others.

### 10.2 Configuration Flags

All integrations are opt-in. The dispatcher reads the following `Config` attributes during `_lazy_init()`:

| Config Flag               | Type   | Controls                         | Client Loaded When True            |
|---------------------------|--------|----------------------------------|------------------------------------|
| `GHOSTWRITER_ENABLED`     | `bool` | Ghostwriter finding sync         | `GhostwriterClient`               |
| `VECTR_ENABLED`           | `bool` | VECTR outcome tracking           | `VECTRClient`                      |
| `REDEYE_ENABLED`          | `bool` | RedEye campaign export           | `RedEyeExporter`                   |
| `CLIO_ENABLED`            | `bool` | CLIO real-time event streaming   | `CLIOClient`                       |
| `ACTION_LOGGING_ENABLED`  | `bool` | Local action audit trail         | `ActionLogger`                     |

Additional per-client settings (URLs, API keys, project IDs, timeouts) are documented within each subsection below. The dispatcher imports client factory functions (`get_ghostwriter_client`, `get_vectr_client`, etc.) only when the corresponding flag is `True`, so disabled integrations incur zero import overhead.

### 10.3 Ghostwriter — Finding Sync & Report Trigger

**Source:** `ghostwriter_client.py`, class `GhostwriterClient`

Ghostwriter integration pushes findings into a Ghostwriter project via its Hasura-backed GraphQL API and can trigger server-side report generation.

**Authentication.** A `requests.Session` carries a `Bearer` token in the `Authorization` header, providing connection pooling across all requests.

**Retry logic.** `_execute_query()` retries up to 3 times with exponential backoff (1 s, 2 s, 4 s) on HTTP 5xx responses. HTTP 401/403 and GraphQL-level `Unauthorized`/`Forbidden` errors abort immediately without retry.

**Severity mapping.** `push_finding()` converts ASCENSION severity strings to Ghostwriter integer IDs before issuing an `InsertFinding` mutation:

| ASCENSION Severity | Ghostwriter ID |
|--------------------|:--------------:|
| Critical           | 1              |
| High               | 2              |
| Medium             | 3              |
| Low                | 4              |
| Info               | 5              |

**Key methods:**

| Method                       | Purpose                                      |
|------------------------------|----------------------------------------------|
| `push_finding()`             | `InsertFinding` mutation with full field set  |
| `push_findings_batch()`      | Iterates `push_finding()` over a list         |
| `get_project_findings()`     | `GetFindings` query by `projectId`            |
| `trigger_report_generation()`| `GenerateReport` mutation (docx/xlsx/pptx/json)|
| `health_check()`             | Introspection query (`__typename`)            |

**Tracked statistics:** `connected`, `total_synced`, `total_failed`, `last_success`, `last_error` — surfaced via `get_stats()`.

### 10.4 VECTR — Purple-Team Outcome Tracking

**Source:** `vectr_client.py`, class `VECTRClient`

VECTR integration records test-case outcomes for purple-team assessments, mapping each ASCENSION finding status to one of five VECTR outcome constants defined as class-level attributes:

```
OUTCOME_NOT_TESTED = "NOT_TESTED"
OUTCOME_DETECTED   = "DETECTED"
OUTCOME_BLOCKED    = "BLOCKED"
OUTCOME_BYPASSED   = "BYPASSED"
OUTCOME_ALERTED    = "ALERTED"
```

**Authentication.** Uses `X-API-Key` header via `requests.Session`.

**Status mapping.** `map_ascension_status_to_vectr()` converts ASCENSION statuses:

| ASCENSION Status | VECTR Outcome |
|------------------|:-------------:|
| Tested           | DETECTED      |
| Exploited        | BYPASSED      |
| Blocked          | BLOCKED       |
| Remediated       | BLOCKED       |

**Key methods:**

| Method                            | Purpose                                        |
|-----------------------------------|------------------------------------------------|
| `track_test_outcome()`            | `createTestCaseOutcome` mutation                |
| `track_finding_outcome()`         | Convenience wrapper — maps status, builds notes |
| `get_campaign_summary()`          | `GetCampaignSummary` query with outcome counts  |
| `health_check()`                  | Introspection query (`__typename`)              |

### 10.5 RedEye — Campaign Export & Distribution

**Source:** `redeye_exporter.py`, class `RedEyeExporter`

RedEye integration produces `.redeye` JSON files and optional ZIP distribution packages for blue-team campaign review. This is a local file exporter, not a network client.

**Campaign log structure** (`create_campaign_log()`):

```json
{
  "meta":        { "name", "exportedAt", "source": "ASCENSION", "version": "1.0" },
  "operators":   [ "ASCENSION_Auto" ],
  "servers":     [],
  "beacons":     [],
  "commands":    [ { "id", "timestamp", "operator", "command", "output", "status" } ],
  "annotations": [ { "commandId", "text", "user" } ]
}
```

**Status mapping** (`_map_status()`):

| ASCENSION Status | RedEye Status |
|------------------|:-------------:|
| DETECTED         | success       |
| ALERT            | alert         |
| BYPASSED         | success       |
| BLOCKED          | failed        |
| PENDING          | pending       |

**Filename sanitization.** `export_campaign()` strips unsafe characters from filenames with the regex pattern `[^a-zA-Z0-9_\-\.]`, replacing matches with underscores after extracting the basename via `os.path.basename()`.

**Distribution packages.** `export_for_distribution()` creates a ZIP archive containing `campaign.json`, `findings.json` (from a pandas DataFrame), and a `README.md`.

### 10.6 CLIO — Real-Time Event Streaming

**Source:** `clio_client.py`, class `CLIOClient`

CLIO (Central Logging and Intelligence Operations) provides real-time event streaming with batch buffering, a dead-letter queue for failed deliveries, and a background flush thread.

**Event lifecycle:**

1. `send_event()` validates that the event contains required fields (`timestamp`, `event`, `detail`, `status`), enriches it with `_clio_timestamp` and `_source`, then either sends immediately (`immediate=True`) or appends to the buffer.
2. The buffer (`deque(maxlen=CLIO_BUFFER_SIZE)`) auto-flushes when it reaches `batch_size` events.
3. A daemon thread (`_flush_worker()`) periodically flushes using `Event.wait(timeout=flush_interval)` for responsive shutdown — when `stop_flush` is set, the thread exits on the next iteration without waiting for the full interval.
4. Failed events are moved to a dead-letter queue (`deque(maxlen=CLIO_DLQ_SIZE)`).
5. `retry_dlq()` re-sends all DLQ events in a single batch.

**Authentication.** `Bearer` token via `requests.Session`.

**Health check.** Issues `GET /health` against the configured endpoint.

**Context manager.** `CLIOClient` implements `__enter__`/`__exit__`, calling `close()` on exit which signals the flush thread, performs a final buffer flush, and closes the HTTP session.

### 10.7 Action Logger — Local Audit Trail

**Source:** `action_logger.py`, class `ActionLogger`

The Action Logger maintains a local, JSON-persisted audit trail of all significant operations. It is accessed as a singleton via `get_action_logger()`.

**ActionType enum** — 24 values across 8 categories:

| Category      | Actions                                                            |
|---------------|--------------------------------------------------------------------|
| `scan`        | `uploaded`, `parsed`, `validated`                                  |
| `report`      | `generated`, `refined`, `exported`                                 |
| `ai`          | `query`, `rag_search`, `document_ingested`                         |
| `finding`     | `selected`, `tested`, `exploited`, `remediated`                    |
| `export`      | `word`, `pdf`, `html`, `dashboard`                                 |
| `session`     | `started`, `saved`, `loaded`                                       |
| `integration` | `ghostwriter.sync`, `vectr.track`, `redeye.export`, `clio.event`  |
| `system`      | `error`, `config_change`                                           |

**Storage.** An in-memory buffer of 100 entries provides fast reads; `_persist_log()` performs atomic writes via a `.tmp` file and `os.replace()`. The on-disk log is capped at `ACTION_LOG_MAX_ENTRIES`.

**Category filters.** Three `Config` flags suppress logging of high-volume categories when not needed:

| Config Flag                    | Suppresses Actions Starting With |
|--------------------------------|----------------------------------|
| `ACTION_LOG_INCLUDE_AI`        | `ai.*`                           |
| `ACTION_LOG_INCLUDE_EXPORTS`   | `export.*`                       |
| `ACTION_LOG_INCLUDE_SCANS`     | `scan.*`                         |

**Dispatch hooks.** `register_dispatch_hook(hook)` allows external modules to subscribe to action events. Hooks are invoked synchronously within `log_action()` inside the `_lock` context.

**Convenience methods:** `log_scan_upload()`, `log_report_generated()`, `log_export()`, `log_integration_event()`.

**Session summary.** `get_session_summary()` aggregates action counts by category (the portion of the action type string before the first `.`) for the current session ID.

### 10.8 Health Checks & Diagnostics

`IntegrationDispatcher.health_check_all()` iterates every loaded client and calls its `health_check()` method, returning a `Dict[str, bool]` keyed by integration name. Clients that lack a `health_check()` method default to `True`.

`get_integration_status()` calls `get_stats()` on each client, aggregating connection state, sync counts, error messages, and buffer depths into a single dictionary suitable for display on the ASCENSION dashboard.

`close_all()` performs graceful shutdown: it iterates clients, calls `close()` on each (flushing CLIO buffers, closing HTTP sessions), clears the `_clients` dict, and resets `_initialized` to `False`.

---

## 11. Session Manager & State Persistence

The `SessionManager` class in [session_manager.py](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/session_manager.py) handles serialization of Streamlit session state to disk using **JSON** (not Pickle). All persistence operations employ atomic writes, input validation, and corrupted-file recovery to guarantee session integrity across application restarts.

### 11.1 Core Constants and Supported Types

| Constant / Set             | Value / Contents                                                   | Source Reference     |
|----------------------------|--------------------------------------------------------------------|----------------------|
| `SESSION_VERSION`          | `"1.0"`                                                            | Line 36              |
| `STRING_KEYS`              | `program_name`, `contract_id`, `current_finding`, `current_sev`, `current_notes`, `current_report`, `theme` | Line 25 |
| `LIST_KEYS`                | `report_history`                                                   | Line 28              |
| `EXPECTED_SCAN_COLUMNS`    | `Finding`, `Severity`, `Host`                                      | Line 31              |
| `MAX_SESSION_FILE_SIZE`    | 10 MB (`Config`, line 175)                                         | `config.py`          |
| `MAX_SESSION_ITEM_SIZE`    | 5 MB (`Config`, line 176)                                          | `config.py`          |

**Serializable types:** `str`, `int`, `float`, `bool`, `None`, `list`, `dict`, and `pandas.DataFrame`. Lists and dicts undergo a trial `json.dumps()` call; non-serializable containers are silently skipped. DataFrames are stored as a dict with a `"__type__": "DataFrame"` marker and the row data produced by `DataFrame.to_dict(orient='records')`.

### 11.2 Atomic Write Pipeline — `save_session()`

The [save_session](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/session_manager.py#L63-L147) method writes session state through a crash-safe pipeline that prevents partial writes from corrupting the session file.

```mermaid
flowchart TD
    A[(st.session_state)] --> B[1. Filter Serializable & Check Sizes]
    B --> C[2. json.dump to Temp File<br/>session.json.PID.TID.tmp]
    C --> D[3. Platform-aware Locking<br/>fcntl.flock on POSIX]
    D --> E[4. Flush + fsync]
    E --> F[5. Atomic Rename<br/>os.replace]
    classDef session fill:#4c1d95,stroke:#8b5cf6,stroke-width:2px,color:#fff;
    class A,B,C,D,E,F session;
```

The combination of a unique temporary filename (PID + thread ID), fsync to flush kernel buffers, and `os.replace()` for atomic rename ensures that readers never observe a half-written session file.

### 11.3 Validation Pipeline — `load_session()`

The [load_session](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/session_manager.py#L149-L212) method applies a layered validation pipeline before restoring any value into `st.session_state`.

```mermaid
flowchart TD
    A[session_state.json on disk] --> B{File size guard<br/>MAX_SESSION_FILE_SIZE}
    B -- size > 10 MB --> C([REJECT])
    B -- valid --> D{json.load<br/>Structure check dict}
    D -- invalid JSON --> E([REJECT + backup .corrupted])
    D -- valid --> F{Version check<br/>__version__ field}
    F -- mismatch --> G([Log migration])
    F -- match --> H[Per-key _validate_and_restore]
    H --> I[STRING_KEYS: coerce to str]
    H --> J[LIST_KEYS: coerce to list]
    H --> K[ai_temp: clamp 0.0-1.0]
    H --> L[DataFrame: _validate_dataframe]
    classDef validate fill:#b45309,stroke:#f59e0b,stroke-width:2px,color:#fff;
    class A,B,C,D,E,F,G,H,I,J,K,L validate;
```

### 11.4 Corrupted Session Recovery

When `load_session()` encounters invalid JSON or a non-dict top-level structure, it calls [_backup_corrupted_session](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/session_manager.py#L299-L311), which renames the file with a `.corrupted` extension via `os.rename()`. This preserves the original data for debugging while allowing the application to start with a fresh session.

### 11.5 Utility Methods

- [get_session_info](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/session_manager.py#L329-L351) — Returns a dict with keys `exists` (bool), `path` (str), `size` (int, bytes), and `modified` (float, mtime). Wraps `os.stat()` with error handling.
- [clear_session](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/session_manager.py#L313-L327) — Deletes the session file via `os.remove()` with existence check and `OSError` handling. Returns `True` on success.

---

## 12. Compliance Engine & Framework Mapping

The `ComplianceEngine` class in [compliance.py](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/compliance.py) maps penetration-testing findings to industry compliance frameworks using both keyword scoring and semantic vector search. It loads four framework datasets from `data/compliance/`, validates each against a per-framework JSON schema, and provides two search modes with an embedding cache for performance.

### 12.1 Supported Frameworks and Schemas

| Framework       | Data File            | Internal List            | Schema (Required / Optional)                            |
|-----------------|----------------------|--------------------------|---------------------------------------------------------|
| NIST 800-53     | `nist_800_53.json`   | `self.nist_controls`     | **Required:** `id`, `title` — Optional: `keywords`, `description` |
| MITRE ATT&CK    | `mitre_attack.json`  | `self.mitre_techniques`  | **Required:** `id`, `name` — Optional: `description`, `tactic`    |
| CAPEC           | `capec.json`         | `self.capec_patterns`    | **Required:** `id`, `name` — Optional: `description`              |
| CWE             | `cwe.json`           | `self.cwe_weaknesses`    | **Required:** `id`, `name` — Optional: `description`              |

Schema constants are defined at module level as `NIST_SCHEMA`, `MITRE_SCHEMA`, `CAPEC_SCHEMA`, and `CWE_SCHEMA` (lines 13–16). The standalone function [validate_compliance_data](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/compliance.py#L19-L65) filters out records that fail required-field checks or contain empty-string values, logging each rejection.

### 12.2 Initialization and Data Loading

The [__init__](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/compliance.py#L72-L96) constructor accepts an optional `data_dir` (defaults to `Config.COMPLIANCE_DIR`) and a `precompute_embeddings` flag. It initializes four empty lists, a `cache_stats` dictionary, loads all JSON files via `load_data()`, and conditionally calls `_precompute_all_embeddings()`.

### 12.3 Search Mode 1 — Keyword Scoring (`get_relevant_controls`)

The [get_relevant_controls](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/compliance.py#L238-L338) method applies a weighted scoring algorithm to every record in all four frameworks. The inner `score_item()` function (line 261) evaluates each control against the lowercased query text.

**Keyword Scoring Table:**

| Match Type             | Points | Condition                                                                       |
|------------------------|--------|---------------------------------------------------------------------------------|
| ID match               | 10     | Control ID found as substring in query text                                     |
| Exact name match       | 10     | Control name equals query text exactly (case-insensitive)                       |
| Containment (query→name) | 5    | Query text appears within control name (query length > 2 chars)                |
| Containment (name→query) | 5    | Control name appears within query text                                          |
| Word match             | 2      | A query word (length > 3) matches a control-name word exactly                  |
| Substring match        | 1      | A query word (length > 3) is a substring of a control-name word               |

All controls with a score greater than zero are collected, sorted in descending order, and the **top 5** per framework are returned. NIST controls use `title` as the name key; the other three frameworks use `name`.

**Return format:**

```python
{
    "nist":  [<top 5 NIST dicts>],
    "mitre": [<top 5 MITRE dicts>],
    "capec": [<top 5 CAPEC dicts>],
    "cwe":   [<top 5 CWE dicts>]
}
```

### 12.4 Search Mode 2 — Semantic Vector Search (`get_semantic_controls`)

The [get_semantic_controls](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/compliance.py#L340-L458) method uses vector embeddings to find conceptually similar controls even without keyword overlap. If no `embedding_func` is provided, it **falls back** to `get_relevant_controls()` (line 356).

The embedding function must expose two methods: `embed_query(text)` for single queries and `embed_documents(texts)` for batch embedding of compliance record text. Cosine similarity (implemented inline, line 359) ranks all candidates per framework.

### 12.5 Embedding Cache and Version Validation

The engine maintains a persistent embedding cache to avoid recomputing vectors on every query.

```mermaid
flowchart TD
    A[data/compliance/<br/>nist_800_53.json, mitre_attack.json<br/>capec.json, cwe.json] --> B[_get_data_version<br/>Reads 4 files in binary mode<br/>Returns hex digest string]
    B --> C[(Cache at:<br/>compliance_embeddings.json<br/>cache_version.txt)]
    C --> D{On query:<br/>Version match?}
    D -- YES --> E[load cached embeddings<br/>hits++]
    D -- NO --> F[recompute embedding<br/>misses++ and update cache]
    classDef cache fill:#3f6212,stroke:#84cc16,stroke-width:2px,color:#fff;
    class A,B,C,D,E,F cache;
```

**Cache lifecycle:**

- [_get_data_version](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/compliance.py#L141-L154) computes a SHA-256 digest across all four data files (read in binary mode). Any edit to a compliance JSON file changes the hash, automatically invalidating the cache.
- [_precompute_all_embeddings](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/compliance.py#L156-L236) performs a one-time batch computation of embeddings for every record across all frameworks. Progress is logged every 50 items. The resulting vectors are written to `compliance_embeddings.json` and the version digest is written to `cache_version.txt`.
- [get_cache_stats](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/compliance.py#L516-L533) returns a dictionary with `hits`, `misses`, `total_queries`, `hit_rate_percent`, `precomputed` (bool), and `cache_version`.
- [reset_cache_stats](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/compliance.py#L535-L542) zeroes the `hits` and `misses` counters without affecting cached embeddings.

### 12.6 LLM Prompt Formatting (`format_compliance_context`)

The [format_compliance_context](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/compliance.py#L460-L492) method transforms the search results dictionary into a formatted string suitable for injection into an LLM prompt. Output is grouped by framework with headers:

```
SUGGESTED NIST 800-53 CONTROLS:
- AC-3: Access Enforcement

SUGGESTED MITRE ATT&CK TECHNIQUES:
- T1190: Exploit Public-Facing Application

SUGGESTED CAPEC PATTERNS:
- CAPEC-66: SQL Injection

SUGGESTED CWE WEAKNESSES:
- CWE-89: Improper Neutralization of Special Elements used in an SQL Command
```

### 12.7 Code Validation (`validate_code`)

The [validate_code](file:///c:/Users/Madden/Desktop/Development/20250506/Prototype/modules/compliance.py#L494-L514) method verifies that a given framework ID exists in the loaded dataset. The `code` argument is uppercased and stripped before comparison. Supported `framework` values are `'nist'`, `'mitre'`, `'capec'`, and `'cwe'`. Returns `False` for unrecognized framework identifiers.

---

## 13. Remediation Times Database

ASCENSION ships with a curated vulnerability remediation knowledge base at `data/remediation_times.json` (version 1.0.0). This database catalogs **62 vulnerability types** with estimated remediation times, required skill levels, and detailed remediation action descriptions. The Director Dashboard consumes this data to calculate ROI projections and resource allocation estimates.

### Database Schema

Each entry in the `vulnerabilities` object follows this structure:

```json
{
  "Vulnerability Name": {
    "time": "4 hours",
    "skill": "Senior Developer",
    "details": "Detailed remediation action description..."
  }
}
```

### Remediation Times by Category

#### Quick Fixes (0.5 - 1 hour)

| Vulnerability | Time | Required Skill |
| :--- | :--- | :--- |
| Directory Listing Enabled | 0.5 hours | SysAdmin |
| Backup Files Exposed | 0.5 hours | SysAdmin |
| Default Credentials | 0.5 hours | SysAdmin |
| Security Misconfiguration | 1 hour | SysAdmin |
| XML External Entity (XXE) | 1 hour | Developer |
| Weak Password | 1 hour | SysAdmin |
| Clickjacking | 1 hour | Frontend Developer |
| Information Disclosure | 1 hour | Developer |
| EternalBlue (MS17-010) | 1 hour | SysAdmin |
| ShellShock | 1 hour | SysAdmin |
| BlueKeep | 1 hour | SysAdmin |
| Missing HTTP Security Headers | 1 hour | Developer |
| Weak SSL/TLS Configuration | 1 hour | SysAdmin |
| Subdomain Takeover | 1 hour | DevOps Engineer |
| CORS Misconfiguration | 1 hour | Developer |
| Certificate Issues | 1 hour | SysAdmin |
| Source Code Disclosure | 1 hour | Developer |
| Improper Error Handling | 1 hour | Developer |

#### Short Remediation (2 hours)

| Vulnerability | Time | Required Skill |
| :--- | :--- | :--- |
| Cross-site Scripting (XSS) | 2 hours | Developer |
| Path Traversal | 2 hours | Developer |
| Vulnerable Components | 2 hours | DevOps Engineer |
| Open Redirect | 2 hours | Developer |
| Cross-Site Request Forgery (CSRF) | 2 hours | Developer |
| SSL/TLS Vulnerabilities | 2 hours | Security Engineer |
| SMB Vulnerabilities | 2 hours | SysAdmin |
| Heartbleed | 2 hours | SysAdmin |
| Insufficient Logging | 2 hours | Developer |
| Format String Vulnerability | 2 hours | Senior Developer |
| Reflected XSS | 2 hours | Frontend Developer |
| Hardcoded Secrets | 2 hours | Developer |
| Mass Assignment | 2 hours | Developer |
| Host Header Injection | 2 hours | Developer |
| SMTP Injection | 2 hours | Developer |
| Insecure File Paths | 2 hours | Developer |

#### Medium Remediation (3 - 4 hours)

| Vulnerability | Time | Required Skill |
| :--- | :--- | :--- |
| Cryptographic Failures | 3 hours | Senior Developer |
| Session Fixation | 3 hours | Developer |
| LDAP Injection | 3 hours | Senior Developer |
| Integer Overflow | 3 hours | Senior Developer |
| JWT Weakness | 3 hours | Security Engineer |
| XPath Injection | 3 hours | Senior Developer |
| Template Injection (SSTI) | 3 hours | Senior Developer |
| DOM-based XSS | 3 hours | Frontend Developer |
| Stored XSS | 3 hours | Developer |
| Security Logging Failures | 3 hours | DevOps Engineer |
| SQL Injection | 4 hours | Senior Developer |
| Command Injection | 4 hours | Senior Developer |
| Log4Shell (CVE-2021-44228) | 4 hours | DevOps Engineer |
| Denial of Service (DoS) | 4 hours | Security Engineer |
| Memory Leak | 4 hours | Senior Developer |
| Unencrypted Sensitive Data | 4 hours | Security Engineer |
| IDOR | 4 hours | Developer |
| Prototype Pollution | 4 hours | Senior Developer |
| Software/Data Integrity Failures | 4 hours | DevOps Engineer |

#### Long Remediation (5 - 8 hours)

| Vulnerability | Time | Required Skill |
| :--- | :--- | :--- |
| Server-Side Request Forgery (SSRF) | 5 hours | Senior Developer |
| Insecure Deserialization | 6 hours | Senior Security Engineer |
| Privilege Escalation | 6 hours | Security Engineer |
| Identification/Auth Failures | 6 hours | System Architect |
| Remote Code Execution (RCE) | 8 hours | Senior Security Engineer |
| Broken Access Control | 8 hours | System Architect |
| Authentication Bypass | 8 hours | Senior Security Engineer |
| Race Condition | 8 hours | Senior Developer |
| Use After Free | 8 hours | Senior Security Engineer |

#### Complex Remediation (16 hours)

| Vulnerability | Time | Required Skill |
| :--- | :--- | :--- |
| Buffer Overflow | 16 hours | Senior Security Engineer |
| Missing Multi-Factor Authentication | 16 hours | System Architect |

### Required Skill Levels

The database references nine distinct skill levels, reflecting the organizational expertise required for each remediation:

| Skill Level | Typical Responsibilities |
| :--- | :--- |
| SysAdmin | Infrastructure patches, configuration hardening, service management |
| Developer | Application-level code fixes, input validation, output encoding |
| Frontend Developer | Client-side security (CSP, XSS prevention, clickjacking) |
| Senior Developer | Complex code refactoring, architectural fixes, injection prevention |
| DevOps Engineer | Pipeline security, dependency management, deployment hardening |
| Security Engineer | Cryptographic implementation, protocol hardening, threat modeling |
| Senior Security Engineer | Exploit remediation, memory safety, deserialization fixes |
| System Architect | Access control redesign, authentication infrastructure, MFA rollout |
| SOC Analyst | Monitoring, logging, and detection rule development |

### Integration with Director Dashboard

The remediation times database feeds directly into the Director Dashboard ROI calculations (Section 6). When a vulnerability finding is processed, the system:

1.  Matches the finding's title against the 62 known vulnerability types.
2.  Retrieves the estimated manual remediation time.
3.  Compares it against the AI-assisted report generation time.
4.  Calculates the time savings and financial ROI using the formula: `Savings = Remediation Time * Hourly Rate ($200/hour)`.

This enables the Director Dashboard to present accurate, vulnerability-specific savings rather than relying solely on the generic severity-weighted model.

---

---

## 14. Troubleshooting, Testing & Diagnostics

A robust system is a testable system. ASCENSION includes comprehensive verification tools.

The testing suite contains **60+ test files** covering unit, integration, and end-to-end workflows. Ensure your environment is active, then execute:

```bash
# Run all tests
pytest tests/

# Run parser tests only
pytest tests/test_parsers.py

# Run database concurrency checks
pytest tests/test_database_concurrency.py

# Run RAG integration checks
pytest tests/test_integration_rag_pipeline.py
```

### Performance Benchmarking

To audit parser parsing speeds and memory footprints, run the benchmark module:
```bash
python -m benchmarks.run_benchmarks
```
This processes large files to return parsing latencies, ensuring operations complete within acceptable limits.

### Diagnostics & Common Fixes

#### 1. Database Locked Error (`sqlite3.OperationalError: database is locked`)
*   **Cause:** Concurrent background processes are trying to write to `pentest.db` at the exact same millisecond.
*   **Fix:** Ensure WAL mode is active. Verify that write functions are decorated with `@retry_db_op` to allow automatic retry routines to resolve the lock.

#### 2. Ollama Connection Timeout
*   **Cause:** The local Ollama server is offline or struggling to allocate system memory for the 27B parameter model.
*   **Fix:** Check that Ollama is active by executing `ollama list` in your shell. If the server is offline, start it or restart the service to free up system VRAM.

#### 3. Vector DB / RAG Retrieval Latency
*   **Cause:** Large PDFs have been ingested without proper chunk limits, causing search operations to slow.
*   **Fix:** Run `st.session_state.rag_engine.reset_knowledge_base()` via the sidebar to clear the Qdrant vector DB, and verify that the `NISTControlSplitter` is active.

#### 4. RE Lab Binary Upload Fails
*   **Cause:** The uploaded file exceeds the `MAX_BINARY_ANALYSIS_SIZE` limit of **100 MB** enforced by `BinaryAnalyzer._load_file()`.
*   **Fix:** Reduce the file size before upload, or adjust the `MAX_BINARY_ANALYSIS_SIZE` constant in `modules/config.py` if the deployment hardware supports larger analysis workloads.

#### 5. Session State Not Persisting Across Restarts
*   **Cause:** The session file exceeds `MAX_SESSION_FILE_SIZE` or individual items exceed `MAX_SESSION_ITEM_SIZE`, causing the `SessionManager` to reject the save operation. Alternatively, the `data/` directory lacks write permissions.
*   **Fix:** Check the `data/` directory permissions (`ls -la data/`). Review the session file size with `SessionManager.get_session_info()`. If the session contains large DataFrames, consider reducing the number of cached findings before saving.

#### 6. Integration Dispatcher Shows "Not Connected"
*   **Cause:** The `.env` file is missing required integration variables (`GHOSTWRITER_URL`, `GHOSTWRITER_API_KEY`, `VECTR_URL`, `VECTR_API_KEY`, `CLIO_URL`, `CLIO_API_KEY`) or the remote services are unreachable.
*   **Fix:** Run `IntegrationDispatcher.health_check_all()` to get per-integration status. Verify each URL is reachable from the host. Check for HTTP 401/403 errors in the logs indicating invalid API keys.

#### 7. CLIO Events Not Sending
*   **Cause:** CLIO is disabled in configuration (`CLIO_ENABLED=false`), the endpoint URL is incorrect, or events have been routed to the dead letter queue (DLQ) after repeated failures.
*   **Fix:** Verify `CLIO_ENABLED=true` in the `.env` file. Check the DLQ with `clio_client.get_dlq_events()` to inspect failed events. Force a DLQ retry with `clio_client.retry_dlq()`. Verify the CLIO endpoint responds to `GET /health`.

#### 8. Exploit Auto-Healing Loops Exhausted
*   **Cause:** The exploit script has failed all 3 healing attempts (`max_heal_attempts=3`). The AI engine may be unavailable or unable to correct the specific error type.
*   **Fix:** Query the `exploit_history` SQLite table for the error patterns: `SELECT error_type, output FROM exploit_history WHERE finding = '...' ORDER BY attempt_number`. Verify the AI engine is running (`ollama list`). For persistent `import` errors, manually install the missing package in the virtual environment.

#### 9. Compliance Search Returns No Results
*   **Cause:** The compliance JSON files are missing from `data/compliance/`, fail schema validation, or the embedding cache is stale.
*   **Fix:** Verify all four framework files exist in `data/compliance/`. Run `ComplianceEngine._validate_schema()` to check for missing required fields. Delete `data/compliance/cache/compliance_embeddings.json` to force embedding recomputation on the next query.

#### 10. Bridge Events Appearing Duplicated
*   **Cause:** `modules/bridge.py` is a passive module (not a separate process) called from within the Streamlit app and the file-monitor thread; duplicates usually mean multiple Streamlit server processes are pointed at the same `data/live_feed.json`, or `LIVE_FEED_MAX_ENTRIES` is set too high, creating the appearance of duplicates in the scrolling feed.
*   **Fix:** Verify only one Streamlit server process is running against this `data/` directory (`ps aux | grep streamlit`). Check the `LIVE_FEED_MAX_ENTRIES` configuration value. If using batch operations, ensure `add_events_batch()` is called instead of repeated `add_event()` calls.

#### 11. Boot Script Fails at Model Pull
*   **Cause:** The system lacks internet connectivity for the initial model download, the Ollama service is not running on port 11434, or there is insufficient disk space for the 27B parameter model (~20 GB).
*   **Fix:** For air-gapped deployments, pre-download the model on a connected machine (`ollama pull qwen3.6-27b`) and transfer the model files. Verify Ollama is listening: `curl http://localhost:11434/api/tags`. Check available disk space with `df -h` or `Get-PSDrive`.

#### 12. Remediation Times Not Appearing in Director Dashboard
*   **Cause:** The file `data/remediation_times.json` is missing, contains invalid JSON, or has an incompatible `metadata.version` field.
*   **Fix:** Verify the file exists and is valid JSON (`python -c "import json; json.load(open('data/remediation_times.json'))"`). Check that the `metadata.version` field reads `"1.0.0"`. If the file is corrupted, restore from the repository.

---

## 15. System Security & Threat Model

Project ASCENSION is designed for deployment in highly sensitive, air-gapped environments. Understanding its threat model and security boundaries is crucial.

### 15.1 Trust Boundaries
- **Local Network Isolation:** ASCENSION makes zero external network calls. All inference is handled by the local Ollama daemon.
- **Data Persistence:** All engagement data is written to a local SQLite database (`data/pentest.db`) using WAL mode, protected by host OS file permissions.
- **Temporary Files:** The archived Exploit Runner (`_archive/modules/exploit_runner.py`, not active in this build) writes scripts to disk using strict owner-only permissions (`chmod 600`) and securely deletes them via null-byte overwrites to prevent forensic recovery. The active app's own temp-file handling (`modules/staging.py`) follows the same owner-only-permission pattern for uploaded documents.

### 15.2 Input Sanitization & XSS Prevention
- All user-supplied inputs and parsed scan artifacts undergo strict sanitization before being rendered in the Streamlit UI or exported.
- The `Bridge` module actively strips HTML tags and control characters from the live feed.
- The PDF Export engine relies on ReportLab's built-in entity escaping, ensuring no injected payloads disrupt the rendering engine.

---

## 16. Software Development & Contribution Standards

To maintain ASCENSION as a model of software engineering excellence, all contributors must adhere to strict developmental guidelines.

### 16.1 Code Documentation Requirements
- **Module Docstrings:** Every Python file must begin with a comprehensive module-level docstring detailing its architectural role.
- **Function/Class Annotations:** All functions and methods must use Google-style docstrings with explicit `Args:`, `Returns:`, and `Raises:` sections. Type hints are mandatory.
- **Inline Comments:** Complex logic, especially within parsers and the auto-healing loop, must include explanatory comments focused on the *why*, not just the *what*.

### 16.2 Testing & Quality Assurance
- ASCENSION enforces a minimum of 85% unit test coverage.
- PRs must pass the fully automated `pytest tests/` suite.
- Linter checks (`flake8`, `mypy`) must pass with zero warnings before merging to the `main` branch.

For detailed developer setup, please refer to the `CONTRIBUTING.md` file in the project root.

---

*This document serves as the technical and operational manual for Project ASCENSION.*
