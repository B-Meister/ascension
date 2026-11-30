# Project ASCENSION | System Architecture

This document provides a high-level overview of the Project ASCENSION architecture, illustrating how components interact and data flows through the system.

## System Overview

Project ASCENSION is an air-gapped, AI-driven penetration testing report automation platform. The system integrates multiple scanning tools, an AI engine powered by Ollama, and three distinct dashboard views for different stakeholders.

```mermaid
graph TB
    subgraph "External Sources"
        SCANS[Scan Files<br/>Nmap, Nessus, Burp, ZAP]
        DOCS[Policy Documents<br/>NIST 800-53, PDFs<br/>Compliance Docs]
        CLIO[CLIO Logs<br/>Real-time Events]
    end
    
    subgraph "Data Ingestion Layer"
        PARSERS[Parsers Module<br/>XML/JSON Processing]
        MONITOR[File Monitor<br/>watchfiles-based]
        BRIDGE[Bridge Service<br/>Log Aggregation]
    end
    
    subgraph "Core Processing"
        AI[AI Engine<br/>Pluggable LLM via Ollama/vLLM/SGLang/llama.cpp]
        RAG[RAG System<br/>Qdrant + BGE-M3 hybrid search]
        COMPLIANCE[Compliance Engine<br/>NIST/MITRE Mapping]
        CVSS[CVSS Calculator<br/>v3.1 & v4.0]
    end
    
    subgraph "Data Storage"
        DB[(SQLite Database<br/>pentest.db)]
        VECTOR[(Vector DB<br/>Qdrant embedded)]
        FILES[(File Storage<br/>Reports & Logs)]
    end
    
    subgraph "User Interface - Streamlit"
        TAB1[Tab 1: Live Ops<br/>Real-time Logging]
        TAB2[Tab 2: Analyst Workbench<br/>AI Chat & RAG Query]
        TAB3[Tab 3: Director Dashboard<br/>ROI & Metrics]
        TAB4[Tab 4: Knowledge Base<br/>Document Ingestion & RAG Search]
        SIDEBAR[Sidebar<br/>Configuration & Ingestion]
    end
    
    subgraph "Output Generation"
        WORD[Word Export<br/>.docx Reports]
        PDF[PDF Export<br/>.pdf Reports]
        HTML[HTML Export<br/>Sanitized Reports]
    end
    
    %% Data Flow
    SCANS --> PARSERS
    DOCS --> RAG
    CLIO --> BRIDGE
    
    MONITOR --> PARSERS
    PARSERS --> DB
    BRIDGE --> FILES
    
    FILES --> TAB1
    DB --> AI
    DB --> TAB3
    
    RAG --> AI
    AI --> COMPLIANCE
    AI --> CVSS
    
    COMPLIANCE --> DB
    CVSS --> DB
    
    DB --> TAB2
    RAG --> TAB2
    RAG --> TAB4
    
    TAB2 --> WORD
    TAB2 --> PDF
    TAB2 --> HTML
    
    SIDEBAR -.-> PARSERS
    SIDEBAR -.-> RAG
    
    style AI fill:#ff6b6b,stroke:#c92a2a,color:#fff
    style RAG fill:#4c6ef5,stroke:#364fc7,color:#fff
    style DB fill:#51cf66,stroke:#2f9e44,color:#fff
    style VECTOR fill:#51cf66,stroke:#2f9e44,color:#fff
```

> **Note on scope:** Live exploit execution (`exploit_runner.py`), simulated war-room events
> (`sim_war_room.py`), and the Ghostwriter/VECTR/RedEye/action-logging integration clients are
> intentionally excluded from the active application (see `Purpose.md` § Implementation Notes)
> and currently live only in `_archive/modules/`. They are omitted from the diagram above.

## Component Descriptions

### External Sources
- **Scan Files**: Multiple security scanning tool outputs (Nmap XML, Nessus XML, Burp XML, ZAP JSON)
- **Policy Documents**: Compliance frameworks and organizational policies for RAG ingestion
- **CLIO Logs**: Real-time operational logs for live dashboard updates (optional; disabled by default, see `Config.CLIO_ENABLED`)

### Data Ingestion Layer
- **Parsers Module** (`modules/parsers.py`): Handles all file format parsing and normalization
- **File Monitor** (`modules/file_monitor.py`): Watchdog-based service for automatic scan detection
- **Bridge Service** (`modules/bridge.py`): Aggregates live operational logs into `data/live_feed.json` via atomic writes, with optional CLIO dispatch

### Core Processing
- **AI Engine** (`modules/ai_engine.py`): Manages inference-provider calls (Ollama by default; vLLM/SGLang/llama.cpp/Atlas also supported via `modules/inference_provider.py`), prompt engineering, severity/content-based model routing, and streaming responses
- **RAG System** (`modules/rag_engine.py`): Qdrant vector store (embedded mode) with BGE-M3 dense+sparse embeddings, hybrid search (RRF), and cross-encoder reranking for compliance document retrieval
- **Compliance Engine** (`modules/compliance.py`): Maps findings to NIST, MITRE ATT&CK, CAPEC, and CWE
- **CVSS Calculator** (`modules/cvss_calculator.py`): Computes CVSS v3.1 and v4.0 scores

### Data Storage
- **SQLite Database** (`data/pentest.db`): Stores findings, reports, metrics, and ROI calculations
- **Vector DB** (`data/qdrant_db`): Qdrant embedded-mode store for document embeddings
- **File Storage**: Generated reports, live logs, and session data

### User Interface
- **Tab 1 - Live Ops**: Real-time pentest cycle visibility (ingestion, Swarm batch processing, live feed)
- **Tab 2 - Analyst Workbench**: Interactive AI chat for report generation and refinement
- **Tab 3 - Director Dashboard**: Program-level efficiency and ROI metrics
- **Tab 4 - Knowledge Base**: General-purpose document ingestion and hybrid RAG search
- **Sidebar**: System configuration, file upload, and RAG document ingestion

### Output Generation
- **Word Export** (`modules/reporting/word_export.py`): Professional `.docx` reports
- **PDF Export** (`modules/reporting/pdf_export.py`): Immutable `.pdf` deliverables
- **HTML Export** (`modules/reporting/html_export.py`): XSS-sanitized HTML reports

## Key Design Principles

### Air-Gapped Operation
- No cloud APIs - all processing happens locally
- Ollama for local LLM inference
- Offline ExploitDB integration capability

### Thread Safety
- SQLite configured with WAL mode for concurrent access
- Rate limiting on AI API calls
- Atomic file operations for live feed updates

### Modularity
- Clear separation of concerns across modules
- Pluggable parser architecture for new scan formats
- Separate reporting submodules for different output formats

### Security
- Input sanitization for XSS prevention
- No emoji characters (professional constraint)
- Secure file handling with size limits

## Technology Stack

| Component | Technology |
|-----------|-----------|
| **Frontend** | Streamlit |
| **AI/LLM** | Ternary Bonsai 27B via `llama-server` (PrismML fork) by default; pluggable Ollama/vLLM/SGLang/Atlas |
| **Vector DB** | Qdrant (embedded mode) |
| **Embeddings** | `sentence-transformers` (BAAI/bge-m3, dense + sparse) |
| **Database** | SQLite with WAL mode |
| **File Monitoring** | `watchfiles`/`watchdog` |
| **Document Generation** | python-docx, ReportLab, Jinja2 |
| **Visualization** | Plotly |

## Deployment Architecture

```mermaid
graph LR
    subgraph "Single Air-Gapped Workstation (e.g. ASUS Ascent GX10, 128GB RAM)"
        OLLAMA[Ollama Service<br/>Port 11434]
        APP[Streamlit App<br/>127.0.0.1:8501 only]
        MONITOR_SVC[File Monitor<br/>Background Watchdog Thread]
        
        OLLAMA <--> APP
        MONITOR_SVC --> APP
    end
    
    OPERATOR[Local Operator<br/>same machine / localhost] --> APP
    
    style OLLAMA fill:#ff6b6b,stroke:#c92a2a,color:#fff
    style APP fill:#4c6ef5,stroke:#364fc7,color:#fff
```

`boot_ascension.sh`/`.ps1`/`.bat` bind Streamlit explicitly to `127.0.0.1` — this is a
**single-user, single-workstation** deployment model, not a shared multi-user server. The
Director/Customer-facing dashboards are views within the same app rendered for whoever is sitting
at that workstation (or VPN/RDP'd into it), not separate network clients. See the "Enterprise
productionization" discussion in project chat history for what would be required to support
multiple concurrent remote users (reverse-proxy auth, a shared database backend, etc.).

The reference hardware target is a single workstation with substantial unified memory (e.g. the
ASUS Ascent GX10, 128GB) to support local large-language-model inference without a discrete GPU
server; the application itself has no hard dependency on that specific hardware.

---

*For more details on specific components, see the [Module Dependencies](module_dependencies.md) and [Data Flow](data_flow.md) diagrams.*
