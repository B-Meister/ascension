# Project ASCENSION | Data Flow Architecture

This document illustrates how data flows through Project ASCENSION from ingestion to report generation.

## Complete Data Flow

```mermaid
flowchart TD
    subgraph "External Inputs"
        NMAP[Nmap XML]
        NESSUS[Nessus XML]
        BURP[Burp Suite XML]
        ZAP[ZAP JSON]
        ZAP[ZAP JSON]
        POLICY[Policy PDFs<br/>NIST 800-53]
    end
    
    subgraph "File Monitoring"
        UPLOAD[Manual Upload<br/>via Sidebar]
        MONITOR[watchfiles Monitor<br/>monitored/ directory]
        TRIGGER[File Event Trigger]
    end
    
    subgraph "Parsing Layer"
        DISPATCH[Parser Dispatch<br/>Based on Format]
        P_NMAP[parse_nmap_xml]
        P_NESSUS[parse_nessus_xml]        
        P_BURP[parse_burp_xml]
        P_ZAP[parse_zap_json]
        P_ZAP[parse_zap_json]
        
        NORMALIZE[DataFrame Normalization<br/>Columns: Host, Port, Service,<br/>Finding, Severity, CVSS]
    end
    
    subgraph "Enrichment"
        CVSS_CALC[CVSS Calculator<br/>v3.1 & v4.0]
        SCHEMA_VAL[Schema Validation<br/>Bounds Check]
    end
    
    subgraph "Storage"
        DATAFRAME[(In-Memory DataFrame<br/>Session State)]
        DB[(SQLite: pentest.db<br/>Persistent Storage)]
    end
    
    subgraph "AI Processing"
        RAG[Qdrant RAG<br/>Hybrid Context Retrieval]
        AI_GEN[AI Report Generation<br/>Ollama / pluggable backend]
        COMPLIANCE[Compliance Mapping<br/>NIST/MITRE/CWE]
    end
    
    subgraph "Report Generation"
        WORD_OUT[DOCX Report]
        PDF_OUT[PDF Report]
        HTML_OUT[HTML Report]
    end
    
    subgraph "Dashboards"
        OPS_DASH[Ops Dashboard<br/>Real-time Feed]
        ANALYST_DASH[Analyst Workbench<br/>Interactive Chat]
        DIRECTOR_DASH[Director Dashboard<br/>ROI Metrics]
    end
    
    %% Upload Paths
    NMAP --> UPLOAD
    NESSUS --> UPLOAD
    BURP --> UPLOAD
    ZAP --> UPLOAD
    ZAP --> UPLOAD
    
    %% Monitoring Path
    NMAP -.-> MONITOR
    NESSUS -.-> MONITOR
    MONITOR --> TRIGGER
    TRIGGER --> DISPATCH
    
    %% Manual Upload Path
    UPLOAD --> DISPATCH
    
    %% Policy Documents
    POLICY --> RAG
    
    %% Parser Dispatch
    DISPATCH --> P_NMAP
    DISPATCH --> P_NESSUS
    DISPATCH --> P_BURP
    DISPATCH --> P_ZAP
    DISPATCH --> P_ZAP
    
    %% Normalization
    P_NMAP --> NORMALIZE
    P_NESSUS --> NORMALIZE
    P_BURP --> NORMALIZE
    P_ZAP --> NORMALIZE
    P_ZAP --> NORMALIZE
    
    %% Enrichment
    NORMALIZE --> CVSS_CALC
    CVSS_CALC --> SCHEMA_VAL
    
    %% Storage
    SCHEMA_VAL --> DATAFRAME
    DATAFRAME --> DB
    
    %% AI Flow
    DATAFRAME --> AI_GEN
    RAG --> AI_GEN
    AI_GEN --> COMPLIANCE
    COMPLIANCE --> DB
    
    %% Report Generation
    DB --> WORD_OUT
    DB --> PDF_OUT
    DB --> HTML_OUT
    
   %% Dashboard Flows
    DATAFRAME --> OPS_DASH
    DATAFRAME --> ANALYST_DASH
    DATAFRAME --> DIRECTOR_DASH
    DB --> DIRECTOR_DASH
    AI_GEN --> ANALYST_DASH
    RAG --> ANALYST_DASH
    
    style DATAFRAME fill:#51cf66,stroke:#2f9e44,color:#fff
    style DB fill:#51cf66,stroke:#2f9e44,color:#fff
    style AI_GEN fill:#ff6b6b,stroke:#c92a2a,color:#fff
    style RAG fill:#4c6ef5,stroke:#364fc7,color:#fff
```

## Data Flow Stages

### Stage 1: Ingestion

**Entry Points**:
1. **Manual Upload** (Sidebar): User selects file via Streamlit file uploader
2. **Monitored Directory**: `watchfiles`-based monitor detects new files in `data/monitored/`

**File Detection Logic** (`modules/file_monitor.py`):
```python
# watchfiles.watch() monitors data/monitored/ for:
# - .xml files -> Triggers XML parser
# - .json files -> Triggers JSON parser
# - A stabilization delay (Config.FILE_MONITOR_STABILIZATION_DELAY) avoids
#   reading files that are still being written
```

### Stage 2: Format Detection and Parsing

**Parser Dispatch** (`modules/parsers.py`):

```python
def detect_and_parse(file_content, filename):
    if '.xml' in filename.lower():
        # XML detection: Check root element
        if '<NmapRun' in content:
            return parse_nmap_xml(content)
        elif '<NessusClientData' in content:
            return parse_nessus_xml(content)
        elif '<issues' in content:
            return parse_burp_xml(content)
    
    elif '.json' in filename.lower():
        # JSON detection: Check structure
        data = json.loads(content)
        if 'site' in data:  # ZAP format
            return parse_zap_json(content)
```

**Parser Output Schema**:
Each parser normalizes findings to a consistent DataFrame schema:

| Column | Type | Description |
|--------|------|-------------|
| `host` | str | Target IP or hostname |
| `port` | int | Service port |
| `service` | str | Service name (e.g., "http", "ssh") |
| `finding` | str | Vulnerability title |
| `details` | str | Technical description |
| `severity` | str | Critical/High/Medium/Low/Info |
| `cvss_vector` | str | CVSS vector string (optional) |
| `cvss_score` | float | CVSS base score (optional) |
| `source_system` | str | Parser name (e.g., "Nmap") |

### Stage 3: Enrichment

**CVSS Calculation** (`modules/cvss_calculator.py`):
- **Extracts**: Existing CVSS vectors from scan data
- **Calculates**: CVSS v3.1 and v4.0 scores if missing
- **Validates**: Score ranges (0.0-10.0)

**Schema Validation** (`modules/schema.py`):
- **Bounds Check**: Ensures DataFrame indices are within valid ranges
- **Type Validation**: Verifies column data types
- **Warning Generation**: Logs schema anomalies without blocking

### Stage 4: Storage

**Dual Storage Strategy**:

1. **In-Memory DataFrame** (Session State):
   - **Purpose**: Interactive filtering and display
   - **Persistence**: Cleared on browser refresh (unless session manager active)
   - **Access**: Direct from UI tabs

2. **SQLite Database** (`data/pentest.db`):
   - **Purpose**: Historical tracking and ROI calculations
   - **Schema**: `modules/reporting/database.py`
   - **Concurrency**: WAL mode for thread-safe access

**Database Schema**:
```sql
CREATE TABLE reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    finding TEXT NOT NULL,
    severity TEXT NOT NULL,
    ai_content TEXT NOT NULL,
    cvss_vector TEXT,
    cvss_score REAL,
    program_name TEXT,
    contract_id TEXT,
    saved_hours REAL DEFAULT 4.0
);
```

### Stage 5: AI Processing

**RAG Context Retrieval**:
```mermaid
sequenceDiagram
    User->>AI Engine: Select Finding
    AI Engine->>Qdrant: Query: "SQL injection controls"
    Qdrant-->>AI Engine: NIST SI-10, SI-4 context
    AI Engine->>Ollama: Enhanced Prompt + Context
    Ollama-->>AI Engine: Generated Report
    AI Engine->>Compliance: Extract MITRE T-Codes
    Compliance-->>AI Engine: T1190, T1059
    AI Engine->>Database: Save Report
```

**LLM Prompt Flow** (`modules/ai_engine.py`):
1. Retrieve relevant NIST controls from Qdrant
2. Format system prompt with compliance context
3. Include finding details and severity
4. Request structured output (MITRE, CAPEC, CWE, CVSS, Remediation)
5. Apply rate limiting (10 req/min)

**Compliance Mapping** (`modules/compliance.py`):
- **MITRE ATT&CK**: Technique IDs (e.g., T1190, T1059)
- **CAPEC**: Attack pattern IDs
- **CWE**: Weakness IDs
- **NIST 800-53**: Control families (AC, SI, SC, etc.)

### Stage 6: Report Generation

**Export Workflows**:

```mermaid
stateDiagram-v2
    [*] --> SelectFindings
    SelectFindings --> GenerateReport: AI Button Clicked
    GenerateReport --> AIProcessing
    AIProcessing --> ReportInDB
    ReportInDB --> ExportChoice
    
    ExportChoice --> DOCX: Export Word
    ExportChoice --> PDF: Export PDF
    ExportChoice --> HTML: Export HTML
    
    DOCX --> [*]
    PDF --> [*]
    HTML --> [*]
```

**Export Implementations**:
- **DOCX** (`modules/reporting/word_export.py`): Uses `python-docx` with severity-based styling
- **PDF** (`modules/reporting/pdf_export.py`): Uses `reportlab` with professional templates
- **HTML** (`modules/reporting/html_export.py`): Jinja2 templates with XSS sanitization

### Stage 7: Dashboard Visualization

**Tab 1 - Ops Dashboard** (`ui/tabs/ops.py`):
- **Input**: `live_feed.json` from Bridge service
- **Display**: Real-time scrolling feed, gauges, pie charts
- **Refresh**: Every 2 seconds

**Tab 2 - Analyst Workbench** (`ui/tabs/analyst.py`):
- **Input**: DataFrame + AI Engine + RAG
- **Features**: Interactive chat, report refinement, RAG search
- **Output**: Generated reports stored in database

**Tab 3 - Director Dashboard** (`ui/tabs/director.py`):
- **Input**: Historical reports from SQLite
- **Calculations**: ROI, time saved, cost savings
- **Visualization**: Plotly line charts, bar charts

## Data Lifecycle Example

### End-to-End: Processing a Nmap Scan

```mermaid
sequenceDiagram
    participant User
    participant UI
    participant Parser
    participant CVSS
    participant DB
    participant AI
    participant Export
    
    User->>UI: Upload nmap.xml
    UI->>Parser: parse_nmap_xml()
    Parser->>Parser: Extract hosts, ports, vulns
    Parser->>CVSS: Calculate missing scores
    CVSS-->>Parser: CVSS v3.1 scores
    Parser-->>UI: DataFrame (10 findings)
    UI->>DB: Save raw findings
    
    User->>UI: Select SQL Injection finding
    UI->>AI: generate_report(finding, severity)
    AI->>AI: Query Qdrant for SI-10 context
    AI->>AI: Call Ollama with enhanced prompt
    AI-->>UI: Generated report text
    UI->>DB: Save AI report
    
    User->>UI: Export as PDF
    UI->>Export: generate_pdf_doc(content)
    Export-->>User: Download report.pdf
```

**Metrics**:
- **Parsing**: ~500ms for 100 findings
- **CVSS Calculation**: ~50ms per finding
- **AI Generation**: ~10-30s (depends on 27B model speed)
- **PDF Export**: ~2s for 10-page report

## Data Security and Isolation

### Client Separation
When switching clients:
```python
# 1. Reset knowledge base (prevent data leakage)
ai_engine.reset_knowledge_base()

# 2. Clear session state
st.session_state.clear()

# 3. Archive database (optional)
shutil.copy('data/pentest.db', f'archive/{client_name}.db')
```

### Sensitive Data Handling
- **No Cloud APIs**: All processing is local
- **XSS Prevention**: HTML exports use `html.escape()`
- **Input Validation**: File size limits (100MB scans, 50MB policies)

---

*For component-level architecture, see [System Overview](system_overview.md). For RAG details, see [RAG Pipeline](rag_pipeline.md).*
