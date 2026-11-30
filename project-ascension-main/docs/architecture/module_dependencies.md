# Project ASCENSION | Module Dependencies

This document illustrates the dependency relationships between all modules in Project ASCENSION.

## Module Dependency Graph

```mermaid
graph TD
    %% Core Configuration
    CONFIG[config.py<br/>Central Configuration]
    LOGGER[logger.py<br/>Logging System]
    ERROR[error_handling.py<br/>Error Recovery]
    UTILS[utils.py<br/>Utility Functions]
    
    %% Data Layer
    SCHEMA[schema.py<br/>Data Validation]
    PARSERS[parsers.py<br/>Scan File Parsers]
    
    %% AI & RAG
    AI[ai_engine.py<br/>AI/LLM Interface]
    COMPLIANCE[compliance.py<br/>Framework Mapping]
    CVSS[cvss_calculator.py<br/>Risk Scoring]
    
    %% Processing
    OFFLINE[offline_ingestor.py<br/>ExploitDB Integration]
    
    %% Infrastructure
    BRIDGE[bridge.py<br/>Live Feed Aggregation]
    MONITOR[file_monitor.py<br/>File Monitor - watchfiles]
    SESSION[session_manager.py<br/>State Persistence]
    
    %% Reporting Submodules
    subgraph "modules.reporting"
        REPORTING[__init__.py]
        DB[database.py]
        WORD[word_export.py]
        PDF[pdf_export.py]
        HTML[html_export.py]
        DASH[dashboard.py]
    end
    
    %% UI Layer
    subgraph "ui"
        APP[app.py<br/>Main Application]
        SIDEBAR_UI[sidebar.py]
        TABS[tabs/<br/>analyst, ops, director]
    end
    
    %% Dependencies - Config is foundational
    CONFIG --> LOGGER
    CONFIG --> AI
    CONFIG --> PARSERS
    CONFIG --> BRIDGE
    CONFIG --> DB
    CONFIG --> MONITOR
    CONFIG --> OFFLINE
    
    %% Logger used everywhere
    LOGGER --> CONFIG
    LOGGER --> AI
    LOGGER --> PARSERS
    LOGGER --> BRIDGE
    LOGGER --> DB
    LOGGER --> WORD
    LOGGER --> PDF
    LOGGER --> HTML
    
    %% Error handling
    ERROR --> AI
    ERROR --> PARSERS
    
    %% Schema validation
    SCHEMA --> PARSERS
    SCHEMA --> DB
    
    %% AI Engine dependencies
    COMPLIANCE --> AI
    AI --> CVSS
    
    %% Parser dependencies
    PARSERS --> CVSS
    PARSERS --> DB
    
    %% Reporting dependencies
    DB --> REPORTING
    REPORTING --> WORD
    REPORTING --> PDF
    REPORTING --> HTML
    REPORTING --> DASH
    
    %% Bridge and Monitor
    MONITOR --> PARSERS
    BRIDGE --> MONITOR
    
    %% Session management
    SESSION --> DB
    SESSION --> AI
    OFFLINE --> DB
    
    %% UI dependencies
    APP --> SIDEBAR_UI
    APP --> TABS
    TABS --> AI
    TABS --> PARSERS
    TABS --> REPORTING
    TABS --> SESSION
    TABS --> MONITOR
    SIDEBAR_UI --> AI
    SIDEBAR_UI --> SESSION
    
    %% Styling
    style CONFIG fill:#ff6b6b,stroke:#c92a2a,color:#fff
    style LOGGER fill:#4c6ef5,stroke:#364fc7,color:#fff
    style AI fill:#fab005,stroke:#f76707,color:#fff
    style DB fill:#51cf66,stroke:#2f9e44,color:#fff
    style APP fill:#9775fa,stroke:#7950f2,color:#fff
```

## Dependency Layers

### Layer 1: Foundation
Core infrastructure modules that all other components depend on:
- `modules/config.py` - Centralized configuration management
- `modules/logger.py` - Standardized logging across all modules

### Layer 2: Utilities
Supporting modules that provide common functionality:
- `modules/error_handling.py` - Exception handling and recovery
- `modules/utils.py` - Common utility functions
- `modules/schema.py` - Data validation schemas

### Layer 3: Data Processing
Modules responsible for ingesting and processing external data:
- `modules/parsers.py` - Multi-format scan file parsing (Nmap, Nessus, Burp, ZAP)
- `modules/cvss_calculator.py` - CVSS v3.1 and v4.0 scoring engine
- `modules/reporting/database.py` - SQLite persistence layer with WAL mode

### Layer 4: Intelligence
AI and knowledge management:
- `modules/ai_engine.py` - Ollama integration, RAG, and prompt management
- `modules/compliance.py` - NIST/MITRE/CWE/CAPEC mapping

### Layer 5: Offline Data Sources
- `modules/offline_ingestor.py` - ExploitDB offline integration

*(Note: `_archive/modules/exploit_runner.py` - auto-healing live exploit execution - is
intentionally excluded from the active application; see `Purpose.md` § Implementation Notes.)*

### Layer 6: Infrastructure Services
Background services and monitoring:
- `modules/bridge.py` - Live feed aggregation (atomic JSON writes) + optional CLIO dispatch
- `modules/clio_client.py` - CLIO API integration client
- `modules/file_monitor.py` - watchfiles-based file monitoring
- `modules/session_manager.py` - State persistence (anti-F5 logic)

*(Note: `_archive/modules/sim_war_room.py` - demo/simulated event generation - is archived and
not exposed in the active UI; live events now come from real CLIO/bridge ingestion.)*

### Layer 7: Output Generation
Report and dashboard generation:
- `modules/reporting/word_export.py` - DOCX generation
- `modules/reporting/pdf_export.py` - PDF generation via ReportLab
- `modules/reporting/html_export.py` - HTML generation (XSS-safe)
- `modules/reporting/dashboard.py` - Dashboard HTML generation

### Layer 8: User Interface
Streamlit application and UI components:
- `ui/app.py` - Main application entry point with session state initialization
- `ui/sidebar.py` - Sidebar configuration and theme engine
- `ui/tabs/ops.py` - Tab 1: Live Ops dashboard
- `ui/tabs/analyst.py` - Tab 2: Analyst Workbench
- `ui/tabs/director.py` - Tab 3: Director Dashboard
- `ui/tabs/knowledge_base.py` - Tab 4: Knowledge Base

## Import Patterns

### Circular Dependency Prevention
The architecture avoids circular dependencies by maintaining a strict layered approach:
- Lower layers never import from higher layers
- `config.py` has minimal dependencies (only `logger` and `dotenv`)
- All modules use `config.py` for configuration rather than hardcoding paths

### Common Import Pattern
```python
# Standard pattern across all modules
from modules.config import Config
from modules.logger import get_logger

logger = get_logger("ascension.module_name")
```

### Reporting Submodule Structure
```python
# modules/reporting/__init__.py exports all public APIs
from .database import init_db, save_report, get_metrics
from .word_export import generate_word_doc
from .pdf_export import generate_pdf_doc
from .html_export import generate_html_doc
from .dashboard import generate_director_dashboard
```

## Testing Dependencies

Test modules mirror production dependencies:
- All tests import from `conftest.py` for shared fixtures
- Tests use mocked `ollama` responses to avoid external dependencies
- Database tests use in-memory SQLite for isolation

---

*For data flow through these modules, see [Data Flow](data_flow.md).*
