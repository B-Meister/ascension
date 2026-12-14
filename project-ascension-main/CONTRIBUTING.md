# Contributing to Project ASCENSION

Thank you for your interest in contributing to Project ASCENSION! This document provides guidelines for development, coding standards, testing, and the contribution workflow.

## Table of Contents

- [Development Setup](#development-setup)
- [Coding Standards](#coding-standards)
- [Testing Guidelines](#testing-guidelines)
- [Development Workflow](#development-workflow)
- [Module-Specific Guidelines](#module-specific-guidelines)
- [Security Considerations](#security-considerations)

---

## Development Setup

### Prerequisites

- **Python 3.13+** (tested on 3.13.3)
- **Ollama** - Local LLM inference engine
  - Install from [https://ollama.ai](https://ollama.ai)
  - Default model: Gemma 4 E4B (downloaded by `./start.sh` / `Start.bat`)
- **128GB RAM** (recommended for 27B model, 32GB minimum with quantized models)
- **macOS or Linux** (Windows not officially supported for air-gapped deployment)

### Initial Setup

1. **Clone the repository**:
   ```bash
   git clone <repository-url>
   cd Prototype
   ```

2. **Install Ollama model**:
   ```bash
   ollama pull gemma3:4b
   ```

3. **Create virtual environment**:
   ```bash
   python3 -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

4. **Install dependencies**:
   ```bash
   pip install --upgrade pip
   pip install -r requirements.txt
   ```

5. **Initialize data directories** (also done automatically by `Config.ensure_dirs()` on boot):
   ```bash
   mkdir -p data/monitored data/updates data/qdrant_db
   ```

6. **Run the application**:
   ```bash
   # Option 1: Use the boot script
   chmod +x boot_ascension.sh
   ./boot_ascension.sh
   
   # Option 2: Manual launch
   streamlit run main.py
   ```

### Configuration

Project configuration is centralized in [`modules/config.py`](modules/config.py). Override defaults using environment variables in a `.env` file:

```bash
# .env file example
MODEL_NAME=Gemma-4-E4B
INFERENCE_ENGINE=llamacpp_server
LLAMACPP_SERVER_ENDPOINT=http://localhost:8080/v1
OLLAMA_MAX_REQUESTS_PER_MINUTE=10
DB_PATH=./data/pentest.db
VECTOR_DB_PATH=./data/qdrant_db
```

---

## Coding Standards

### Python Style Guide

- **PEP 8 Compliance**: Follow [PEP 8](https://pep8.org/) for code style
- **Line Length**: Maximum 100 characters (soft limit)
- **Indentation**: 4 spaces (no tabs)

### Docstring Conventions

Use **Google-style docstrings** for all public functions and classes:

```python
def parse_nmap_xml(xml_content):
    """
    Parses Nmap XML output and extracts findings.
    
    Args:
        xml_content (str): Raw XML content from Nmap scan.
        
    Returns:
        pandas.DataFrame: Normalized findings with host, port, service, finding,
            severity, and CVSS columns.
            
    Raises:
        ValueError: If XML is malformed or missing required elements.
        
    Example:
        >>> df = parse_nmap_xml(xml_string)
        >>> print(df[['host', 'port', 'finding']])
    """
```

### Type Hints

- **Use type hints** for function signatures:
  ```python
  from typing import Optional, List, Dict
  
  def search_knowledge_base(
      self, 
      query_text: str, 
      k: int = 4
  ) -> List[Dict[str, Any]]:
      """Search the vector database."""
      pass
  ```

### Import Organization

Organize imports in three groups (separated by blank lines):
1. Standard library imports
2. Third-party imports
3. Local application imports

```python
import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st
from langchain_chroma import Chroma

from modules.config import Config
from modules.logger import get_logger
```

### Logging Standards

**Always use the centralized logger**, never use `print()`:

```python
from modules.logger import get_logger

logger = get_logger("ascension.module_name")

# Usage
logger.debug("Detailed diagnostic information")
logger.info("General informational messages")
logger.warning("Warning messages for recoverable issues")
logger.error("Error messages for exceptions")
```

**Log Levels**:
- `DEBUG`: Detailed diagnostic info (e.g., "Processing finding 1 of 50")
- `INFO`: General progress (e.g., "Parsing complete, 42 findings extracted")
- `WARNING`: Recoverable issues (e.g., "Missing CVSS vector, will estimate")
- `ERROR`: Exception handling (e.g., "Failed to parse XML: {error}")

### Error Handling

Use **specific exception types** and always log errors:

```python
try:
    result = risky_operation()
except FileNotFoundError as e:
    logger.error(f"Required file not found: {e}")
    raise
except ValueError as e:
    logger.warning(f"Invalid value encountered, using default: {e}")
    result = default_value
except Exception as e:
    logger.error(f"Unexpected error in risky_operation: {e}")
    raise
```

**Never use bare `except:`** without specifying the exception type.

### No Emoji Policy

**CRITICAL**: This project has a strict **NO EMOJI** policy for professional compliance reasons. Emojis are prohibited in:
- Source code (comments, docstrings, variable names)
- Log messages
- UI text
- Generated reports
- Documentation (except this CONTRIBUTING.md for demonstration purposes)

---

## Testing Guidelines

### Running Tests

Run the full test suite:
```bash
pytest
```

Run specific test files:
```bash
pytest tests/test_parsers.py
pytest tests/test_ai_engine.py -v  # Verbose output
```

Run with coverage:
```bash
pytest --cov=modules --cov-report=html
open htmlcov/index.html
```

### Writing Tests

#### Test File Naming
- Test files must be named `test_*.py`
- Place in the `tests/` directory
- Mirror the module structure (e.g., `test_parsers.py` tests `modules/parsers.py`)

#### Test Function Naming
Use descriptive names that explain what's being tested:

```python
def test_nmap_parser_extracts_open_ports():
    """Test that Nmap parser correctly identifies open ports."""
    pass

def test_cvss_calculator_validates_score_range():
    """Test CVSS calculator rejects scores outside 0.0-10.0."""
    pass
```

#### Mocking Ollama

**Always mock Ollama** in tests to keep them fast and offline:

```python
from unittest.mock import patch, MagicMock

@patch('modules.ai_engine.ollama.chat')
def test_ai_report_generation(mock_chat):
    """Test AI report generation with mocked Ollama."""
    mock_chat.return_value = {
        'message': {'content': 'Mocked report content'}
    }
    
    ai_engine = AIEngine()
    result = ai_engine.generate_report("SQL Injection", "Critical", "Test notes")
    
    assert "Mocked report content" in result
    mock_chat.assert_called_once()
```

#### Database Testing

Use **in-memory SQLite** for test isolation:

```python
import tempfile
from modules.reporting.database import init_db, save_report

def test_save_report_creates_database_entry():
    """Test that save_report creates a database entry."""
    with tempfile.NamedTemporaryFile(suffix='.db') as tmp:
        init_db(tmp.name)
        report_id = save_report(
            db_path=tmp.name,
            finding="Test Finding",
            severity="High",
            content="Test content"
        )
        assert report_id > 0
```

#### Fixtures

Use `conftest.py` for shared test fixtures:

```python
# tests/conftest.py
import pytest
import pandas as pd

@pytest.fixture
def sample_findings_df():
    """Fixture providing sample findings DataFrame."""
    return pd.DataFrame({
        'host': ['192.168.1.1', '192.168.1.2'],
        'port': [80, 443],
        'finding': ['SQL Injection', 'XSS'],
        'severity': ['Critical', 'High']
    })
```

### Test Coverage Expectations

- **Core modules**: Aim for >80% coverage
- **UI modules**: Aim for >50% coverage (Streamlit components are harder to test)
- **Critical paths**: 100% coverage for security-sensitive code (parsers, sanitization)

---

## Development Workflow

### Branch Naming Conventions

- **Feature branches**: `feature/short-description` (e.g., `feature/burp-parser`)
- **Bug fixes**: `fix/issue-description` (e.g., `fix/cvss-calculator-overflow`)
- **Documentation**: `docs/what-changed` (e.g., `docs/rag-pipeline`)
- **Refactoring**: `refactor/component-name` (e.g., `refactor/reporting-module`)

### Commit Message Standards

Use **imperative mood** and reference issues when applicable:

```
Add Burp Suite XML parser to parsers module

- Implements parse_burp_xml() function
- Normalizes Burp findings to standard DataFrame schema
- Adds test coverage in test_parsers.py

Fixes #42
```

**Commit Structure**:
- **Line 1**: Short summary (50 chars max, imperative mood)
- **Line 2**: Blank
- **Line 3+**: Detailed description (wrap at 72 chars)

### Pull Request Process

1. **Create feature branch** from `main`
2. **Implement changes** following coding standards
3. **Write tests** for new functionality
4. **Run full test suite**: `pytest`
5. **Update documentation** if adding new features
6. **Submit PR** with:
   - Clear description of changes
   - Link to related issues
   - Screenshots for UI changes

### Code Review Checklist

Reviewers should verify:
- [ ] Code follows PEP 8 and project standards
- [ ] All functions have Google-style docstrings
- [ ] Type hints are used appropriately
- [ ] Tests are included and pass
- [ ] Error handling is comprehensive
- [ ] Logging uses `get_logger()`, not `print()`
- [ ] No emoji characters present
- [ ] Security implications considered

---

## Module-Specific Guidelines

### Adding New Parsers (`modules/parsers.py`)

To add support for a new scan tool:

1. **Create parser function** following the naming convention:
   ```python
   def parse_toolname_format(content):
       """Parse ToolName output."""
       # Implementation
       return normalized_dataframe
   ```

2. **Normalize output** to match the standard schema:
   - Required columns: `host`, `port`, `service`, `finding`, `severity`
   - Optional columns: `cvss_vector`, `cvss_score`, `details`

3. **Add to dispatcher** in UI sidebar for file upload handling

4. **Write tests** with sample data in `tests/test_parsers.py`

### Extending AI Prompts (`modules/ai_engine.py`)

Prompt templates are stored in `data/prompts.json`. To modify:

1. **Edit via UI**: Use the "Prompt Engineering" expander in the sidebar
2. **Edit file directly**: Modify `data/prompts.json`
3. **Reset to defaults**: Delete `data/prompts.json` and restart

### Adding New UI Tabs (`ui/tabs/`)

To create a new dashboard tab:

1. **Create tab file**: `ui/tabs/new_tab.py`
2. **Define render function**:
   ```python
   import streamlit as st
   
   def render():
       """Render the new tab."""
       st.header("New Tab Title")
       # Tab implementation
   ```

3. **Register in `ui/app.py`**:
   ```python
   from ui.tabs import new_tab
   
   tab1, tab2, tab3, tab4 = st.tabs(["Ops", "Analyst", "Director", "New Tab"])
   with tab4:
       new_tab.render()
   ```

### Creating New Report Formats (`modules/reporting/`)

To add a new export format (e.g., JSON, CSV):

1. **Create export module**: `modules/reporting/json_export.py`
2. **Implement export function**:
   ```python
   def generate_json_doc(content, finding, severity):
       """Generate JSON report."""
       # Implementation
       return json_data
   ```

3. **Add to `__init__.py`**:
   ```python
   from .json_export import generate_json_doc
   ```

4. **Add to UI**: Update analyst tab to include export button

### Database Schema Migrations (`modules/reporting/database.py`)

When adding new columns to the database:

1. **Use `add_column_if_missing()`** helper:
   ```python
   add_column_if_missing(cursor, 'reports', 'new_column', 'TEXT')
   ```

2. **Update `init_db()`** to include the new column in the CREATE TABLE statement

3. **Test migration** on existing database files

---

## Security Considerations

### Air-Gapped Deployment

- **No cloud APIs**: All processing must work offline
- **No external network calls**: Except for localhost (Ollama)
- **Local model inference**: Use Ollama exclusively

### Input Sanitization

**Always sanitize user input** before rendering in HTML exports:

```python
from markupsafe import escape

def generate_html_report(user_input):
    safe_input = escape(user_input)
    html = f"<p>{safe_input}</p>"
    return html
```

### Rate Limiting

The AI engine includes built-in rate limiting:
- **Default**: 10 requests per minute
- **Configurable**: `OLLAMA_MAX_REQUESTS_PER_MINUTE` in config

### File Size Limits

Respect configured size limits to prevent DoS:
- **Scan files**: 100 MB max (`Config.MAX_SCAN_FILE_SIZE`)
- **Policy documents**: 50 MB max (`Config.MAX_POLICY_FILE_SIZE`)

### Database Concurrency

SQLite is configured with **WAL mode** for concurrent access. When writing custom database operations:
- Use `retry_db_op()` wrapper for automatic retry on lock errors
- Keep transactions short
- Avoid long-running queries in the UI thread

---

## Getting Help

- **Documentation**: Start with [`docs/index.md`](docs/index.md)
- **Architecture**: Review [`docs/architecture/`](docs/architecture/) diagrams
- **Issues**: Check existing GitHub issues before creating new ones
- **Testing**: Refer to existing tests in [`tests/`](tests/) for examples

## License

By contributing, you agree that your contributions will be licensed under the same license as the project.

---

*Last updated: 2026-06-02*
