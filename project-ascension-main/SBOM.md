# Software Bill of Materials (SBOM) & Technology Stack - Project ASCENSION

> This SBOM is derived directly from `requirements.txt`, `requirements-dev.txt`, and
> `requirements-optional.txt` (plus the `inference_provider.py`-pluggable backends), verified
> against a clean virtual environment (`pip install -r requirements.txt -r requirements-dev.txt`)
> that passes the full `pytest tests/` suite (349 tests). See `requirements.lock` for the complete
> transitive dependency closure captured from that environment. Previous revisions of this
> document listed packages (ChromaDB-era LangChain/LlamaIndex stack, fastembed, networkx, pyvis,
> streamlit-shadcn-ui, etc.) that are no longer part of the active application; those have been
> removed below.

## 1. Hardware & Platform Environment
- **Reference Hardware:** Single workstation with large unified/system memory for local LLM
  inference (e.g. ASUS Ascent GX10, 128GB Unified Memory). Not a hard dependency — any machine
  that can run the configured Ollama/vLLM/SGLang/llama.cpp model works.
- **Execution Environment:** Fully local / air-gapped (strictly no cloud API dependencies)
- **Boot/Orchestration Scripts:** Linux/macOS (`boot_ascension.sh`), Windows (`boot_ascension.ps1`, `boot_ascension.bat`)
- **Python:** 3.10–3.13 (3.11 recommended; validated here against 3.13.8)

## 2. Artificial Intelligence & Machine Learning
- **Core Large Language Model (LLM):** Gemma 4 E4B (Google, Apache-2.0), file `gemma-4-E4B-it-qat-UD-Q4_K_XL.gguf` (4,215,695,776 bytes, SHA-256 `df0fd4ee07072c607c29a0a1cb4f98918426cca12f45a2776bdd6ee6d09a4de3`, source: `unsloth/gemma-4-E4B-it-qat-GGUF` on Hugging Face). Selected with `scripts/launcher.py --profile`; alternatives `phi4mini` (Phi-4-mini-instruct Q4_K_M, Microsoft, MIT, SHA-256 `88c00229914083cd112853aab84ed51b87bdf6b9ce42f532d8c85c7c63b1730a`) and `granite` (Granite 4.0 Micro Q4_K_M, IBM, Apache-2.0, SHA-256 `97c417dcc0534b0737c74016fb2af083cb17c3b51eaac621192d23961b7024eb`). Configurable via `Config.MODEL_NAME` (default `Gemma-4-E4B`); model files are stored in `models/` (not committed; see `.gitignore`'s `*.gguf` rule). No Qwen-family models are used.
- **Local Inference Engine (default):** `llamacpp_server` — an OpenAI-compatible HTTP client (`modules/inference_provider.py:LlamaCppServerProvider`) for an externally-run, upstream [llama.cpp](https://github.com/ggml-org/llama.cpp) `llama-server` (pinned release b12530, SHA-256 verified by the launcher). Uses `openai==1.109.1` (`requirements-optional.txt`) as its HTTP client, same as the other OpenAI-compatible providers below.
- **Alternative Inference Engine:** Ollama (`ollama==0.6.2` Python client) — supported for other Ollama-compatible models (see § 5).
- **Other Pluggable Inference Backends** (`modules/inference_provider.py`, optional): vLLM, SGLang, Atlas, in-process `llama-cpp-python` — via `openai==1.109.1` (OpenAI-compatible client, `requirements-optional.txt`) or the optional `llama-cpp-python` package.
- **Embeddings & Reranking:** `sentence-transformers==5.5.1` (BAAI/bge-m3 dense+sparse embeddings; cross-encoder reranking)
- **Structured Output Validation:** `pydantic==2.14.1` models in `modules/schemas.py`

## 3. Databases & Data Management
- **Vector Database:** Qdrant, embedded mode (`qdrant-client==1.18.0`) — the only supported vector backend
- **Relational Database:** SQLite (stdlib `sqlite3`), WAL mode, thread-safe retry decorators

## 4. Frontend Application & Data Visualization
- **Core Web Framework:** Streamlit (`streamlit==1.58.0`)
- **Interactive Data Visualization:** Plotly (`plotly==6.7.0`)
- **Data Manipulation Engine:** Pandas (`pandas==3.0.3`)

## 5. Tool Integrations & Ecosystem
Project ASCENSION integrates with the following security tools, either via file parsing or direct API:
- **Scanners (file parsing, active):** Nmap, Tenable Nessus, PortSwigger Burp Suite, OWASP ZAP
- **Offline exploit data (active):** ExploitDB (`modules/offline_ingestor.py`)
- **CLIO (active):** Live engagement event streaming (`modules/clio_client.py`, `requests==2.34.2`) — disabled by default (`Config.CLIO_ENABLED=False`)
- **Reserved / not active** (client code lives in `_archive/modules/`, not imported by the active app): Ghostwriter (reporting sync via GraphQL), VECTR (purple-team outcome tracking), RedEye C2 (log export). See `CLAUDE.md` § "Reserved / Not Yet Active".

## 6. Document Processing & Reporting Engine
- **PDF Generation:** `reportlab==4.5.1`
- **Document Ingestion (PDF):** `pypdf==6.12.2`
- **Word Document Generation:** `python-docx==1.2.0`
- **Templating & XML/HTML Parsing:** `jinja2==3.1.6`, `lxml==6.1.1` (XXE-hardened parser configuration)
- **File-Type Sniffing:** `puremagic==1.30`

## 7. Core Python Utilities & Security
- **Data Validation & Typing:** `pydantic==2.14.1`, `pydantic-settings==2.15.0`
- **Environment Management:** `python-dotenv==1.2.4`
- **HTML/XSS Sanitization:** `nh3==0.3.5` (Rust-based)
- **CVSS Scoring:** `cvss>=3.6` (official FIRST CVSS v4.0 reference calculator)
- **Networking & File Monitoring:** `requests==2.34.2`, `watchfiles==1.2.0` (Rust-based; `file_monitor.py` uses `watchfiles.watch()`, not the `watchdog` package)

## 8. Development & Testing Toolchain (`requirements-dev.txt`)
- **Testing Framework:** `pytest==9.0.3`, `pytest-cov==7.1.0`, `pytest-asyncio==1.4.0`, `pytest-mock==3.16.0`
- **Linting:** `flake8==7.3.0`
- **Static Type Checking:** `mypy==2.1.0`
- **Documentation Generation:** `pdoc3==0.11.6`

## 9. Optional Dependencies (`requirements-optional.txt`)
- `openai==1.109.1` — OpenAI-compatible client used only when `INFERENCE_ENGINE` is set to `vllm` or `sglang`; not required for the default Ollama path.
