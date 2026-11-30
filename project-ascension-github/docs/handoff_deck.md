# ASCENSION v2.4: Architectural Handoff & Deep Dive

## Slide 1: System Overview & Paradigm
**Project ASCENSION** is an air-gapped, automated penetration test reporting and engagement orchestration platform.
*   **Core Goal:** Reduce the manual reporting burden (typically 4.0 hours per finding) down to minutes, enabling real-time operation visualization and value delivery tracking.
*   **Architecture:** Streamlit frontend, SQLite (WAL) backend, pluggable local-AI intelligence engine (`llama-server` by default; Ollama/vLLM/SGLang/Atlas also supported).
*   **Current State (v2.5 Production):** Fully concurrent, thread-safe, 27B-class capable at a ~7.2GB footprint via ternary quantization. Modernized RAG pipeline with Qdrant + bge-m3.

---

## Slide 2: The Intelligence Engine (llama-server Integration)
Our AI operations are strictly local to comply with air-gapped constraints.
*   **Model:** Ternary Bonsai 27B (PrismML), a ~27B-class model in a ~7.2GB ternary GGUF — fits on a single laptop or GPU. Dual-model support: `MODEL_NAME_HEAVY` for Critical/High findings.
*   **Interaction Layer:** `modules/ai_engine.py` orchestrates calls through `modules/inference_provider.py`, which by default talks HTTP to an externally-run `llama-server` process (`LlamaCppServerProvider`). Ollama/vLLM/SGLang/Atlas are also supported via the same provider abstraction.
*   **Compatibility Note:** Ternary Bonsai's vendor-specific GGUF architecture/quantization requires the [PrismML llama.cpp fork](https://github.com/PrismML-Eng/llama.cpp) — it will not load under Ollama or stock `llama-cpp-python`.
*   **Prompting Strategy:** Hardened JSON templates (`data/prompts.json`) enforce the "Senior Penetration Tester" persona, aggressively suppressing conversational filler and mandating CVSS/MITRE outputs.
*   **Streaming Execution:** AI inference uses Server-Sent Events (SSE) to prevent Streamlit UI freezes during generation.

---

## Slide 3: Local RAG Pipeline (Retrieval-Augmented Generation)
We rely on a robust RAG implementation to ground the 27B model against authoritative standards. RAG logic lives in `modules/rag_engine.py` (~400 lines extracted from ai_engine.py).
*   **Vector Database:** Qdrant (embedded mode, Rust-based) — chosen for native hybrid search and high performance. Replaced ChromaDB in v2.4.
*   **Embeddings:** `BAAI/bge-m3` — 1024-dim dense, 8192 token context, multilingual. Upgraded from `bge-large-en-v1.5`.
*   **Reranker:** `BAAI/bge-reranker-v2-m3` — 8192 token limit, reranks top-K candidates for improved relevance.
*   **Document Loaders:** Direct (pypdf, python-docx, lxml) — LangChain loader dependencies removed.
*   **Corpus:** NIST 800-53, MITRE ATT&CK, and CAPEC documentation stored natively inside the container.
*   **Retrieval:** Dense vector search via Qdrant → reranking → top-K chunks injected into the prompt context for the LLM.
*   **BM25 Index:** Eliminated — hybrid search handled natively by Qdrant + dense vectors.
*   **Configuration:** Pydantic Settings (type-safe, validated) replaces plain `os.getenv()` class attributes.

---

## Slide 4: Smart Chunking Logic (`NISTControlSplitter`)
Standard recursive character splitting breaks the rigid structure of NIST controls. We implemented semantic chunking.
*   **Regex Anchoring:** The chunker keys on standard compliance designations (e.g., `(?i)^([A-Z]{2}-\d+)\s+`).
*   **Integrity:** When the AI needs context for `AC-3`, the chunker ensures the control definition and its enhancements are delivered as a single coherent block, preventing hallucinated compliance mappings.

---

## Slide 5: Live Engagement Orchestration (CLIO)
ASCENSION is no longer just post-engagement. It is real-time.
*   **Ingestion:** `clio_client.py` provides resilient API connections with dead-letter queueing and exponential backoff.
*   **Concurrency:** `session_manager.py` utilizes atomic file swapping (`os.replace`) to ensure the Live Ops dashboard receives JSON updates without throwing Windows `[WinError 32]` lock contention faults.

---

## Slide 6: The AI Team Transition
As primary development ceases, your team is receiving a highly mature, heavily tested framework.
*   **Testing:** 341 automated tests verifying the pipeline.
*   **Scalability:** Ready to be adapted for other network architectures.
*   **Success Metrics:** ASCENSION provides a Director Dashboard that translates operational speed directly into ROI and Cost Savings.

**End of Deck.**
