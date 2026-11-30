# Project ASCENSION | RAG Pipeline Architecture

This document details the Retrieval-Augmented Generation (RAG) pipeline used to enhance AI responses with compliance framework knowledge.

## RAG Pipeline Overview

```mermaid
graph LR
    subgraph "Document Ingestion"
        INPUT[Policy Documents<br/>PDF, DOCX, TXT, CSV, HTML, Markdown]
        LOADER[Direct Loaders<br/>pypdf, python-docx, lxml]
        SPLITTER[NIST Control Splitter<br/>Semantic Chunking]
    end
    
    subgraph "Embedding Generation"
        EMBEDDER[HuggingFace<br/>BAAI/bge-m3]
        VECTORS[1024-dim Dense<br/>Embeddings]
    end
    
    subgraph "Vector Storage"
        QDRANT[(Qdrant<br/>Embedded Mode, Rust)]
        INDEX[Vector Index<br/>Hybrid Search]
    end
    
    subgraph "Query Processing"
        QUERY[User Query or<br/>Finding Description]
        QEMBED[Query Embedding<br/>BAAI/bge-m3]
        SEARCH[Dense Vector Search<br/>Top-K Retrieval]
        RERANK[Reranker<br/>BAAI/bge-reranker-v2-m3]
    end
    
    subgraph "Context Integration"
        CONTEXT[Retrieved Context<br/>NIST Controls + Metadata]
        PROMPT[Enhanced Prompt<br/>Context + Query]
        LLM[Ollama / pluggable backend<br/>configured LLM]
    end
    
    subgraph "Response"
        ANSWER[AI Response<br/>w/ Citations]
    end
    
    %% Ingestion Flow
    INPUT --> LOADER
    LOADER --> SPLITTER
    SPLITTER --> EMBEDDER
    EMBEDDER --> VECTORS
    VECTORS --> QDRANT
    QDRANT --> INDEX
    
    %% Query Flow
    QUERY --> QEMBED
    QEMBED --> SEARCH
    INDEX --> SEARCH
    SEARCH --> RERANK
    RERANK --> CONTEXT
    CONTEXT --> PROMPT
    PROMPT --> LLM
    LLM --> ANSWER
    
    style QDRANT fill:#51cf66,stroke:#2f9e44,color:#fff
    style RERANK fill:#fcc419,stroke:#e67700,color:#000
    style EMBEDDER fill:#4c6ef5,stroke:#364fc7,color:#fff
    style LLM fill:#ff6b6b,stroke:#c92a2a,color:#fff
```

## Pipeline Components

### 1. Document Ingestion

**Purpose**: Load compliance documents and policy files into the system.

**Supported Formats**:
- **PDF**: NIST 800-53, organizational policies (via pypdf)
- **DOCX**: Microsoft Word documents (via python-docx)
- **TXT**: Plain text compliance documents
- **HTML**: Web-based documentation (via lxml)
- **CSV**: Structured control mappings
- **Markdown**: Documentation and guides

**Implementation**: `modules/rag_engine.py:ingest_document()`

```python
def ingest_document(self, file_path):
    """Process various file formats and add to Qdrant."""
    # Uses direct loaders: pypdf, python-docx, lxml (no LangChain loaders)
```

### 2. Semantic Chunking

**Purpose**: Split documents while preserving semantic boundaries.

**NIST Control Splitter** (`NISTControlSplitter`):
- Detects NIST control headers (e.g., `AC-1`, `AC-2 (1)`)
- Ensures controls are not split mid-description
- Configurable chunk size (default: 1000 chars) and overlap (default: 200 chars)

**Implementation**: `modules/rag_engine.py:NISTControlSplitter`

```python
class NISTControlSplitter:
    """Splits text while respecting NIST Control boundaries."""
    def __init__(self, chunk_size=1000, chunk_overlap=200):
        self.control_pattern = re.compile(r'^\s*([A-Z]{2}-\d+(\s*\(\d+\))?)\s+', re.MULTILINE)
```

**Example**:
```
Input:  "AC-1 ACCESS CONTROL POLICY ... AC-2 ACCOUNT MANAGEMENT ..."
Output: Chunk 1: "AC-1 ACCESS CONTROL POLICY [complete description]"
        Chunk 2: "AC-2 ACCOUNT MANAGEMENT [complete description]"
```

### 3. Embedding Generation

**Model**: `BAAI/bge-m3` from HuggingFace
- **Dimensions**: 1024 (dense)
- **Max Context**: 8192 tokens (16x improvement over bge-large-en-v1.5's 512 tokens)
- **Multilingual**: Supports 100+ languages
- **Speed**: ~14ms per document on CPU
- **Optimized for**: Dense retrieval + semantic similarity search
- **Offline**: Runs locally, no API calls

**Why This Model**:
- 8192-token context handles full compliance control descriptions without truncation
- Multilingual capability for international security standards
- Dense+sparse hybrid capability (sparse handled natively by Qdrant)
- Production-proven for compliance document retrieval

### 4. Vector Storage

**Qdrant Configuration** (Embedded Mode, Rust-based):
- **Path**: `data/qdrant_db/` (configurable via `Config.VECTOR_DB_PATH`)
- **Mode**: Embedded (in-process, no separate server needed)
- **Persistence**: Automatic persistence to disk
- **Collection**: Single collection named `pentest_docs`
- **Hybrid Search**: Native support for dense vector search (BM25 index eliminated)

**Metadata Stored**:
- `source`: Original file path
- `chunk_id`: Sequential identifier
- `total_chunks`: Total number of chunks from source document

**Storage Implementation**: `modules/rag_engine.py` (Qdrant integration)

### 4a. Reranking

**Model**: `BAAI/bge-reranker-v2-m3`
- **Max Context**: 8192 tokens (matches embedding model context)
- **Purpose**: Re-scores top-K candidate chunks for improved relevance
- **Pipeline**: Qdrant returns initial candidates → reranker refines ranking → top results passed to LLM

### 5. Query Processing

**Similarity Search**:
- **Algorithm**: Cosine similarity on vector embeddings
- **Default K**: 6 most relevant chunks (as per CLAUDE.md)
- **Supported Formats**: PDF, TXT, CSV (verified)
- **Score Range**: 0.0 (no match) to 1.0 (perfect match)

**Search Implementation**: `modules/rag_engine.py:search_knowledge_base()`

```python
def search_knowledge_base(self, query_text, k=4):
    """Searches the knowledge base and returns structured results."""
    results = self.vectorstore.similarity_search_with_relevance_scores(query_text, k=k)
    return [{
        'content': doc.page_content,
        'source': doc.metadata.get('source', 'Unknown'),
        'score': score
    } for doc, score in results]
```

### 6. Context Integration

**Prompt Enhancement**:
1. Retrieve top-K relevant chunks from vector DB
2. Format context with source attribution
3. Inject context into system prompt
4. Emphasize control IDs for citation

**Enhanced Prompt Template**:
```
RELEVANT COMPLIANCE CONTEXT:
---
{chunk 1 content}
Source: {source 1}
---
{chunk 2 content}
Source: {source 2}
---

USER QUERY: {original query}

Based on the above compliance context, provide...
```

## RAG Query Flow

### Example: Finding NIST Control for SQL Injection

```mermaid
sequenceDiagram
    participant User
    participant UI as Analyst Workbench
    participant RAG as RAG Engine
    participant Embed as BAAI/bge-m3
    participant DB as Qdrant
    participant Rerank as bge-reranker-v2-m3
    participant LLM as Ollama (27B)
    
    User->>UI: Query: "SQL injection controls"
    UI->>RAG: search_knowledge_base("SQL injection")
    RAG->>Embed: Generate query embedding
    Embed-->>RAG: 1024-dim dense vector
    RAG->>DB: Dense vector search (k=10)
    DB-->>RAG: Top-10 candidate chunks
    RAG->>Rerank: Rerank candidates
    Rerank-->>RAG: [SI-10, SI-4, AC-3, SC-7] (reranked top-4)
    RAG->>RAG: Format context
    RAG->>LLM: Enhanced prompt + context
    LLM-->>RAG: "Based on NIST 800-53, SI-10..."
    RAG-->>UI: Response with citations
    UI-->>User: Display answer
```

## Performance Characteristics

| Operation | Time | Notes |
|-----------|------|-------|
| PDF Ingestion (100 pages) | ~8s | Including embedding generation |
| Query Embedding | ~14ms | CPU-based (M-series optimized) |
| Similarity Search (k=4) | ~50ms | From 500-chunk corpus |
| End-to-End RAG Query | ~3-5s | Including LLM response time |

## Cache and Optimization

### Embedding Cache
- **Location**: `modules/compliance.py` implements optional caching
- **Purpose**: Avoid re-computing embeddings for frequently queried controls
- **Invalidation**: Manual reset via `reset_knowledge_base()`

**Implementation**: `modules/compliance.py`

```python
# Compliance engine caches NIST embeddings on first load
# ~2s cache warmup, then <100ms lookups
```

### Knowledge Base Reset

**When to Reset**:
- Switching between client engagements (data isolation)
- Updating compliance framework versions
- Detecting corrupted vector DB

**Command**:
```python
ai_engine.reset_knowledge_base()  # Wipes Qdrant collection completely
```

## RAG Quality Assurance

### Testing Retrieved Context
Test the RAG pipeline without involving the LLM:

```python
results = ai_engine.search_knowledge_base("privilege escalation", k=4)
for r in results:
    print(f"Score: {r['score']:.3f} | Source: {r['source']}")
    print(f"Content: {r['content'][:200]}...")
```

### Expected Results
- **High relevance (>0.7)**: Exact control matches (e.g., "AC-6" for privilege escalation)
- **Medium relevance (0.4-0.7)**: Related controls
- **Low relevance (<0.4)**: Noisy results, consider increasing chunk overlap

## Integration Points

### UI Integration
- **Tab 2 (Analyst)**: "RAG Query Interface" expander
  - Direct search without LLM generation
  - Displays retrieved chunks with scores
  - Useful for validating compliance mappings

### Report Generation
- **Automatic**: Every `generate_report()` call includes RAG context
- **Override**: `temperature=0` for deterministic compliance citations

---

*For overall system architecture, see [System Overview](system_overview.md).*
