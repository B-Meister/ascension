"""
Config Module — Pydantic Settings-based Configuration for Project ASCENSION.

Type-safe, validated configuration management using pydantic-settings.
All settings are loaded from environment variables and .env file.

Benefits:
- Type safety: Automatic type conversion and validation at startup
- IDE support: Full autocompletion for all configuration values
- Secret masking: Sensitive values masked in logs via SecretStr
- Fail-fast: Invalid configuration fails at startup with clear errors
- Testability: Easy to override settings in tests without mocking os.environ

Usage:
    from modules.config import Config
"""

import os
from typing import Dict, List, Set, Tuple

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Compute base directory before class definition (same as original)
_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DATA_DIR = os.path.join(_BASE_DIR, "data")

# Initialize logger lazily to avoid circular imports
_logger = None


def _apply_offline_env_defaults() -> None:
    """Best-effort air-gap safety net, independent of how the app is started.

    `scripts/launcher.py` (used by Start.bat/start.sh) already forces Hugging Face
    offline mode once the embedding/reranker models are cached, but that only applies
    to the Streamlit process it spawns. Any other entry point -- `boot_ascension.*`,
    `streamlit run main.py` invoked directly, `run_console.py`, pytest, etc. -- imports
    this module (directly or transitively) before anything that touches Hugging Face
    Hub, so this is the single choke point to keep those entry points air-gap-safe too.

    If the embedding/reranker models are already cached locally (the normal state on a
    deployed, disconnected machine), this disables all Hugging Face Hub network calls
    so library code does not stall retrying an unreachable host. If nothing is cached
    yet, it does nothing, so a first run on a connected machine still downloads models
    normally. Set ASCENSION_ALLOW_NETWORK=1 to opt out entirely (e.g. to let a changed
    EMBEDDING_MODEL re-download on a connected machine even though older models are
    already cached).

    This also keeps local-only servers (llama-server, the embedded Qdrant store, etc.,
    all on 127.0.0.1) from being routed through a system/corporate HTTP(S) proxy, which
    would otherwise make every "local" call fail on a locked-down network.
    """
    # Always safe, regardless of ASCENSION_ALLOW_NETWORK: local-only servers must never
    # be routed through a configured proxy, or every "local" call fails.
    for var in ("NO_PROXY", "no_proxy"):
        hosts = {h for h in os.environ.get(var, "").split(",") if h}
        hosts.update({"127.0.0.1", "localhost", "::1"})
        os.environ[var] = ",".join(sorted(hosts))

    if os.environ.get("ASCENSION_ALLOW_NETWORK"):
        return

    hf_home = os.environ.get("HF_HOME") or os.path.join(
        os.path.expanduser("~"), ".cache", "huggingface"
    )
    hub_dir = os.path.join(hf_home, "hub")
    try:
        models_cached = os.path.isdir(hub_dir) and bool(os.listdir(hub_dir))
    except OSError:
        models_cached = False
    if models_cached:
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
        os.environ.setdefault("HF_DATASETS_OFFLINE", "1")


_apply_offline_env_defaults()


def _get_logger():
    """
    Lazy logger initialization to avoid circular imports.

    Args:
        None

    Returns:
        logging.Logger: The configured logger instance.

    Raises:
        None
    """
    global _logger
    if _logger is None:
        from modules.logger import get_logger

        _logger = get_logger("ascension.config")
    return _logger


def ensure_dirs(cfg) -> None:
    """
    Creates necessary application data and export directories upon boot.

    This function relies on `os.makedirs` with `exist_ok=True` to guarantee that the
    folder structure expected by the database, RAG engine, log monitors, and exporters
    is physically present before runtime operations commence. It also logs the resolved
    absolute paths.

    Args:
        cfg (Any): The instantiated Config settings object containing path configurations.

    Returns:
        None

    Raises:
        OSError: If there are permission issues preventing directory creation.
    """
    logger = _get_logger()
    if cfg.DATA_DIR:
        os.makedirs(cfg.DATA_DIR, exist_ok=True)
    if os.path.dirname(cfg.DB_PATH):
        os.makedirs(os.path.dirname(cfg.DB_PATH), exist_ok=True)
    if os.path.dirname(cfg.VECTOR_DB_PATH):
        os.makedirs(os.path.dirname(cfg.VECTOR_DB_PATH), exist_ok=True)
    if os.path.dirname(cfg.KB_DB_PATH):
        os.makedirs(os.path.dirname(cfg.KB_DB_PATH), exist_ok=True)
    if cfg.MONITORED_DIR:
        os.makedirs(cfg.MONITORED_DIR, exist_ok=True)
    if cfg.UPDATES_DIR:
        os.makedirs(cfg.UPDATES_DIR, exist_ok=True)

    if cfg.REDEYE_ENABLED:
        os.makedirs(cfg.REDEYE_EXPORT_DIR, exist_ok=True)

    logger.info(f"[*] Base Dir:      {cfg.BASE_DIR}")
    logger.info(f"[*] SQLite DB:     {cfg.DB_PATH}")
    logger.info(f"[*] Vector DB:     {cfg.VECTOR_DB_PATH}")
    logger.info(f"[*] KB DB:         {cfg.KB_DB_PATH}")
    logger.info(f"[*] Monitored Dir: {cfg.MONITORED_DIR}")
    logger.info(f"[*] Updates Dir:   {cfg.UPDATES_DIR}")
    if cfg.REDEYE_ENABLED:
        logger.info(f"[*] RedEye Dir:    {cfg.REDEYE_EXPORT_DIR}")
    logger.info("-------------------------------\n")


class _ConfigSettings(BaseSettings):
    """
    Central configuration for Project ASCENSION.

    All settings are loaded from environment variables and .env file.
    Type conversion and validation happen automatically at instantiation.
    This class inherits from `pydantic_settings.BaseSettings` to ensure type-safe
    and robust configuration management.
    """

    model_config = SettingsConfigDict(
        env_file=os.path.join(_BASE_DIR, ".env"),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",  # Ignore unknown env vars
    )

    # --- STATIC PATHS (computed, not from env) ---
    BASE_DIR: str = Field(default=_BASE_DIR)
    DATA_DIR: str = Field(default=_DATA_DIR)

    # --- AI CONFIGURATION ---
    INFERENCE_ENGINE: str = Field(
        default="llamacpp_server",
        description=(
            "Inference backend: 'ollama', 'atlas', 'vllm', 'sglang', 'llamacpp', or "
            "'llamacpp_server'. Defaults to 'llamacpp_server' because Ternary Bonsai 27B "
            "uses a vendor-specific GGUF architecture/quantization that only loads under "
            "the PrismML llama.cpp fork's 'llama-server' — not under Ollama or stock "
            "llama-cpp-python. See LLAMACPP_SERVER_ENDPOINT."
        ),
    )
    INFERENCE_ENGINE_FALLBACK: str = Field(
        default="",
        description="Fallback backend if the primary one fails to initialize or is unreachable. "
        "Empty by default: this deployment is configured for Ternary Bonsai 27B exclusively "
        "(via 'llamacpp_server'), with no automatic fallback to Ollama or any other engine. "
        "If 'llama-server' is unreachable, requests fail clearly instead of silently routing "
        "to a different model. Set to 'ollama' (or another engine) only if you intentionally "
        "want a fallback.",
    )
    FP8_ENABLED: bool = Field(
        default=True,
        description="Enable FP8 precision when supported (SGLang/Atlas/vLLM) for Blackwell optimization",
    )
    NVFP4_ENABLED: bool = Field(
        default=False,
        description="Enable NVFP4 precision when supported (Atlas) for GB10 Blackwell optimization",
    )
    VLLM_ENDPOINT: str = Field(
        default="http://localhost:8000/v1", description="vLLM API endpoint URL"
    )
    ATLAS_ENDPOINT: str = Field(
        default="http://localhost:8080/v1",
        description="Atlas inference engine endpoint (purpose-built for GB10 Blackwell)",
    )
    ATLAS_API_KEY: str = Field(
        default="",
        description="API key for Atlas engine (empty for local unauthenticated access)",
    )
    SGLANG_ENDPOINT: str = Field(
        default="http://localhost:30000/v1",
        description="SGLang server endpoint (best for RAG/agentic workloads)",
    )
    LLAMACPP_MODEL_PATH: str = Field(
        default=os.path.join(_DATA_DIR, "models", "llama-3-70b.gguf"),
        description=(
            "Path to a GGUF model file for the IN-PROCESS 'llamacpp' engine "
            "(llama-cpp-python / stock llama.cpp kernels only). Vendor-fork-only "
            "builds such as Ternary Bonsai 27B will NOT load through this path — "
            "use 'llamacpp_server' + LLAMACPP_SERVER_ENDPOINT instead."
        ),
    )
    LLAMACPP_FLASH_ATTENTION: bool = Field(
        default=True,
        description="Enable Flash Attention in llama.cpp (significant speedup)",
    )
    LLAMACPP_KV_CACHE_TYPE: str = Field(
        default="q8_0",
        description="KV cache quantization for llama.cpp: 'f16', 'q8_0', or 'q4_0'",
    )
    LLAMACPP_SERVER_ENDPOINT: str = Field(
        default="http://localhost:8080/v1",
        description=(
            "OpenAI-compatible endpoint for an externally-run `llama-server` process "
            "(e.g. the PrismML llama.cpp fork serving Ternary Bonsai 27B). The server "
            "must be started separately — see README.md / CLAUDE.md for the build and "
            "launch commands. Default port matches `llama-server`'s default (8080)."
        ),
    )
    # Optional second, genuinely-smaller model served by its own `llama-server`
    # on a different port -- fits entirely in a small GPU's VRAM (unlike Bonsai
    # 27B) for a large speed win on low-VRAM hardware, at the cost of using a
    # smaller, non-specialized model. Selectable from the sidebar; Bonsai 27B
    # remains the default.
    FAST_MODEL_NAME: str = Field(
        default="Qwen2.5-3B-Fast",
        description="Alias of the fast/small model served by FAST_MODEL_ENDPOINT.",
    )
    FAST_MODEL_ENDPOINT: str = Field(
        default="http://localhost:8081/v1",
        description=(
            "OpenAI-compatible endpoint for a second, separately-started "
            "`llama-server` serving a small model (e.g. Qwen2.5-3B) that fits "
            "entirely in VRAM on GPUs too small for Bonsai 27B."
        ),
    )
    BONSAI_MODEL_DIR: str = Field(
        default=os.path.join(_BASE_DIR, "Ternary"),
        description=(
            "Directory containing the Ternary Bonsai 27B GGUF files (language model, "
            "DSpark speculative-decoding drafter, and mmproj vision-tower weights). "
            "Not read directly by this application — it documents where to point the "
            "external `llama-server -m ...` command referenced by LLAMACPP_SERVER_ENDPOINT."
        ),
    )
    BONSAI_MODEL_FILE: str = Field(
        default="Ternary-Bonsai-27B-PQ2_0.gguf",
        description=(
            "Primary language-model GGUF filename within BONSAI_MODEL_DIR to load with "
            "`llama-server -m`. Use the PQ2_0 (group-128) file when running the PrismML "
            "llama.cpp fork directly; see README.md for why stock llama.cpp/Ollama cannot "
            "load this architecture."
        ),
    )
    MODEL_NAME: str = Field(
        default="Ternary-Bonsai-27B",
        description=(
            "Primary LLM model for report generation. Served via an externally-run "
            "llama-server process (see LLAMACPP_SERVER_ENDPOINT / BONSAI_MODEL_DIR); "
            "this name is informational for a single-model llama-server (which ignores "
            "the 'model' field in requests) but is required if pointing at a multi-model "
            "router (e.g. vLLM/SGLang) instead."
        ),
    )
    MODEL_NAME_HEAVY: str = Field(
        default="Ternary-Bonsai-27B",
        description="Heavy model for Critical/High findings. "
        "Leave empty to use MODEL_NAME for all.",
    )
    MODEL_NAME_LIGHT: str = Field(
        default="hf.co/unsloth/gemma-4-E4B-it-qat-GGUF:UD-Q4_K_XL",
        description="Light model for Low/Info findings to accelerate Swarm mode. "
        "Leave empty to use MODEL_NAME for all.",
    )
    MODEL_NAME_VISION: str = Field(
        default="hf.co/unsloth/Qwen3-VL-30B-A3B-Thinking-GGUF:UD-Q8_K_XL",
        description="The vision model to use for image processing.",
    )
    MODEL_NAME_FALLBACK: str = Field(
        default="hf.co/unsloth/gemma-4-E4B-it-qat-GGUF:UD-Q4_K_XL",
        description="The fallback model to use if the primary model times out or fails.",
    )
    MODEL_NAME_CODER: str = Field(
        default="qwen2.5-coder-32b",
        description="The coding model used for generating exploit scripts and code-heavy tasks.",
    )
    MODEL_NAME_CLOUD: str = Field(
        default="hf.co/unsloth/gemma-4-E4B-it-qat-GGUF",
        description="The specialized model for Cloud/AWS/Azure environments.",
    )
    MODEL_NAME_WEB: str = Field(
        default="gemma2:9b",
        description="The specialized model for Web App/OWASP vulnerabilities.",
    )
    MODEL_NAME_IOT: str = Field(
        default="phi3:14b",
        description="The specialized model for IoT/Hardware vulnerabilities.",
    )
    EMBEDDING_MODEL: str = Field(
        default="BAAI/bge-m3",
        description="Embedding model for RAG vector search",
    )
    EMBEDDING_USE_SPARSE: bool = Field(
        default=True,
        description="Enable sparse vector output from BGE-M3 for native hybrid search",
    )

    # Rate Limiting
    OLLAMA_MAX_REQUESTS_PER_MINUTE: int = Field(default=10, ge=1)
    AI_RATE_LIMITER_TIMEOUT: float = Field(default=60.0, ge=1.0)
    AI_RATE_LIMITER_WINDOW: int = Field(default=60, ge=1)
    AI_RATE_LIMITER_SLEEP: float = Field(default=0.5, ge=0.0)

    # HTTP read timeout (seconds) for the OpenAI-compatible clients used by
    # VLLMProvider/AtlasProvider/SGLangProvider/LlamaCppServerProvider. The
    # `openai` library's own default (600s) is comfortably long enough for
    # GPU-served models, but a CPU-only, low-VRAM box running a 27B-class model
    # (e.g. this deployment's Ternary Bonsai target hardware without enough
    # VRAM to offload it) can run at only a few tokens/sec, so even a single
    # bounded-at-4096-token generation can legitimately take 15-20+ minutes --
    # longer than the library default. Without a larger timeout here, such a
    # call times out client-side, @retry_inference() blindly retries the exact
    # same slow request up to 3x, and it never actually succeeds.
    AI_HTTP_CLIENT_TIMEOUT: float = Field(default=1800.0, ge=30.0)

    # Ollama Performance Tuning
    OLLAMA_NUM_CTX: int = Field(
        default=65536, description="Context window for standard generation"
    )
    OLLAMA_NUM_CTX_LARGE: int = Field(
        default=131072, description="Context window for RAG-heavy queries"
    )
    OLLAMA_KEEP_ALIVE: str = Field(
        default="120m", description="Duration to keep model loaded in memory"
    )
    OLLAMA_KV_CACHE_TYPE: str = Field(
        default="fp8",
        description="KV cache quantization type for Ollama: 'f16', 'fp8', 'q8_0', or 'q4_0'. "
        "fp8 utilizes native NVFP4/FP8 acceleration on Blackwell GPUs, reducing VRAM by ~50% for long contexts while maximizing throughput.",
    )
    OLLAMA_FLASH_ATTENTION: bool = Field(
        default=True,
        description="Enable Flash Attention in Ollama for faster inference",
    )

    # Model Generation Parameters
    AI_THINKING_ENABLED: bool = Field(default=True)
    AI_THINKING_SEVERITY_THRESHOLD: str = Field(default="Medium")
    AI_REPEAT_PENALTY: float = Field(default=1.1, ge=1.0, le=2.0)
    AI_TOP_K: int = Field(default=40, ge=1)
    AI_TOP_P: float = Field(default=0.9, ge=0.0, le=1.0)
    AI_NUM_PREDICT: int = Field(default=-1)
    AI_CONNECTION_CHECK_TTL: int = Field(default=60, ge=1)
    AI_TEMPERATURE: float = Field(default=0.3, ge=0.0, le=2.0)
    AI_THINKING_BUDGET: int = Field(
        default=4096, description="Max thinking tokens for generation"
    )
    AI_SHOW_THINKING: bool = Field(default=True, description="Show reasoning in UI")
    DYNAMIC_MOE_ENABLED: bool = Field(
        default=False,
        description="Enable dynamic Mixture of Experts routing via Judge model",
    )

    # Semantic Cache
    SEMANTIC_CACHE_ENABLED: bool = Field(
        default=False,
        description="Enable semantic caching to skip redundant LLM calls for similar queries",
    )
    ACTIVE_SEMANTIC_ROUTING_ENABLED: bool = Field(
        default=False,
        description="Enable Active Semantic Routing (disabled by default)",
    )

    # Query Expansion
    QUERY_EXPANSION_MODE: str = Field(
        default="none",
        description="Query expansion mode for RAG: 'none', 'multi_query', or 'step_back'",
    )

    # --- RAG CONFIGURATION ---
    RAG_CHUNK_SIZE_NIST: int = Field(default=4000, ge=100)
    RAG_CHUNK_SIZE_DEFAULT: int = Field(default=2000, ge=100)
    RAG_CHUNK_OVERLAP: int = Field(default=200, ge=0)
    RAG_SEARCH_K: int = Field(default=4, ge=1)
    RAG_QUERY_K: int = Field(default=6, ge=1)

    # CRAG (Corrective RAG) Configuration
    CRAG_ENABLED: bool = Field(
        default=True, description="Enable Corrective RAG evaluator"
    )
    CRAG_MIN_CONFIDENCE: float = Field(
        default=0.7,
        ge=0.0,
        le=1.0,
        description="Minimum confidence score for RAG context",
    )

    # HyDE (Hypothetical Document Embeddings) Configuration
    HYDE_ENABLED: bool = Field(
        default=False,
        description="Enable HyDE to generate hypothetical answers before vector search to improve recall.",
    )
    RAG_USE_SELF_QUERY: bool = Field(
        default=True, description="Uses LLM to extract metadata filters"
    )
    CONTEXT_COMPRESSION_ENABLED: bool = Field(
        default=False,
        description="Compress context chunks using LLM before feeding to generator",
    )

    # Parent-Child Hierarchical RAG Settings
    RAG_USE_PARENT_CHILD: bool = Field(
        default=True,
        description="Enable Parent-Child chunking and retrieval in RAGEngine",
    )
    RAG_PARENT_CHUNK_SIZE: int = Field(
        default=2000,
        ge=100,
        description="Parent chunk size for hierarchical RAG",
    )
    RAG_CHILD_CHUNK_SIZE: int = Field(
        default=400, ge=10, description="Child chunk size for hierarchical RAG"
    )

    # Hybrid Search Configuration
    HYBRID_SEARCH_ENABLED: bool = Field(default=True)
    BM25_WEIGHT: float = Field(default=0.4, ge=0.0, le=1.0)
    VECTOR_WEIGHT: float = Field(default=0.6, ge=0.0, le=1.0)
    RAG_INITIAL_K: int = Field(default=20, ge=1)
    RAG_FINAL_K: int = Field(default=5, ge=1)

    # Reranker Configuration
    RERANKER_ENABLED: bool = Field(default=True)
    RERANKER_MODEL: str = Field(
        default="BAAI/bge-reranker-base",
        description="Reranker model for scoring retrieved documents",
    )
    RERANKER_TYPE: str = Field(
        default="cross-encoder",
        description="Reranker type: 'cross-encoder' or 'decoder' (for Qwen3-Reranker)",
    )

    # Contextual Chunking & Query Expansion
    CONTEXTUAL_CHUNKING_ENABLED: bool = Field(
        default=False,
        description="Enable contextual chunking for better RAG retrieval",
    )
    PARENT_DOC_RETRIEVAL_ENABLED: bool = Field(
        default=True,
        description="Enable parent-document retrieval to return larger chunks to the LLM",
    )

    # --- SECURITY CONFIGURATION ---
    HTML_ALLOWED_TAGS: List[str] = Field(
        default=[
            "p",
            "br",
            "strong",
            "em",
            "b",
            "i",
            "u",
            "code",
            "pre",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "ul",
            "ol",
            "li",
            "table",
            "thead",
            "tbody",
            "tr",
            "th",
            "td",
            "blockquote",
            "a",
            "span",
            "div",
            "hr",
        ]
    )
    HTML_ALLOWED_ATTRIBUTES: Dict[str, List[str]] = Field(
        default={
            "a": ["href", "title"],
            "code": ["class"],
            "pre": ["class"],
            "span": ["class"],
            "div": ["class"],
        }
    )

    # --- DATABASE PATHS ---
    DB_PATH: str = Field(default=os.path.join(_DATA_DIR, "pentest.db"))
    DB_MAX_RETRIES: int = Field(default=3, ge=1)
    DB_RETRY_DELAY: int = Field(default=1, ge=0)
    VECTOR_DB_PATH: str = Field(default=os.path.join(_DATA_DIR, "qdrant_db"))
    VECTOR_DB_BACKEND: str = Field(
        default="qdrant", description="Vector DB backend: 'qdrant' only"
    )
    QDRANT_COLLECTION_NAME: str = Field(
        default="ascension_rag", description="Qdrant collection name"
    )
    QDRANT_DENSE_VECTOR_NAME: str = Field(
        default="dense",
        description="Named vector key for dense embeddings in Qdrant",
    )
    QDRANT_SPARSE_VECTOR_NAME: str = Field(
        default="sparse",
        description="Named vector key for sparse embeddings in Qdrant",
    )
    QDRANT_FUSION_METHOD: str = Field(
        default="rrf",
        description="Fusion method for hybrid search: 'rrf' (Reciprocal Rank Fusion)",
    )
    QDRANT_ALLOW_REBUILD: bool = Field(
        default=False,
        description="Allow automatic rebuilding of Qdrant collection on schema mismatch",
    )
    ALLOW_TRUST_REMOTE_CODE: bool = Field(
        default=False,
        description="Allow trust_remote_code for model loading (strictly disabled by default for air-gap)",
    )
    RAG_RELEVANCE_THRESHOLD: float = Field(
        default=0.4,
        ge=0.0,
        le=1.0,
        description="Minimum relevance threshold for RAG context retrieval",
    )
    KB_VERSION: str = Field(
        default="1.0",
        description="Knowledge base version string for cache key isolation",
    )

    # --- KNOWLEDGE BASE CONFIGURATION ---
    KB_DB_PATH: str = Field(
        default=os.path.join(_DATA_DIR, "knowledge_base.db"),
        description="SQLite database path for Knowledge Base metadata",
    )
    KB_AUTO_SUMMARY: bool = Field(
        default=True,
        description="Automatically generate AI summaries on document ingestion",
    )
    KB_SUMMARY_MAX_CHARS: int = Field(
        default=500,
        ge=100,
        description="Maximum characters for AI-generated document summaries",
    )
    KB_FTS_WEIGHT: float = Field(
        default=0.4,
        ge=0.0,
        le=1.0,
        description="Weight for FTS5 keyword search in hybrid mode",
    )
    KB_VECTOR_WEIGHT: float = Field(
        default=0.6,
        ge=0.0,
        le=1.0,
        description="Weight for vector similarity search in hybrid mode",
    )
    KB_RRF_K: int = Field(
        default=60,
        ge=1,
        description="RRF fusion constant (higher = less impact of rank position)",
    )
    KB_DEFAULT_CATEGORIES: List[str] = Field(
        default=[
            "Compliance Frameworks",
            "Vulnerability Research",
            "Exploit Techniques",
            "Internal Policies",
            "Threat Intelligence",
            "Remediation Guides",
            "Tool Documentation",
            "Engagement Notes",
        ],
        description="Default document categories for the Knowledge Base",
    )
    KB_MAX_RESULTS: int = Field(
        default=20,
        ge=1,
        description="Maximum search results to return in Knowledge Base queries",
    )
    KB_SEARCH_MODE: str = Field(
        default="hybrid",
        description="Search mode: 'hybrid', 'keyword', or 'semantic'",
    )

    # --- ADDITIONAL PATHS ---
    COMPLIANCE_DIR: str = Field(default=os.path.join(_DATA_DIR, "compliance"))
    PROMPTS_PATH: str = Field(default=os.path.join(_DATA_DIR, "prompts.json"))
    REMEDIATION_TIMES_PATH: str = Field(
        default=os.path.join(_DATA_DIR, "remediation_times.json")
    )
    TEMPLATES_DIR: str = Field(default=os.path.join(_BASE_DIR, "templates"))

    # Live Feed
    LIVE_FEED_PATH: str = Field(default=os.path.join(_DATA_DIR, "live_feed.json"))
    LIVE_FEED_MAX_ENTRIES: int = Field(default=50)

    # File Monitoring
    MONITORED_DIR: str = Field(default=os.path.join(_DATA_DIR, "monitored"))
    FILE_MONITOR_STABILIZATION_DELAY: float = Field(default=2.0)
    MAX_PARSED_SCANS: int = Field(default=50)

    # External Data Sources
    EXPLOITDB_PATH: str = Field(default=os.path.join(_DATA_DIR, "exploitdb"))
    EXPLOITDB_CSV: str = Field(
        default=os.path.join(_DATA_DIR, "exploitdb", "files_exploits.csv")
    )
    UPDATES_DIR: str = Field(default=os.path.join(_DATA_DIR, "updates"))

    # --- ROI & EFFICIENCY METRICS ---
    HOURLY_RATE: float = Field(
        default=200.0, ge=0.0, description="Consultant hourly rate (USD)"
    )
    SEVERITY_HOURS: Dict[str, float] = Field(
        default={
            "Critical": 8.0,
            "High": 4.0,
            "Medium": 2.0,
            "Low": 1.0,
            "Info": 0.5,
        }
    )
    MANUAL_HOURS_PER_REPORT: float = Field(default=4.0, ge=0.0)
    AI_HOURS_PER_REPORT: float = Field(default=0.08, ge=0.0)

    # Severity color mapping
    SEVERITY_COLORS: Dict[str, str] = Field(
        default={
            "Critical": "#8B0000",
            "High": "#FF0000",
            "Medium": "#FFA500",
            "Low": "#FFD700",
            "Info": "#4682B4",
        }
    )

    # --- DASHBOARD & UI CONFIGURATION ---
    WORKDAY_HOURS: float = Field(default=8.0)
    ANNUAL_TESTS_ESTIMATE: int = Field(default=50)
    SPARKLINE_POINTS: int = Field(default=7)
    DEFAULT_PROGRAM_NAME: str = Field(default="Cyber Storm 2025")
    DEFAULT_CONTRACT_ID: str = Field(default="CTR-25-001")

    EFFICIENCY_TOOLS: List[Dict] = Field(
        default=[
            {
                "name": "AI Report Generator",
                "icon": "zap",
                "deployed": "Q2 2023",
                "bar_pct": 95,
                "hours_saved": "15h",
                "status": "ACTIVE",
            },
            {
                "name": "Compliance Auto-Mapper",
                "icon": "file-text",
                "deployed": "Q3 2023",
                "bar_pct": 85,
                "hours_saved": "6h",
                "status": "ACTIVE",
            },
            {
                "name": "Remediation Knowledge Base",
                "icon": "wrench",
                "deployed": "Q1 2024",
                "bar_pct": 90,
                "hours_saved": "5h",
                "status": "ACTIVE",
            },
            {
                "name": "CLIO Dashboard Integration",
                "icon": "monitor",
                "deployed": "Q4 2023",
                "bar_pct": 100,
                "hours_saved": "4h",
                "status": "ACTIVE",
            },
            {
                "name": "CVSS Auto-Calculator",
                "icon": "calculator",
                "deployed": "Q2 2024",
                "bar_pct": 75,
                "hours_saved": "2h",
                "status": "ACTIVE",
            },
            {
                "name": "ATT&CK Auto-Mapper",
                "icon": "target",
                "deployed": "Q3 2024",
                "bar_pct": 50,
                "hours_saved": "2h",
                "status": "BETA",
            },
        ]
    )

    # --- PARSER CONFIGURATION ---
    PARSER_CONTEXT_MAX_CHARS: int = Field(default=4000)
    PARSER_HEURISTICS: Dict[str, List[str]] = Field(
        default={
            "Critical": [
                "rce",
                "remote code execution",
                "system takeover",
                "root access",
            ],
            "High": [
                "sql injection",
                "sqli",
                "xss",
                "cross-site scripting",
                "privilege escalation",
                "denial of service",
                "exploit",
                "vulnerable",
            ],
            "Medium": [
                "weak encryption",
                "ssl",
                "tls",
                "auth",
                "configuration",
                "information disclosure",
                "directory listing",
            ],
        }
    )

    # --- SESSION MANAGEMENT ---
    MAX_SESSION_FILE_SIZE: int = Field(default=10 * 1024 * 1024)
    MAX_SESSION_ITEM_SIZE: int = Field(default=5 * 1024 * 1024)

    # --- LIVE CONSOLE ---
    # Standalone local web interface (console/) for interactive AI chat, a
    # recordable browser-based terminal, and generating reports directly from
    # a recorded session. Must remain bound to localhost — it executes
    # whatever shell command the caller submits (see console/backend/session_recorder.py).
    CONSOLE_HOST: str = Field(
        default="127.0.0.1",
        description="Bind address for the Live Console server. Must stay 127.0.0.1 (localhost-only).",
    )
    CONSOLE_PORT: int = Field(default=8799, description="TCP port for the Live Console server.")
    CONSOLE_RECORDING_MAX_COMMANDS: int = Field(
        default=500, ge=1, description="Maximum commands retained in Live Console history per process."
    )
    CONSOLE_EXEC_TIMEOUT: int = Field(
        default=600, ge=1, description="Maximum seconds a single Live Console terminal command may run."
    )
    CONSOLE_DEBUG_EVENTS_MAX: int = Field(
        default=200, ge=1, description="Maximum AI Debug panel events retained in memory."
    )

    # --- EXPLOIT RUNNER ---
    EXPLOIT_PACING_DELAY: int = Field(default=1)
    EXPLOIT_TIMEOUT: int = Field(default=10)
    EXPLOIT_SOCK_TIMEOUT: int = Field(default=2)

    # --- SIMULATION ---
    SIMULATION_IPS: List[str] = Field(
        default=["10.0.0.5", "192.168.1.105", "172.16.0.4", "External_C2_IP"]
    )
    SIMULATION_SLEEP_INTERVAL: Tuple[int, int] = Field(default=(2, 6))
    SIMULATION_LOG_LIMIT: int = Field(default=50)
    SIMULATION_SUCCESS_RATE: float = Field(default=0.7, ge=0.0, le=1.0)

    # --- INGESTOR ---
    INGESTOR_WAIT_DELAY: int = Field(default=5)

    # --- SECURITY LIMITS ---
    MAX_SCAN_FILE_SIZE: int = Field(default=100 * 1024 * 1024)
    MAX_POLICY_FILE_SIZE: int = Field(default=50 * 1024 * 1024)

    # --- CLIO INTEGRATION ---
    CLIO_ENABLED: bool = Field(default=False)
    CLIO_ENDPOINT: str = Field(default="")
    CLIO_API_KEY: str = Field(default="")
    CLIO_BATCH_SIZE: int = Field(default=10)
    CLIO_FLUSH_INTERVAL: int = Field(default=30)
    CLIO_USER_AGENT: str = Field(default="ASCENSION/2.4")
    CLIO_TIMEOUT_CONNECT: int = Field(default=5)
    CLIO_TIMEOUT_READ: int = Field(default=10)
    CLIO_BUFFER_SIZE: int = Field(default=1000)
    CLIO_DLQ_SIZE: int = Field(default=100)
    CLIO_SOURCE_NAME: str = Field(default="ASCENSION")

    # --- GHOSTWRITER INTEGRATION ---
    # NOTE: Reserved for future use. The client implementation
    # (modules/ghostwriter_client.py) currently lives in `_archive/modules/`
    # and is not imported anywhere in the active codebase, so these flags
    # have no runtime effect until that client is restored to `modules/`
    # and wired into a dispatcher. Kept here (default-disabled) so the
    # schema is ready for re-activation without a breaking config change.
    GHOSTWRITER_ENABLED: bool = Field(default=False)
    GHOSTWRITER_URL: str = Field(default="")
    GHOSTWRITER_API_TOKEN: str = Field(default="")
    GHOSTWRITER_PROJECT_ID: str = Field(default="")
    GHOSTWRITER_TIMEOUT: int = Field(default=30)
    GHOSTWRITER_SYNC_FINDINGS: bool = Field(default=True)
    GHOSTWRITER_SYNC_OBSERVATIONS: bool = Field(default=False)

    # --- VECTR INTEGRATION ---
    # NOTE: Reserved for future use — see GHOSTWRITER note above.
    # modules/vectr_client.py currently lives in `_archive/modules/`.
    VECTR_ENABLED: bool = Field(default=False)
    VECTR_URL: str = Field(default="")
    VECTR_API_KEY: str = Field(default="")
    VECTR_ASSESSMENT_ID: str = Field(default="")
    VECTR_CAMPAIGN_ID: str = Field(default="")
    VECTR_TIMEOUT: int = Field(default=30)
    VECTR_TRACK_OUTCOMES: bool = Field(default=True)

    # --- REDEYE INTEGRATION ---
    # NOTE: Reserved for future use — see GHOSTWRITER note above.
    # modules/redeye_exporter.py currently lives in `_archive/modules/`.
    REDEYE_ENABLED: bool = Field(default=False)
    REDEYE_EXPORT_DIR: str = Field(default=os.path.join(_DATA_DIR, "redeye_exports"))
    REDEYE_CAMPAIGN_NAME: str = Field(default="ASCENSION_Export")
    REDEYE_AUTO_EXPORT: bool = Field(default=False)
    MODEL_PULL_AUTO: bool = Field(default=True)

    # --- ACTION LOGGING ---
    # NOTE: Reserved for future use — see GHOSTWRITER note above.
    # modules/action_logger.py currently lives in `_archive/modules/`.
    ACTION_LOGGING_ENABLED: bool = Field(default=False)
    ACTION_LOG_PATH: str = Field(default=os.path.join(_DATA_DIR, "action_log.json"))
    ACTION_LOG_MAX_ENTRIES: int = Field(default=10000)
    ACTION_LOG_INCLUDE_AI: bool = Field(default=True)
    ACTION_LOG_INCLUDE_EXPORTS: bool = Field(default=True)
    ACTION_LOG_INCLUDE_SCANS: bool = Field(default=True)

    # --- BRIDGE CONFIGURATION ---
    BRIDGE_MAX_EVENT_TYPE_LEN: int = Field(default=100)
    BRIDGE_MAX_DETAIL_LEN: int = Field(default=1000)
    BRIDGE_MAX_STATUS_LEN: int = Field(default=50)
    BRIDGE_MAX_SOURCE_LEN: int = Field(default=100)
    BRIDGE_ALLOWED_STATUSES: Set[str] = Field(
        default={
            "DETECTED",
            "ALERT",
            "BYPASSED",
            "BLOCKED",
            "PENDING",
            "REMEDIATED",
        }
    )

    # --- SHARED LIMITS ---
    MAX_DETAIL_LEN: int = Field(default=1000)

    # --- AUTO-SAVE ---
    AUTO_SAVE_ENABLED: bool = Field(default=True)
    AUTO_SAVE_INTERVAL: int = Field(default=60)

    # --- WORD EXPORT ---
    WORD_REPORT_TITLE: str = Field(default="SECURITY ASSESSMENT REPORT")
    WORD_REPORT_FOOTER: str = Field(
        default="Confidential Security Document. Generated by Project ASCENSION."
    )

    # --- SEVERITY LEVELS (Constant References) ---
    SEVERITY_CRITICAL: str = Field(default="Critical")
    SEVERITY_HIGH: str = Field(default="High")
    SEVERITY_MEDIUM: str = Field(default="Medium")
    SEVERITY_LOW: str = Field(default="Low")
    SEVERITY_INFO: str = Field(default="Info")

    # --- PER-TEST LIFECYCLE BASELINES ---
    BASELINE_REPORT_WRITING: float = Field(default=24.0)
    BASELINE_REMEDIATION_DEV: float = Field(default=16.0)
    BASELINE_COMPLIANCE_MAPPING: float = Field(default=8.0)
    BASELINE_REVIEW_QA: float = Field(default=6.0)

    CURRENT_REPORT_WRITING: float = Field(default=9.0)
    CURRENT_REMEDIATION_DEV: float = Field(default=8.0)
    CURRENT_COMPLIANCE_MAPPING: float = Field(default=2.0)
    CURRENT_REVIEW_QA: float = Field(default=3.0)

    TESTS_PER_CONTRACT: int = Field(default=4)

    # --- SCHEDULE/DELIVERY BASELINES ---
    SCHEDULE_BASELINE_DRAFT: int = Field(default=10)
    SCHEDULE_BASELINE_FINAL: int = Field(default=15)
    SCHEDULE_BASELINE_REMEDIATION: int = Field(default=12)
    SCHEDULE_BASELINE_CLOSE: int = Field(default=20)
    SCHEDULE_CURRENT_DRAFT: int = Field(default=4)
    SCHEDULE_CURRENT_FINAL: int = Field(default=7)
    SCHEDULE_CURRENT_REMEDIATION: int = Field(default=5)
    SCHEDULE_CURRENT_CLOSE: int = Field(default=10)

    # --- REPORT COMPONENT BREAKDOWN ---
    REPORT_BREAKDOWN: Dict[str, Dict[str, float]] = Field(
        default={
            "Executive Summary": {"before": 2.0, "after": 0.5},
            "Technical Findings": {"before": 8.0, "after": 3.0},
            "Remediation Section": {"before": 6.0, "after": 2.0},
            "Compliance Mapping": {"before": 4.0, "after": 1.0},
            "Appendices": {"before": 4.0, "after": 2.5},
        }
    )

    # --- MITRE ATT&CK TACTIC-TECHNIQUE MAPPING ---
    MITRE_TACTIC_MAP: Dict[str, Tuple[str, str]] = Field(
        default={
            # Initial Access
            "T1190": ("Initial Access", "Exploit Public-Facing Application"),
            "T1133": ("Initial Access", "External Remote Services"),
            "T1566": ("Initial Access", "Phishing"),
            "T1566.001": ("Initial Access", "Spearphishing Attachment"),
            "T1566.002": ("Initial Access", "Spearphishing Link"),
            # Execution
            "T1059": ("Execution", "Command and Scripting Interpreter"),
            "T1059.001": ("Execution", "PowerShell"),
            "T1059.003": ("Execution", "Windows Command Shell"),
            "T1059.004": ("Execution", "Unix Shell"),
            "T1059.007": ("Execution", "JavaScript"),
            "T1203": ("Execution", "Exploitation for Client Execution"),
            # Persistence
            "T1053": ("Persistence", "Scheduled Task/Job"),
            "T1053.005": ("Persistence", "Scheduled Task"),
            "T1547": ("Persistence", "Boot or Logon Autostart Execution"),
            "T1547.001": ("Persistence", "Registry Run Keys"),
            "T1136": ("Persistence", "Create Account"),
            "T1136.001": ("Persistence", "Local Account"),
            # Privilege Escalation
            "T1068": (
                "Priv Escalation",
                "Exploitation for Privilege Escalation",
            ),
            "T1548": ("Priv Escalation", "Abuse Elevation Control Mechanism"),
            "T1548.002": ("Priv Escalation", "Bypass User Access Control"),
            "T1134": ("Priv Escalation", "Access Token Manipulation"),
            "T1134.001": ("Priv Escalation", "Token Impersonation"),
            # Defense Evasion
            "T1562": ("Defense Evasion", "Impair Defenses"),
            "T1562.001": ("Defense Evasion", "Disable or Modify Tools"),
            "T1070": ("Defense Evasion", "Indicator Removal"),
            "T1070.004": ("Defense Evasion", "File Deletion"),
            "T1027": ("Defense Evasion", "Obfuscated Files or Information"),
            # Credential Access
            "T1003": ("Credential Access", "OS Credential Dumping"),
            "T1003.001": ("Credential Access", "LSASS Memory"),
            "T1003.002": ("Credential Access", "Security Account Manager"),
            "T1003.006": ("Credential Access", "DCSync"),
            "T1558": ("Credential Access", "Steal or Forge Kerberos Tickets"),
            "T1558.003": ("Credential Access", "Kerberoasting"),
            "T1558.004": ("Credential Access", "AS-REP Roasting"),
            "T1110": ("Credential Access", "Brute Force"),
            "T1110.001": ("Credential Access", "Password Guessing"),
            "T1557": ("Credential Access", "Adversary-in-the-Middle"),
            "T1557.001": ("Credential Access", "LLMNR/NBT-NS Poisoning"),
            # Discovery
            "T1087": ("Discovery", "Account Discovery"),
            "T1087.002": ("Discovery", "Domain Account"),
            "T1083": ("Discovery", "File and Directory Discovery"),
            "T1046": ("Discovery", "Network Service Discovery"),
            "T1082": ("Discovery", "System Information Discovery"),
            "T1135": ("Discovery", "Network Share Discovery"),
            # Lateral Movement
            "T1021": ("Lateral Movement", "Remote Services"),
            "T1021.001": ("Lateral Movement", "Remote Desktop Protocol"),
            "T1021.002": ("Lateral Movement", "SMB/Windows Admin Shares"),
            "T1550": (
                "Lateral Movement",
                "Use Alternate Authentication Material",
            ),
            "T1550.002": ("Lateral Movement", "Pass the Hash"),
            "T1563": ("Lateral Movement", "Remote Service Session Hijacking"),
            "T1563.002": ("Lateral Movement", "RDP Hijacking"),
            "T1210": ("Lateral Movement", "Exploitation of Remote Services"),
            # Collection
            "T1005": ("Collection", "Data from Local System"),
            "T1114": ("Collection", "Email Collection"),
            "T1114.001": ("Collection", "Local Email Collection"),
            # Command and Control
            "T1071": ("Command and Control", "Application Layer Protocol"),
            "T1071.001": ("Command and Control", "Web Protocols"),
            "T1090": ("Command and Control", "Proxy"),
            # Exfiltration
            "T1041": ("Exfiltration", "Exfiltration Over C2 Channel"),
            "T1048": (
                "Exfiltration",
                "Exfiltration Over Alternative Protocol",
            ),
            "T1048.003": (
                "Exfiltration",
                "Exfiltration Over Unencrypted Protocol",
            ),
            # Impact / Other
            "T1189": ("Initial Access", "Drive-by Compromise"),
            "T1078": ("Defense Evasion", "Valid Accounts"),
            "T1539": ("Credential Access", "Steal Web Session Cookie"),
            "T1040": ("Credential Access", "Network Sniffing"),
        }
    )

    # --- DEFENSE EFFECTIVENESS CONFIGURATION ---
    DEFENSE_BLOCK_KEYWORDS: Dict[str, List[str]] = Field(
        default={
            "EDR": [
                "memory",
                "process",
                "injection",
                "shell",
                "payload",
                "reverse",
            ],
            "Firewall": [
                "port",
                "network",
                "firewall",
                "connection",
                "tcp",
                "udp",
            ],
            "WAF": [
                "xss",
                "sql",
                "web",
                "http",
                "request",
                "response",
                "header",
            ],
        }
    )
    ESTIMATE_DEFENSE_EFFECTIVENESS: bool = Field(default=True)

    # --- VALIDATORS ---
    @field_validator(
        "DB_PATH", "VECTOR_DB_PATH", "KB_DB_PATH", "LIVE_FEED_PATH",
        "MONITORED_DIR", "UPDATES_DIR", "EXPLOITDB_PATH", "EXPLOITDB_CSV",
        "ACTION_LOG_PATH", "REDEYE_EXPORT_DIR", "DATA_DIR",
        mode="before"
    )
    @classmethod
    def prevent_empty_paths(cls, v, info):
        """Prevent empty paths from causing errors by falling back to defaults."""
        if not v or not str(v).strip():
            return cls.model_fields[info.field_name].default
        return v

    @field_validator("AI_THINKING_SEVERITY_THRESHOLD")
    @classmethod
    def validate_severity_threshold(cls, v):
        """
        Ensure severity threshold is a valid severity level.

        Args:
            v (str): The severity threshold string to validate.

        Returns:
            str: The validated severity threshold string.

        Raises:
            ValueError: If the threshold is not one of the valid levels.
        """
        valid = {"Critical", "High", "Medium", "Low", "Info"}
        if v not in valid:
            raise ValueError(
                f"AI_THINKING_SEVERITY_THRESHOLD must be one of {valid}, got '{v}'"
            )
        return v

    @field_validator("INFERENCE_ENGINE")
    @classmethod
    def validate_inference_engine(cls, v):
        """
        Ensure inference engine is a supported type.

        Args:
            v (str): The inference engine name to validate.

        Returns:
            str: The validated inference engine name.

        Raises:
            ValueError: If the engine is not a supported type.
        """
        valid = {"ollama", "vllm", "llamacpp", "llamacpp_server", "sglang", "atlas"}
        if v not in valid:
            raise ValueError(f"INFERENCE_ENGINE must be one of {valid}, got '{v}'")
        return v

    @field_validator("BM25_WEIGHT", "VECTOR_WEIGHT")
    @classmethod
    def validate_weights(cls, v):
        """
        Ensure search weights are valid (0.0 - 1.0).

        Args:
            v (float): The weight value to validate.

        Returns:
            float: The validated weight value.

        Raises:
            ValueError: If the weight is outside the valid range.
        """
        if not 0.0 <= v <= 1.0:
            raise ValueError(f"Search weight must be between 0.0 and 1.0, got {v}")
        return v

    @field_validator("VECTOR_DB_BACKEND")
    @classmethod
    def validate_vector_db_backend(cls, v):
        """
        Ensure vector DB backend is a supported type.

        Args:
            v (str): The vector database backend name to validate.

        Returns:
            str: The validated backend name.

        Raises:
            ValueError: If the backend is not a supported type.
        """
        valid = {"qdrant"}
        if v not in valid:
            raise ValueError(f"VECTOR_DB_BACKEND must be one of {valid}, got '{v}'")
        return v

    def ensure_dirs(self) -> None:
        """
        Creates necessary data directories on boot.

        Delegates to the standalone ensure_dirs() function with self as the config.
        Maintains backward compatibility with Config.ensure_dirs() calls.

        Args:
            None

        Returns:
            None

        Raises:
            None
        """
        ensure_dirs(self)


# Instantiate singleton — all access goes through instance attributes.
# This maintains backward compatibility with `Config.MODEL_NAME` style access.
# The class is named _ConfigSettings internally; the module-level `Config`
# name is the singleton instance so `from modules.config import Config` works.
Config = _ConfigSettings()

__all__ = ["Config", "ensure_dirs"]
