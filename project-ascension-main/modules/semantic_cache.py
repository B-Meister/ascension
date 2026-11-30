"""Project ASCENSION | Semantic Caching Layer.

This module orchestrates a highly performant semantic caching backend utilizing an
SQLite Write-Ahead Logging (WAL) database and dense vector embeddings.

Air-gapped and isolated:
- Cache reads and writes strictly honor SEMANTIC_CACHE_ENABLED.
- Active Semantic Routing is disabled by default and never reuses reports based
  solely on finding + severity.
- Cache identity strictly enforces engagement namespace (program, contract), host/context,
  prompt-template hash, model, generation settings, and KB generation/version.
- Failures, partial streams, and responses containing error markers are never cached.
- Provides explicit invalidation and reset APIs for client isolation.
"""

import hashlib
import json
import os
import sqlite3
from typing import Any, Dict, Optional

import numpy as np

from modules.config import Config
from modules.logger import get_logger

logger = get_logger("ascension.semantic_cache")

ERROR_MARKERS = [
    "Error:",
    "Error communicating with local LLM",
    "Inference failed",
    "RAG Error:",
    "Rate limit exceeded",
    "Could not connect to Ollama",
    "Could not connect to inference engine",
    "AI engine offline",
    "Summary unavailable",
    "Peer review unavailable",
    "[ANALYST REVIEW REQUIRED: Generation Failed]",
]


class SemanticCache:
    """Semantic Caching Database Architecture.

    Provides a stateful vector-based storage mechanism to persist and retrieve AI
    engine responses based on semantic meaning rather than lexical syntax, with
    strict isolation across engagement namespaces, prompt templates, models,
    generation settings, and knowledge-base versions.
    """

    def __init__(
        self,
        db_path: Optional[str] = None,
        threshold: float = 0.95,
        enabled: Optional[bool] = None,
        active_routing_enabled: Optional[bool] = None,
    ):
        """Initializes the SemanticCache subsystem.

        Args:
            db_path (Optional[str]): Absolute path to the SQLite cache database.
            threshold (float): The cosine similarity threshold (0.0 to 1.0) governing hit rates.
            enabled (Optional[bool]): Explicit enable/disable override. Defaults to Config.SEMANTIC_CACHE_ENABLED.
            active_routing_enabled (Optional[bool]): Enable/disable Active Semantic Routing.
                Defaults to Config.ACTIVE_SEMANTIC_ROUTING_ENABLED (False).
        """
        self.db_path = db_path or os.path.join(Config.DATA_DIR, "semantic_cache.db")
        self.threshold = threshold
        self._enabled_override = enabled
        self._active_routing_override = active_routing_enabled
        self._embed_manager: Optional[Any] = None
        self._init_db()

    @property
    def is_enabled(self) -> bool:
        """Determines if the semantic cache is actively enabled."""
        if self._enabled_override is not None:
            return self._enabled_override
        return bool(getattr(Config, "SEMANTIC_CACHE_ENABLED", False))

    @property
    def is_active_routing_enabled(self) -> bool:
        """Determines if Active Semantic Routing is enabled."""
        if not self.is_enabled:
            return False
        if self._active_routing_override is not None:
            return self._active_routing_override
        return bool(getattr(Config, "ACTIVE_SEMANTIC_ROUTING_ENABLED", False))

    def _init_db(self) -> None:
        """Bootstraps the SQLite database schema and optimizes performance pragmas.

        Configures the database with WAL (Write-Ahead Logging) to allow highly concurrent
        reads and writes, preventing database locks during intensive parallel generation.
        """
        db_dir = os.path.dirname(self.db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS cache (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scope_key TEXT NOT NULL DEFAULT '',
                    namespace TEXT NOT NULL DEFAULT '',
                    prompt TEXT NOT NULL,
                    prompt_template_hash TEXT DEFAULT '',
                    model TEXT DEFAULT '',
                    generation_settings TEXT DEFAULT '',
                    kb_version TEXT DEFAULT '',
                    host_context TEXT DEFAULT '',
                    embedding BLOB NOT NULL,
                    response TEXT NOT NULL,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    last_accessed DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)
            # Auto-migration: check if older schema lacks columns
            cursor.execute("PRAGMA table_info(cache);")
            columns = {col[1] for col in cursor.fetchall()}
            expected_cols = {
                "scope_key": "TEXT NOT NULL DEFAULT ''",
                "namespace": "TEXT NOT NULL DEFAULT ''",
                "prompt_template_hash": "TEXT DEFAULT ''",
                "model": "TEXT DEFAULT ''",
                "generation_settings": "TEXT DEFAULT ''",
                "kb_version": "TEXT DEFAULT ''",
                "host_context": "TEXT DEFAULT ''",
            }
            for col_name, col_type in expected_cols.items():
                if col_name not in columns:
                    try:
                        cursor.execute(
                            f"ALTER TABLE cache ADD COLUMN {col_name} {col_type};"
                        )
                    except Exception as alt_e:
                        logger.debug(f"Column {col_name} alter failed or exists: {alt_e}")

            cursor.execute(
                "CREATE INDEX IF NOT EXISTS idx_cache_scope ON cache (scope_key);"
            )
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS idx_cache_namespace ON cache (namespace);"
            )

            conn.commit()

        if self.is_enabled:
            try:
                self.evict_stale()
            except Exception as e:
                logger.debug(f"Failed to evict stale cache on startup: {e}")

    def _get_embedding_manager(self):
        """Lazily initializes the EmbeddingManager.

        Only instantiated when the cache is actually enabled and called.
        """
        if self._embed_manager is None:
            from modules.rag_engine import EmbeddingManager

            self._embed_manager = EmbeddingManager(Config.EMBEDDING_MODEL)
        return self._embed_manager

    @staticmethod
    def compute_scope_key(
        program: str = "",
        contract: str = "",
        host: str = "",
        prompt_template_hash: str = "",
        model: str = "",
        generation_settings: Optional[Dict[str, Any]] = None,
        kb_version: str = "",
    ) -> str:
        """Computes a deterministic hash for cache identity scoping.

        Args:
            program: Engagement program name.
            contract: Engagement contract identifier.
            host: Target host or context string.
            prompt_template_hash: SHA-256 hash of prompt templates (system + user).
            model: Active generator model identifier.
            generation_settings: Model sampling settings (e.g., temperature).
            kb_version: Knowledge-base version or generation tag.

        Returns:
            str: SHA-256 hexadecimal string representing the exact scope identity.
        """
        settings_str = json.dumps(generation_settings or {}, sort_keys=True)
        norm_prog = (program or "").strip()
        norm_contract = (contract or "").strip()
        norm_host = (host or "").strip()
        norm_tpl = (prompt_template_hash or "").strip()
        norm_model = (model or "").strip()
        norm_kb = (kb_version or "").strip()

        raw_scope = (
            f"PROG:{norm_prog}|CTR:{norm_contract}|HOST:{norm_host}|"
            f"TPL:{norm_tpl}|MDL:{norm_model}|SET:{settings_str}|KB:{norm_kb}"
        )
        return hashlib.sha256(raw_scope.encode("utf-8")).hexdigest()

    @staticmethod
    def is_error_response(response: str) -> bool:
        """Determines if a response string represents an error, failure, or partial output.

        Args:
            response: The response string to inspect.

        Returns:
            bool: True if response represents an error or is invalid, False otherwise.
        """
        if not response or not isinstance(response, str):
            return True
        stripped = response.strip()
        if len(stripped) < 20:
            return True
        for marker in ERROR_MARKERS:
            if marker in stripped:
                return True
        return False

    def _cosine_similarity(self, a: np.ndarray, b: np.ndarray) -> float:
        """Computes the cosine similarity metric between two dense vectors."""
        dot_product = np.dot(a, b)
        norm_a = np.linalg.norm(a)
        norm_b = np.linalg.norm(b)
        if norm_a == 0 or norm_b == 0:
            return 0.0
        return float(dot_product / (norm_a * norm_b))

    def get(
        self,
        prompt: str,
        program: str = "",
        contract: str = "",
        host: str = "",
        prompt_template_hash: str = "",
        model: str = "",
        generation_settings: Optional[Dict[str, Any]] = None,
        kb_version: str = "",
        threshold: Optional[float] = None,
    ) -> Optional[str]:
        """Queries the database for a semantically equivalent historical prompt within the identical scope.

        Strictly honors SEMANTIC_CACHE_ENABLED and scope identity.

        Args:
            prompt: The raw input query intended for the AI engine.
            program: Program name for namespace isolation.
            contract: Contract ID for namespace isolation.
            host: Target host/context.
            prompt_template_hash: Hash of system + user prompt templates.
            model: Model name.
            generation_settings: Generation options (e.g. temperature).
            kb_version: KB version/generation.
            threshold: Optional similarity threshold override.

        Returns:
            Optional[str]: Cached response string on a valid hit, or None.
        """
        if not self.is_enabled:
            return None

        eff_threshold = threshold if threshold is not None else self.threshold
        scope_key = self.compute_scope_key(
            program=program,
            contract=contract,
            host=host,
            prompt_template_hash=prompt_template_hash,
            model=model,
            generation_settings=generation_settings,
            kb_version=kb_version,
        )

        try:
            em = self._get_embedding_manager()
            query_emb = np.array(em.embed_query(prompt), dtype=np.float32)

            with sqlite3.connect(self.db_path) as conn:
                conn.execute("PRAGMA busy_timeout = 5000;")
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT id, prompt, embedding, response FROM cache WHERE scope_key = ?",
                    (scope_key,),
                )
                rows = cursor.fetchall()

            if not rows:
                return None

            best_score = -1.0
            best_response = None
            best_id = None

            for row_id, _, emb_blob, response in rows:
                cached_emb = np.frombuffer(emb_blob, dtype=np.float32)
                if cached_emb.shape != query_emb.shape:
                    continue
                score = self._cosine_similarity(query_emb, cached_emb)
                if score > best_score:
                    best_score = score
                    best_response = response
                    best_id = row_id

            if best_score >= eff_threshold and best_id is not None:
                if self.is_error_response(str(best_response)):
                    logger.debug("Found cached response but it contains error markers; evicting.")
                    self._delete_by_id(best_id)
                    return None

                with sqlite3.connect(self.db_path) as conn:
                    conn.execute("PRAGMA busy_timeout = 5000;")
                    cursor = conn.cursor()
                    cursor.execute(
                        "UPDATE cache SET last_accessed = CURRENT_TIMESTAMP WHERE id = ?",
                        (best_id,),
                    )
                    conn.commit()

                logger.info(f"Semantic Cache Hit! Similarity: {best_score:.4f} (Scope: {scope_key[:8]})")
                return best_response
            return None
        except Exception as e:
            logger.error(f"Error accessing semantic cache: {e}")
            return None

    def set(
        self,
        prompt: str,
        response: str,
        program: str = "",
        contract: str = "",
        host: str = "",
        prompt_template_hash: str = "",
        model: str = "",
        generation_settings: Optional[Dict[str, Any]] = None,
        kb_version: str = "",
    ) -> bool:
        """Persists a prompt-response pairing into the semantic vector cache with scope identity.

        Does not cache errors, partial streams, or outputs containing error markers.

        Args:
            prompt: The input query or finding key.
            response: The generated result text.
            program: Program name.
            contract: Contract ID.
            host: Target host context.
            prompt_template_hash: Template hash.
            model: Generator model.
            generation_settings: Generation settings.
            kb_version: KB version.

        Returns:
            bool: True if successfully cached, False otherwise.
        """
        if not self.is_enabled:
            return False

        if self.is_error_response(response):
            logger.debug("Semantic cache refusing to store error or malformed response.")
            return False

        namespace = f"{program.strip()}:{contract.strip()}" if (program or contract) else "default"
        scope_key = self.compute_scope_key(
            program=program,
            contract=contract,
            host=host,
            prompt_template_hash=prompt_template_hash,
            model=model,
            generation_settings=generation_settings,
            kb_version=kb_version,
        )
        settings_str = json.dumps(generation_settings or {}, sort_keys=True)

        try:
            em = self._get_embedding_manager()
            query_emb = np.array(em.embed_query(prompt), dtype=np.float32)

            with sqlite3.connect(self.db_path) as conn:
                conn.execute("PRAGMA busy_timeout = 5000;")
                cursor = conn.cursor()
                cursor.execute(
                    """
                    INSERT INTO cache (
                        scope_key, namespace, prompt, prompt_template_hash,
                        model, generation_settings, kb_version, host_context,
                        embedding, response
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scope_key,
                        namespace,
                        prompt,
                        prompt_template_hash,
                        model,
                        settings_str,
                        kb_version,
                        host,
                        query_emb.tobytes(),
                        response,
                    ),
                )
                conn.commit()

            logger.debug(f"Added response to semantic cache (Scope: {scope_key[:8]}).")
            self.evict_stale()
            return True
        except Exception as e:
            logger.error(f"Error writing to semantic cache: {e}")
            return False

    def route(self, finding: str, severity: str) -> Optional[str]:
        """Active Semantic Routing Core.

        Active Semantic Routing is disabled by default for MVP safety.
        Reports are never reused solely on finding + severity alone.

        Args:
            finding: Vulnerability title.
            severity: Severity classification.

        Returns:
            Optional[str]: Always returns None unless active routing is explicitly enabled
            AND full scope criteria are met.
        """
        if not self.is_active_routing_enabled:
            return None

        # Even if enabled, never reuse a report using ONLY finding + severity alone.
        # Report reuse requires full scope identity.
        return None

    def route_model(self, finding: str) -> Optional[str]:
        """Multi-Vector Contextual Routing Engine based on domain keywords."""
        if not finding or not isinstance(finding, str):
            return None
        finding_lower = finding.lower()
        if any(
            keyword in finding_lower
            for keyword in ["aws", "azure", "gcp", "s3", "iam", "cloud"]
        ):
            return getattr(Config, "MODEL_NAME_CLOUD", None)
        if any(
            keyword in finding_lower
            for keyword in ["sql", "xss", "csrf", "owasp", "webapp", "api"]
        ):
            return getattr(Config, "MODEL_NAME_WEB", None)
        if any(
            keyword in finding_lower
            for keyword in ["iot", "firmware", "hardware", "mqtt"]
        ):
            return getattr(Config, "MODEL_NAME_IOT", None)
        return None

    def _delete_by_id(self, row_id: int) -> None:
        """Deletes a specific cache entry by database ID."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("PRAGMA busy_timeout = 5000;")
                cursor = conn.cursor()
                cursor.execute("DELETE FROM cache WHERE id = ?", (row_id,))
                conn.commit()
        except Exception as e:
            logger.debug(f"Failed to delete cache row {row_id}: {e}")

    # =========================================================================
    # Explicit Invalidation / Reset APIs
    # =========================================================================

    def clear(self, namespace: Optional[str] = None) -> int:
        """Wipes the semantic cache completely or for a specific namespace.

        Args:
            namespace: Optional namespace filter (e.g. 'program:contract').
                       If None, wipes the entire cache.

        Returns:
            int: Number of deleted entries.
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("PRAGMA busy_timeout = 5000;")
                cursor = conn.cursor()
                if namespace is not None:
                    cursor.execute("DELETE FROM cache WHERE namespace = ?", (namespace,))
                else:
                    cursor.execute("DELETE FROM cache")
                deleted = cursor.rowcount
                conn.commit()
            logger.info(
                f"Semantic cache cleared ({deleted} items removed, namespace={namespace or 'ALL'})."
            )
            return int(deleted)
        except Exception as e:
            logger.error(f"Error clearing semantic cache: {e}")
            return 0

    def reset(self) -> int:
        """Alias for complete cache wipe for client isolation."""
        return self.clear()

    def invalidate_namespace(self, program: str, contract: Optional[str] = None) -> int:
        """Invalidates all cached entries for a given program and optional contract.

        Args:
            program: Program name.
            contract: Contract identifier (if None, invalidates all under the program).

        Returns:
            int: Number of invalidated cache entries.
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("PRAGMA busy_timeout = 5000;")
                cursor = conn.cursor()
                if contract:
                    ns = f"{program.strip()}:{contract.strip()}"
                    cursor.execute("DELETE FROM cache WHERE namespace = ?", (ns,))
                else:
                    prefix = f"{program.strip()}:%"
                    cursor.execute(
                        "DELETE FROM cache WHERE namespace LIKE ? OR namespace = ?",
                        (prefix, program.strip()),
                    )
                deleted = cursor.rowcount
                conn.commit()
            logger.info(f"Invalidated namespace ({deleted} entries for program={program}).")
            return int(deleted)
        except Exception as e:
            logger.error(f"Error invalidating namespace: {e}")
            return 0

    def invalidate_by_model(self, model: str) -> int:
        """Invalidates all cached entries generated with a specific model."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("PRAGMA busy_timeout = 5000;")
                cursor = conn.cursor()
                cursor.execute("DELETE FROM cache WHERE model = ?", (model,))
                deleted = cursor.rowcount
                conn.commit()
            return int(deleted)
        except Exception as e:
            logger.error(f"Error invalidating cache by model: {e}")
            return 0

    def invalidate_by_prompt_template(self, prompt_template_hash: str) -> int:
        """Invalidates all cached entries tied to a specific prompt template hash."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("PRAGMA busy_timeout = 5000;")
                cursor = conn.cursor()
                cursor.execute(
                    "DELETE FROM cache WHERE prompt_template_hash = ?",
                    (prompt_template_hash,),
                )
                deleted = cursor.rowcount
                conn.commit()
            return int(deleted)
        except Exception as e:
            logger.error(f"Error invalidating cache by template hash: {e}")
            return 0

    def invalidate_by_kb_version(self, kb_version: str) -> int:
        """Invalidates all cached entries tied to a specific KB version."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("PRAGMA busy_timeout = 5000;")
                cursor = conn.cursor()
                cursor.execute("DELETE FROM cache WHERE kb_version != ?", (kb_version,))
                deleted = cursor.rowcount
                conn.commit()
            return int(deleted)
        except Exception as e:
            logger.error(f"Error invalidating cache by KB version: {e}")
            return 0

    def count(self, namespace: Optional[str] = None) -> int:
        """Returns total active cache entries."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("PRAGMA busy_timeout = 5000;")
                cursor = conn.cursor()
                if namespace is not None:
                    cursor.execute("SELECT COUNT(*) FROM cache WHERE namespace = ?", (namespace,))
                else:
                    cursor.execute("SELECT COUNT(*) FROM cache")
                row = cursor.fetchone()
                return int(row[0]) if row else 0
        except Exception:
            return 0

    def evict_stale(self, max_items: int = 2000, ttl_days: int = 30) -> None:
        """LRU and TTL Database Eviction Garbage Collector."""
        if not self.is_enabled:
            return
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("PRAGMA busy_timeout = 5000;")
                cursor = conn.cursor()

                cursor.execute(
                    "DELETE FROM cache WHERE timestamp < datetime('now', ?)",
                    (f"-{ttl_days} days",),
                )
                ttl_deleted = cursor.rowcount

                cursor.execute("SELECT COUNT(*) FROM cache")
                count = cursor.fetchone()[0]
                lru_deleted = 0

                if count > max_items:
                    cursor.execute(
                        """
                        DELETE FROM cache
                        WHERE id NOT IN (
                            SELECT id FROM cache
                            ORDER BY last_accessed DESC
                            LIMIT ?
                        )
                        """,
                        (max_items,),
                    )
                    lru_deleted = cursor.rowcount

                conn.commit()

                if ttl_deleted > 0 or lru_deleted > 0:
                    logger.info(
                        f"Semantic Cache Eviction: Pruned {ttl_deleted} stale items and {lru_deleted} LRU overflow items."
                    )
        except Exception as e:
            logger.warning(f"Failed to evict stale cache items: {e}")


_semantic_cache_instance = None


def get_semantic_cache() -> SemanticCache:
    """Returns a singleton instance of SemanticCache."""
    global _semantic_cache_instance
    if _semantic_cache_instance is None:
        _semantic_cache_instance = SemanticCache()
    return _semantic_cache_instance
