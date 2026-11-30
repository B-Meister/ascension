"""Embedding Cache Module.

Provides a thread-safe, SQLite-backed cache for embedding vectors.
Keyed deterministically by model identity/version and vector dimension, not text alone,
preventing cross-model cache corruption and dimension mismatches.
"""

import hashlib
import json
import os
import sqlite3
import threading
from typing import Any, Dict, List, Optional

from modules.config import Config
from modules.logger import get_logger

logger = get_logger("ascension.embedding_cache")


class EmbeddingCache:
    """SQLite-backed cache for text embeddings with model and dimension isolation."""

    def __init__(self, db_path: Optional[str] = None):
        """Initialize the EmbeddingCache.

        Args:
            db_path (Optional[str]): The file path for the SQLite database.
                If not provided, defaults to 'embedding_cache.db' in Config.DATA_DIR.
        """
        self.db_path = db_path or os.path.join(Config.DATA_DIR, "embedding_cache.db")
        self._lock = threading.Lock()
        self._init_db()

    def _init_db(self) -> None:
        """Initialize the SQLite database schema and configure pragmas.

        Sets up the directory structure if it doesn't exist. Applies SQLite PRAGMAs
        for Write-Ahead Logging (WAL) to enable better concurrency and read/write
        performance across multiple threads.
        """
        db_dir = os.path.dirname(self.db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        try:
            with self._lock:
                with sqlite3.connect(self.db_path, check_same_thread=False) as conn:
                    conn.execute("PRAGMA journal_mode=WAL")
                    conn.execute("PRAGMA synchronous=NORMAL")
                    conn.execute("PRAGMA busy_timeout=5000")
                    cursor = conn.cursor()

                    # Check for schema migration if table exists
                    cursor.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name='embeddings'"
                    )
                    table_exists = cursor.fetchone() is not None

                    if table_exists:
                        cursor.execute("PRAGMA table_info(embeddings)")
                        cols = {row[1] for row in cursor.fetchall()}
                        if "cache_key" not in cols:
                            logger.info("Migrating legacy embedding cache schema to model-isolated schema...")
                            cursor.execute("DROP TABLE IF EXISTS embeddings_old")
                            cursor.execute("ALTER TABLE embeddings RENAME TO embeddings_old")
                            table_exists = False

                    if not table_exists:
                        cursor.execute("""
                            CREATE TABLE IF NOT EXISTS embeddings (
                                cache_key TEXT PRIMARY KEY,
                                text_hash TEXT NOT NULL,
                                model TEXT NOT NULL DEFAULT '',
                                dimension INTEGER NOT NULL DEFAULT 0,
                                embedding_json TEXT NOT NULL,
                                sparse_json TEXT,
                                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                            )
                        """)
                        cursor.execute(
                            "CREATE INDEX IF NOT EXISTS idx_embeddings_model_dim ON embeddings (model, dimension)"
                        )
                        cursor.execute(
                            "CREATE INDEX IF NOT EXISTS idx_embeddings_text ON embeddings (text_hash)"
                        )
                    conn.commit()
            logger.info(f"Embedding cache initialized at {self.db_path}")
        except Exception as e:
            logger.error(f"Failed to initialize embedding cache DB: {e}")

    def _compute_key(self, text: str, model: str, dimension: int) -> str:
        """Compute SHA-256 hash identifying the text under a specific model and dimension.

        Args:
            text: The text to embed.
            model: Model name/version identity.
            dimension: Dense vector dimension.

        Returns:
            str: Composite cache key hash.
        """
        norm_model = (model or Config.EMBEDDING_MODEL).strip()
        norm_dim = int(dimension)
        raw = f"{norm_model}:{norm_dim}:{text}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def get(
        self,
        text: str,
        model: Optional[str] = None,
        dimension: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        """Retrieve cached embedding vectors for the given text, model, and dimension.

        Args:
            text: The raw text string to look up.
            model: Embedding model name/version. Defaults to Config.EMBEDDING_MODEL.
            dimension: Dense vector dimension. Defaults to 1024.

        Returns:
            Optional[Dict[str, Any]]: Dictionary containing 'dense' list and optional
            'sparse' dict. Returns None on cache miss or error.
        """
        effective_model = model or Config.EMBEDDING_MODEL
        effective_dim = dimension if dimension is not None else 1024
        cache_key = self._compute_key(text, effective_model, effective_dim)

        try:
            with self._lock:
                with sqlite3.connect(self.db_path, check_same_thread=False) as conn:
                    conn.execute("PRAGMA busy_timeout=5000")
                    cursor = conn.cursor()
                    cursor.execute(
                        "SELECT embedding_json, sparse_json FROM embeddings WHERE cache_key = ?",
                        (cache_key,),
                    )
                    row = cursor.fetchone()
                    if row:
                        result: Dict[str, Any] = {"dense": json.loads(row[0])}
                        if row[1]:
                            result["sparse"] = json.loads(row[1])
                        else:
                            result["sparse"] = None
                        return result
                    return None
        except Exception as e:
            logger.error(f"Error reading from embedding cache: {e}")
            return None

    def set(
        self,
        text: str,
        dense: List[float],
        sparse: Optional[Dict[str, Any]] = None,
        model: Optional[str] = None,
        dimension: Optional[int] = None,
    ) -> None:
        """Cache the computed embedding vectors with model and dimension identity.

        Args:
            text: The original text string.
            dense: The dense vector representation.
            sparse: Optional sparse vector representation.
            model: Embedding model name/version.
            dimension: Dense vector dimension.
        """
        effective_model = model or Config.EMBEDDING_MODEL
        effective_dim = dimension if dimension is not None else len(dense)
        cache_key = self._compute_key(text, effective_model, effective_dim)
        text_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()

        try:
            with self._lock:
                with sqlite3.connect(self.db_path, check_same_thread=False) as conn:
                    conn.execute("PRAGMA busy_timeout=5000")
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO embeddings (
                            cache_key, text_hash, model, dimension,
                            embedding_json, sparse_json
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            cache_key,
                            text_hash,
                            effective_model,
                            effective_dim,
                            json.dumps(dense),
                            json.dumps(sparse) if sparse else None,
                        ),
                    )
                    conn.commit()
        except Exception as e:
            logger.error(f"Error writing to embedding cache: {e}")

    def clear(self) -> int:
        """Wipes all cached embeddings from the database.

        Returns:
            int: Number of deleted entries.
        """
        try:
            with self._lock:
                with sqlite3.connect(self.db_path, check_same_thread=False) as conn:
                    conn.execute("PRAGMA busy_timeout=5000")
                    cursor = conn.cursor()
                    cursor.execute("DELETE FROM embeddings")
                    count = cursor.rowcount
                    conn.commit()
            logger.info(f"Embedding cache wiped: {count} entries removed.")
            return int(count)
        except Exception as e:
            logger.error(f"Error clearing embedding cache: {e}")
            return 0

    def reset(self) -> int:
        """Alias for clear to support unified reset API."""
        return self.clear()

    def count(self) -> int:
        """Returns the total number of cached embedding entries.

        Returns:
            int: Total cached entries count.
        """
        try:
            with self._lock:
                with sqlite3.connect(self.db_path, check_same_thread=False) as conn:
                    conn.execute("PRAGMA busy_timeout=5000")
                    cursor = conn.cursor()
                    cursor.execute("SELECT COUNT(*) FROM embeddings")
                    row = cursor.fetchone()
                    return int(row[0]) if row else 0
        except Exception as e:
            logger.error(f"Error counting embedding cache: {e}")
            return 0


_shared_cache = None


def get_embedding_cache() -> EmbeddingCache:
    """Retrieve or create the singleton instance of the EmbeddingCache.

    Returns:
        EmbeddingCache: The globally shared caching instance.
    """
    global _shared_cache
    if _shared_cache is None:
        _shared_cache = EmbeddingCache()
    return _shared_cache
