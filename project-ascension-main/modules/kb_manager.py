"""
Knowledge Base Manager Module for Project ASCENSION.

Manages document metadata, categories, tags, and full-text search for the
Knowledge Base system.  Provides:

- SQLite-backed metadata store with WAL mode and FTS5 full-text search
- Document CRUD with category and tag management
- Hybrid search combining FTS5 keyword ranking with Qdrant vector similarity
  via Reciprocal Rank Fusion (RRF)
- Analytics helpers for Plotly dashboard charts
- CSV export of document inventory

Thread Safety:
    All database operations are protected by a ``threading.Lock``.  Connections
    use WAL journal mode and a 5 000 ms busy timeout to minimise lock
    contention across threads.

Usage:
    from modules.kb_manager import KnowledgeBaseManager, KBDocument

    kb = KnowledgeBaseManager()
    doc = kb.add_document(title='NIST 800-53', ...)
    results = kb.hybrid_search('access control', rag_engine)
"""

import csv
import datetime
import hashlib
import io
import os
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from modules.config import Config
from modules.error_handling import UserFacingError
from modules.logger import get_logger

logger = get_logger("ascension.kb_manager")


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class KBDocument:
    """
    Represents a document tracked by the Knowledge Base.

    Attributes:
        id:          Unique document identifier (UUID4).
        title:       Human-readable document title.
        source_path: Original file system path (may be empty for manual text).
        category:    Organisational category (e.g. 'Compliance Frameworks').
        tags:        Free-form tags attached to the document.
        date_added:  ISO 8601 timestamp of when the document was added.
        file_size:   File size in bytes.
        chunk_count: Number of vector-store chunks produced during ingestion.
        file_type:   File extension / MIME hint (e.g. 'pdf', 'txt').
        summary:     AI-generated or user-provided summary text.
        status:      Lifecycle status — 'active', 'archived', or 'processing'.
    """

    id: str
    title: str
    source_path: str = ""
    category: str = "Uncategorized"
    tags: List[str] = field(default_factory=list)
    date_added: str = ""
    file_size: int = 0
    chunk_count: int = 0
    file_type: str = "unknown"
    summary: str = ""
    status: str = "active"

    def to_dict(self) -> dict:
        """
        Convert to a plain dictionary.

        Returns:
            dict: A dictionary representation of the KBDocument.
        """
        return {
            "id": self.id,
            "title": self.title,
            "source_path": self.source_path,
            "category": self.category,
            "tags": list(self.tags),
            "date_added": self.date_added,
            "file_size": self.file_size,
            "chunk_count": self.chunk_count,
            "file_type": self.file_type,
            "summary": self.summary,
            "status": self.status,
        }

    def get(self, key: str, default=None):
        """
        Dict-compatible get for UI interoperability.

        Args:
            key (str): The attribute name to retrieve.
            default (Any, optional): The default value if the attribute does not exist.

        Returns:
            Any: The value of the attribute, or the default value.
        """
        return getattr(self, key, default)

    def __getitem__(self, key: str):
        """
        Dict-compatible item access for UI interoperability.

        Args:
            key (str): The attribute name to retrieve.

        Returns:
            Any: The value of the attribute.

        Raises:
            KeyError: If the attribute does not exist.
        """
        try:
            return getattr(self, key)
        except AttributeError:
            raise KeyError(key)


# ---------------------------------------------------------------------------
# Retry Decorator (mirrors modules.reporting.database.retry_db_op)
# ---------------------------------------------------------------------------


def _retry_db_op(max_retries: Optional[int] = None, delay: Optional[float] = None):
    """
    Decorator that retries a function on ``sqlite3.OperationalError`` when the
    database is locked.

    Args:
        max_retries: Maximum retry attempts.  Defaults to ``Config.DB_MAX_RETRIES``.
        delay:       Fixed delay (seconds) between retries.  Defaults to
                     ``Config.DB_RETRY_DELAY``.
    """
    if max_retries is None:
        max_retries = Config.DB_MAX_RETRIES
    if delay is None:
        delay = Config.DB_RETRY_DELAY

    def decorator(func):
        """
        The actual decorator returned by _retry_db_op.

        Args:
            func (callable): The function to decorate.

        Returns:
            callable: The wrapped function.
        """
        import functools

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            """
            Wrapper function that executes the decorated function with retries.

            Args:
                *args: Positional arguments for the decorated function.
                **kwargs: Keyword arguments for the decorated function.

            Returns:
                Any: The result of the decorated function.
            """
            retries = 0
            while retries < max_retries:
                try:
                    return func(*args, **kwargs)
                except sqlite3.OperationalError as exc:
                    if "locked" in str(exc):
                        retries += 1
                        logger.warning(
                            "KB DB locked, retry %d/%d for %s",
                            retries,
                            max_retries,
                            func.__name__,
                        )
                        time.sleep(delay)
                    else:
                        raise
            raise sqlite3.OperationalError(
                f"KB database locked after {max_retries} retries in {func.__name__}."
            )

        return wrapper

    return decorator


# ---------------------------------------------------------------------------
# KnowledgeBaseManager
# ---------------------------------------------------------------------------


class KnowledgeBaseManager:
    """
    Central manager for the ASCENSION Knowledge Base metadata store.

    Wraps a SQLite database (with FTS5) for document metadata, categories,
    tags, and full-text keyword search.  Provides a ``hybrid_search`` method
    that fuses FTS5 keyword results with Qdrant vector similarity results
    via Reciprocal Rank Fusion (RRF).

    Args:
        db_path: Path to the SQLite database file.  Defaults to
                 ``Config.KB_DB_PATH``.
    """

    # ------------------------------------------------------------------
    # Initialisation
    # ------------------------------------------------------------------

    def __init__(self, db_path: Optional[str] = None):
        """
        Initialises the KnowledgeBaseManager.

        Args:
            db_path (Optional[str]): Path to the SQLite database file. Defaults to Config.KB_DB_PATH.
        """
        self._db_path = db_path or Config.KB_DB_PATH
        self._lock = threading.Lock()

        # Ensure parent directory exists
        db_dir = os.path.dirname(self._db_path)
        if db_dir and not os.path.exists(db_dir):
            os.makedirs(db_dir, exist_ok=True)

        self._init_db()
        self._seed_categories()
        logger.info("KnowledgeBaseManager initialised (db=%s)", self._db_path)

    # ------------------------------------------------------------------
    # Connection helpers
    # ------------------------------------------------------------------

    def _get_conn(self) -> sqlite3.Connection:
        """
        Return a thread-safe SQLite connection with WAL mode enabled.

        The connection is configured with:
        - WAL journal mode for better concurrent read performance.
        - ``busy_timeout`` of 5 000 ms to wait on locks.
        - Foreign key enforcement.

        Returns:
            A new ``sqlite3.Connection``.
        """
        conn = sqlite3.connect(self._db_path)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.row_factory = sqlite3.Row
        return conn

    # ------------------------------------------------------------------
    # Schema creation
    # ------------------------------------------------------------------

    def _init_db(self) -> None:
        """Create all KB tables and indices if they do not already exist."""
        conn = self._get_conn()
        try:
            c = conn.cursor()

            c.execute("""
                CREATE TABLE IF NOT EXISTS kb_documents (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    source_path TEXT,
                    category TEXT DEFAULT 'Uncategorized',
                    date_added TEXT NOT NULL,
                    file_size INTEGER DEFAULT 0,
                    chunk_count INTEGER DEFAULT 0,
                    file_type TEXT DEFAULT 'unknown',
                    summary TEXT DEFAULT '',
                    status TEXT DEFAULT 'active'
                )
            """)

            c.execute("""
                CREATE TABLE IF NOT EXISTS kb_categories (
                    name TEXT PRIMARY KEY,
                    description TEXT DEFAULT '',
                    icon TEXT DEFAULT '',
                    date_created TEXT NOT NULL
                )
            """)

            c.execute("""
                CREATE TABLE IF NOT EXISTS kb_tags (
                    name TEXT PRIMARY KEY,
                    date_created TEXT NOT NULL
                )
            """)

            c.execute("""
                CREATE TABLE IF NOT EXISTS kb_document_tags (
                    document_id TEXT NOT NULL,
                    tag_name TEXT NOT NULL,
                    PRIMARY KEY (document_id, tag_name),
                    FOREIGN KEY (document_id) REFERENCES kb_documents(id) ON DELETE CASCADE,
                    FOREIGN KEY (tag_name) REFERENCES kb_tags(name) ON DELETE CASCADE
                )
            """)

            # FTS5 virtual table for full-text keyword search
            c.execute("""
                CREATE VIRTUAL TABLE IF NOT EXISTS kb_documents_fts USING fts5(
                    document_id,
                    title,
                    content,
                    tokenize='porter unicode61'
                )
            """)

            # Useful indices
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_kb_docs_category "
                "ON kb_documents(category)"
            )
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_kb_docs_status ON kb_documents(status)"
            )
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_kb_docs_date "
                "ON kb_documents(date_added)"
            )

            conn.commit()
            logger.debug("KB database schema initialised")
        except sqlite3.Error as exc:
            logger.error("Failed to initialise KB schema: %s", exc)
            raise
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Seed default categories
    # ------------------------------------------------------------------

    def _seed_categories(self) -> None:
        """Insert default categories from Config if the table is empty."""
        conn = self._get_conn()
        try:
            c = conn.cursor()
            c.execute("SELECT COUNT(*) FROM kb_categories")
            count = c.fetchone()[0]
            if count > 0:
                return

            now = datetime.datetime.now(datetime.timezone.utc).isoformat()
            for cat_name in Config.KB_DEFAULT_CATEGORIES:
                c.execute(
                    "INSERT OR IGNORE INTO kb_categories (name, description, icon, date_created) "
                    "VALUES (?, '', '', ?)",
                    (cat_name, now),
                )
            conn.commit()
            logger.info(
                "Seeded %d default KB categories",
                len(Config.KB_DEFAULT_CATEGORIES),
            )
        except sqlite3.Error as exc:
            logger.error("Failed to seed KB categories: %s", exc)
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Document CRUD
    # ------------------------------------------------------------------

    @_retry_db_op()
    def add_document(
        self,
        title: str,
        source_path: str,
        file_type: str,
        file_size: int,
        chunk_count: int,
        category: str = "Uncategorized",
        tags: Optional[List[str]] = None,
        summary: str = "",
    ) -> KBDocument:
        """
        Add a new document record to the Knowledge Base.

        Args:
            title:       Document title.
            source_path: Original file path.
            file_type:   File extension (e.g. 'pdf').
            file_size:   Size in bytes.
            chunk_count: Number of vector-store chunks.
            category:    Category name (default 'Uncategorized').
            tags:        Optional list of tag strings.
            summary:     Optional summary text.

        Returns:
            The newly created ``KBDocument``.
        """
        doc_id = str(uuid.uuid4())
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        tags = tags or []

        conn = self._get_conn()
        try:
            # We explicitly acquire the class-level threading lock before writing.
            # While WAL mode handles concurrent readers/writers well, this explicit lock
            # ensures we don't hit race conditions when checking/inserting interrelated records
            # within the same application process.
            with self._lock:
                c = conn.cursor()

                # Prevent duplicates by checking size and title
                c.execute(
                    "SELECT id FROM kb_documents WHERE title = ? AND file_size = ?",
                    (title, file_size)
                )
                if c.fetchone():
                    raise UserFacingError(f"A document named '{title}' with the exact same size ({file_size} bytes) already exists.")

                c.execute(
                    """
                    INSERT INTO kb_documents
                        (id, title, source_path, category, date_added,
                         file_size, chunk_count, file_type, summary, status)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')
                    """,
                    (
                        doc_id,
                        title,
                        source_path,
                        category,
                        now,
                        file_size,
                        chunk_count,
                        file_type,
                        summary,
                    ),
                )
                conn.commit()

            # Attach tags (outside the lock — add_document_tags acquires its own)
            if tags:
                self.add_document_tags(doc_id, tags)

            logger.info("Added KB document '%s' (id=%s)", title, doc_id)
            return KBDocument(
                id=doc_id,
                title=title,
                source_path=source_path,
                category=category,
                tags=tags,
                date_added=now,
                file_size=file_size,
                chunk_count=chunk_count,
                file_type=file_type,
                summary=summary,
                status="active",
            )
        except sqlite3.IntegrityError as exc:
            logger.error("Integrity error adding document '%s': %s", title, exc)
            raise UserFacingError(
                f"Could not add document '{title}': duplicate or constraint violation.",
                technical_detail=str(exc),
            )
        except sqlite3.Error as exc:
            logger.error("DB error adding document '%s': %s", title, exc)
            raise
        finally:
            conn.close()

    @_retry_db_op()
    def check_duplicate(self, title: str, file_size: int) -> bool:
        """Check if a document with the same title and file_size already exists."""
        conn = self._get_conn()
        try:
            c = conn.cursor()
            c.execute(
                "SELECT id FROM kb_documents WHERE title = ? AND file_size = ?",
                (title, file_size)
            )
            return c.fetchone() is not None
        except sqlite3.Error as exc:
            logger.error("DB error checking duplicate for '%s': %s", title, exc)
            return False
        finally:
            conn.close()

    @_retry_db_op()
    def add_fts_content(self, document_id: str, title: str, content: str) -> None:
        """
        Index content in the FTS5 full-text search table.

        Call this after ingestion to make the document searchable via keyword
        queries.  The content should be the full extracted text (not individual
        chunks).

        Args:
            document_id: The UUID of the parent document.
            title:       Document title (indexed for boosted matching).
            content:     Full text content to index.
        """
        conn = self._get_conn()
        try:
            with self._lock:
                conn.execute(
                    "INSERT INTO kb_documents_fts (document_id, title, content) "
                    "VALUES (?, ?, ?)",
                    (document_id, title, content),
                )
                conn.commit()
            logger.debug("Indexed FTS content for document %s", document_id)
        except sqlite3.Error as exc:
            logger.error("Failed to add FTS content for %s: %s", document_id, exc)
        finally:
            conn.close()

    @_retry_db_op()
    def delete_document(self, document_id: str) -> bool:
        """
        Delete a document and its associated FTS entries and tags.

        Args:
            document_id: UUID of the document to delete.

        Returns:
            ``True`` if a document was deleted, ``False`` if not found.
        """
        conn = self._get_conn()
        try:
            with self._lock:
                c = conn.cursor()

                # Check existence
                c.execute("SELECT id FROM kb_documents WHERE id = ?", (document_id,))
                if c.fetchone() is None:
                    logger.warning(
                        "Delete requested for unknown document %s", document_id
                    )
                    return False

                # Delete FTS entries directly associated with the document
                c.execute(
                    "DELETE FROM kb_documents_fts WHERE document_id = ?",
                    (document_id,),
                )

                # Delete tag associations
                # Although we have ON DELETE CASCADE set up in the schema, doing this
                # explicitly ensures the driver/SQLite respects it immediately.
                c.execute(
                    "DELETE FROM kb_document_tags WHERE document_id = ?",
                    (document_id,),
                )

                # Delete the document itself
                c.execute("DELETE FROM kb_documents WHERE id = ?", (document_id,))
                conn.commit()

            logger.info("Deleted KB document %s", document_id)
            return True
        except sqlite3.Error as exc:
            logger.error("Failed to delete document %s: %s", document_id, exc)
            return False
        finally:
            conn.close()

    @_retry_db_op()
    def update_document(self, document_id: str, **kwargs) -> bool:
        """
        Update metadata fields on an existing document.

        Only the supplied keyword arguments are updated.  Valid fields:
        ``title``, ``source_path``, ``category``, ``file_size``,
        ``chunk_count``, ``file_type``, ``summary``, ``status``.

        Args:
            document_id: UUID of the document.
            **kwargs:    Field name → new value mappings.

        Returns:
            ``True`` if the document was updated, ``False`` otherwise.
        """
        allowed_fields = {
            "title",
            "source_path",
            "category",
            "file_size",
            "chunk_count",
            "file_type",
            "summary",
            "status",
        }
        updates = {k: v for k, v in kwargs.items() if k in allowed_fields}
        if not updates:
            logger.warning("update_document called with no valid fields")
            return False

        set_clause = ", ".join(f"{col} = ?" for col in updates)
        values = list(updates.values()) + [document_id]

        conn = self._get_conn()
        try:
            with self._lock:
                c = conn.cursor()
                c.execute(
                    f"UPDATE kb_documents SET {set_clause} WHERE id = ?",  # nosec B608
                    values,
                )
                conn.commit()
                updated = c.rowcount > 0

            if updated:
                logger.info(
                    "Updated KB document %s: %s",
                    document_id,
                    list(updates.keys()),
                )
            else:
                logger.warning("No document found to update: %s", document_id)
            return updated
        except sqlite3.Error as exc:
            logger.error("Failed to update document %s: %s", document_id, exc)
            return False
        finally:
            conn.close()

    @_retry_db_op()
    def get_document(self, document_id: str) -> Optional[KBDocument]:
        """
        Retrieve a single document by ID.

        Args:
            document_id: UUID of the document.

        Returns:
            A ``KBDocument`` or ``None`` if not found.
        """
        conn = self._get_conn()
        try:
            c = conn.cursor()
            c.execute("SELECT * FROM kb_documents WHERE id = ?", (document_id,))
            row = c.fetchone()
            if row is None:
                return None

            tags = self.get_document_tags(document_id)
            return KBDocument(
                id=row["id"],
                title=row["title"],
                source_path=row["source_path"] or "",
                category=row["category"] or "Uncategorized",
                tags=tags,
                date_added=row["date_added"],
                file_size=row["file_size"] or 0,
                chunk_count=row["chunk_count"] or 0,
                file_type=row["file_type"] or "unknown",
                summary=row["summary"] or "",
                status=row["status"] or "active",
            )
        except sqlite3.Error as exc:
            logger.error("Failed to get document %s: %s", document_id, exc)
            return None
        finally:
            conn.close()

    @_retry_db_op()
    def list_documents(
        self,
        category: Optional[str] = None,
        status: Optional[str] = None,
        file_type: Optional[str] = None,
        search_term: Optional[str] = None,
        sort_by: str = "date_added",
        sort_order: str = "desc",
        limit: int = 50,
        offset: int = 0,
    ) -> List[KBDocument]:
        """
        List documents with optional filtering, sorting, and pagination.

        Args:
            category:    Filter by category name.
            status:      Filter by status ('active', 'archived', 'processing').
            file_type:   Filter by file type extension.
            search_term: Simple LIKE search across title and summary.
            sort_by:     Column to sort on (default 'date_added').
            sort_order:  'asc' or 'desc' (default 'desc').
            limit:       Maximum rows to return.
            offset:      Row offset for pagination.

        Returns:
            List of ``KBDocument`` objects.
        """
        # Whitelist sortable columns to prevent injection
        valid_sort_cols = {
            "date_added",
            "title",
            "file_size",
            "chunk_count",
            "category",
            "status",
        }
        if sort_by not in valid_sort_cols:
            sort_by = "date_added"
        if sort_order.lower() not in ("asc", "desc"):
            sort_order = "desc"

        query = "SELECT * FROM kb_documents WHERE 1=1"
        params: List[Any] = []

        if category:
            query += " AND category = ?"
            params.append(category)
        if status:
            query += " AND status = ?"
            params.append(status)
        if file_type:
            query += " AND file_type = ?"
            params.append(file_type)
        if search_term:
            query += " AND (title LIKE ? OR summary LIKE ?)"
            like_term = f"%{search_term}%"
            params.extend([like_term, like_term])

        query += f" ORDER BY {sort_by} {sort_order.upper()} LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        conn = self._get_conn()
        try:
            c = conn.cursor()
            c.execute(query, params)
            rows = c.fetchall()

            if not rows:
                return []

            doc_ids = [row["id"] for row in rows]
            placeholders = ",".join("?" * len(doc_ids))
            query = f"SELECT document_id, tag_name FROM kb_document_tags WHERE document_id IN ({placeholders})"  # nosec B608
            c.execute(query, doc_ids)
            tags_by_doc: dict[str, list[str]] = {}
            for tag_row in c.fetchall():
                tags_by_doc.setdefault(tag_row["document_id"], []).append(
                    tag_row["tag_name"]
                )

            documents: List[KBDocument] = []
            for row in rows:
                tags = tags_by_doc.get(row["id"], [])
                documents.append(
                    KBDocument(
                        id=row["id"],
                        title=row["title"],
                        source_path=row["source_path"] or "",
                        category=row["category"] or "Uncategorized",
                        tags=tags,
                        date_added=row["date_added"],
                        file_size=row["file_size"] or 0,
                        chunk_count=row["chunk_count"] or 0,
                        file_type=row["file_type"] or "unknown",
                        summary=row["summary"] or "",
                        status=row["status"] or "active",
                    )
                )
            return documents
        except sqlite3.Error as exc:
            logger.error("Failed to list documents: %s", exc)
            return []
        finally:
            conn.close()

    @_retry_db_op()
    def count_documents(
        self,
        category: Optional[str] = None,
        status: Optional[str] = None,
    ) -> int:
        """
        Count documents with optional category/status filters.

        Args:
            category: Filter by category name.
            status:   Filter by status.

        Returns:
            Number of matching documents.
        """
        query = "SELECT COUNT(*) FROM kb_documents WHERE 1=1"
        params: List[Any] = []

        if category:
            query += " AND category = ?"
            params.append(category)
        if status:
            query += " AND status = ?"
            params.append(status)

        conn = self._get_conn()
        try:
            c = conn.cursor()
            c.execute(query, params)
            return c.fetchone()[0]
        except sqlite3.Error as exc:
            logger.error("Failed to count documents: %s", exc)
            return 0
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Full-Text Search
    # ------------------------------------------------------------------

    @_retry_db_op()
    def search_fts(
        self, query: str, limit: int = 20, category: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Perform a BM25-ranked full-text keyword search via FTS5.

        Args:
            query:    Natural-language search query.
            limit:    Maximum results to return.
            category: Optional category filter.

        Returns:
            List of dicts with keys ``document_id``, ``title``, ``snippet``,
            ``rank``, ``category``.
        """
        if not query or not query.strip():
            return []

        # Escape FTS5 special characters for safe matching
        safe_query = self._sanitise_fts_query(query)
        if not safe_query:
            return []

        conn = self._get_conn()
        try:
            c = conn.cursor()
            sql = """
                SELECT
                    fts.document_id,
                    fts.title,
                    snippet(kb_documents_fts, 2, '<b>', '</b>', '…', 48) AS snippet,
                    fts.rank,
                    d.category,
                    d.source_path
                FROM kb_documents_fts fts
                JOIN kb_documents d ON d.id = fts.document_id
                WHERE kb_documents_fts MATCH ?
            """
            params: list[Any] = [safe_query]
            if category:
                sql += " AND d.category = ?"
                params.append(category)

            sql += " ORDER BY rank LIMIT ?"
            params.append(limit)

            c.execute(sql, tuple(params))
            results = []
            for row in c.fetchall():
                results.append(
                    {
                        "document_id": row["document_id"],
                        "title": row["title"],
                        "snippet": row["snippet"],
                        "rank": row["rank"],
                        "category": row["category"] or "Uncategorized",
                        "source_path": row["source_path"] or "",
                    }
                )
            logger.debug("FTS search for '%s' returned %d results", query, len(results))
            return results
        except sqlite3.OperationalError as exc:
            # FTS5 query syntax errors are common with user input
            logger.warning("FTS query failed for '%s': %s", query, exc)
            return []
        except sqlite3.Error as exc:
            logger.error("FTS search error: %s", exc)
            return []
        finally:
            conn.close()

    @staticmethod
    def _sanitise_fts_query(query: str) -> str:
        """
        Sanitise user input for safe use in an FTS5 MATCH expression.

        Wraps each token in double quotes to avoid FTS5 syntax errors from
        special characters (``AND``, ``OR``, ``NOT``, ``*``, ``-``, etc.).

        Args:
            query: Raw user query string.

        Returns:
            Sanitised FTS5 query string.
        """
        tokens = query.strip().split()
        if not tokens:
            return ""
        # Quote each token to treat them as literals
        quoted = []
        for t in tokens:
            t = t.strip()
            if t:
                # remove double quotes from the token itself to prevent escaping issues
                t_clean = t.replace('"', "")
                if t_clean:
                    quoted.append(f'"{t_clean}"')
        return " ".join(quoted)

    # ------------------------------------------------------------------
    # Hybrid Search (FTS5 + Qdrant via RRF)
    # ------------------------------------------------------------------

    def hybrid_search(
        self,
        query: str,
        rag_engine: Any,
        k: int = 10,
        category: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Combine FTS5 keyword search with Qdrant vector similarity search
        using Reciprocal Rank Fusion (RRF).

        The fused score for a document seen at rank *r* in result list *L* is:

            score += weight_L × 1 / (rrf_k + r + 1)

        where ``rrf_k`` is ``Config.KB_RRF_K`` (default 60).

        Args:
            query:      Natural-language query string.
            rag_engine: An initialised ``RAGEngine`` instance.
            k:          Number of final results to return.
            category:   Optional category filter.

        Returns:
            Sorted list of dicts with keys ``document_id``, ``title``,
            ``content``, ``source``, ``score``, ``search_type``, ``category``.
        """
        rrf_k = Config.KB_RRF_K
        fts_weight = Config.KB_FTS_WEIGHT
        vector_weight = Config.KB_VECTOR_WEIGHT
        fetch_k = k * 2

        # 1. FTS5 keyword results
        fts_results = self.search_fts(query, limit=fetch_k, category=category)

        # 2. Vector similarity results via RAGEngine
        vector_results: List[Any] = []
        try:
            vector_results = rag_engine.search(query, k=fetch_k, category=category)
        except Exception as exc:
            logger.warning("Vector search failed during hybrid search: %s", exc)

        # Accumulators: keyed by a canonical identifier
        scores: Dict[str, float] = {}
        metadata: Dict[str, Dict[str, Any]] = {}

        # 3a. Score FTS results
        for rank, result in enumerate(fts_results):
            key = (
                result.get("source_path")
                or result.get("title")
                or result["document_id"]
            )
            scores[key] = scores.get(key, 0.0) + fts_weight * (1.0 / (rrf_k + rank + 1))
            if key not in metadata:
                metadata[key] = {
                    "document_id": result["document_id"],
                    "title": result.get("title", ""),
                    "content": result.get("snippet", ""),
                    "source": result.get("source_path", ""),
                    "category": result.get("category", "Uncategorized"),
                    "search_type": "keyword",
                }

        # 3b. Score vector results
        for rank, result in enumerate(vector_results):
            # Use source as the canonical key for vector results
            key = getattr(result, "source", "") or _content_hash(
                getattr(result, "content", "")
            )
            scores[key] = scores.get(key, 0.0) + vector_weight * (
                1.0 / (rrf_k + rank + 1)
            )
            if key not in metadata:
                metadata[key] = {
                    "document_id": getattr(result, "document_id", ""),
                    "title": getattr(result, "source", ""),
                    "content": getattr(result, "content", ""),
                    "source": getattr(result, "source", ""),
                    "category": getattr(result, "metadata", {}).get(
                        "category", "Uncategorized"
                    ),
                    "search_type": "semantic",
                }
            else:
                # If we already have a keyword hit, mark as hybrid
                metadata[key]["search_type"] = "hybrid"
                # Prefer the richer vector content if snippet was truncated
                if len(getattr(result, "content", "")) > len(
                    metadata[key].get("content", "")
                ):
                    metadata[key]["content"] = getattr(result, "content", "")

        # 4. Sort by fused score descending and return top k
        ranked_keys = sorted(scores.keys(), key=scores.get, reverse=True)[:k]  # type: ignore
        merged: List[Dict[str, Any]] = []
        for key in ranked_keys:
            entry = metadata.get(key, {})
            entry["score"] = round(scores[key], 6)
            merged.append(entry)

        logger.info(
            "Hybrid search for '%s': %d FTS + %d vector → %d fused results",
            query,
            len(fts_results),
            len(vector_results),
            len(merged),
        )
        return merged

    # ------------------------------------------------------------------
    # Category Management
    # ------------------------------------------------------------------

    @_retry_db_op()
    def get_categories(self) -> List[Dict[str, Any]]:
        """
        Return all categories with their document counts.

        Returns:
            List of dicts with keys ``name``, ``description``, ``icon``,
            ``date_created``, ``document_count``.
        """
        conn = self._get_conn()
        try:
            c = conn.cursor()
            c.execute("""
                SELECT
                    kc.name,
                    kc.description,
                    kc.icon,
                    kc.date_created,
                    COUNT(kd.id) AS document_count
                FROM kb_categories kc
                LEFT JOIN kb_documents kd ON kd.category = kc.name
                GROUP BY kc.name
                ORDER BY kc.name
                """)
            return [dict(row) for row in c.fetchall()]
        except sqlite3.Error as exc:
            logger.error("Failed to get categories: %s", exc)
            return []
        finally:
            conn.close()

    @_retry_db_op()
    def add_category(self, name: str, description: str = "", icon: str = "") -> bool:
        """
        Add a new category.

        Args:
            name:        Category name (must be unique).
            description: Optional description.
            icon:        Optional text badge or icon label (no emojis).

        Returns:
            ``True`` on success, ``False`` on duplicate or error.
        """
        if not name or not name.strip():
            logger.warning("add_category called with empty name")
            return False

        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._get_conn()
        try:
            with self._lock:
                conn.execute(
                    "INSERT INTO kb_categories (name, description, icon, date_created) "
                    "VALUES (?, ?, ?, ?)",
                    (name.strip(), description, icon, now),
                )
                conn.commit()
            logger.info("Added KB category '%s'", name)
            return True
        except sqlite3.IntegrityError:
            logger.warning("Category '%s' already exists", name)
            return False
        except sqlite3.Error as exc:
            logger.error("Failed to add category '%s': %s", name, exc)
            return False
        finally:
            conn.close()

    @_retry_db_op()
    def delete_category(self, name: str) -> bool:
        """
        Delete a category only if no documents reference it.

        Args:
            name: Category name to delete.

        Returns:
            ``True`` if deleted, ``False`` if in use or not found.
        """
        conn = self._get_conn()
        try:
            with self._lock:
                c = conn.cursor()

                # Guard: refuse if documents still reference this category
                c.execute(
                    "SELECT COUNT(*) FROM kb_documents WHERE category = ?",
                    (name,),
                )
                if c.fetchone()[0] > 0:
                    logger.warning(
                        "Cannot delete category '%s': documents still reference it",
                        name,
                    )
                    return False

                c.execute("DELETE FROM kb_categories WHERE name = ?", (name,))
                conn.commit()
                deleted = c.rowcount > 0

            if deleted:
                logger.info("Deleted KB category '%s'", name)
            else:
                logger.warning("Category '%s' not found for deletion", name)
            return deleted
        except sqlite3.Error as exc:
            logger.error("Failed to delete category '%s': %s", name, exc)
            return False
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Tag Management
    # ------------------------------------------------------------------

    @_retry_db_op()
    def add_tag(self, name: str) -> bool:
        """
        Create a new tag.

        Args:
            name: Tag name (case-sensitive, must be unique).

        Returns:
            ``True`` if created, ``False`` on duplicate or error.
        """
        if not name or not name.strip():
            return False

        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._get_conn()
        try:
            with self._lock:
                conn.execute(
                    "INSERT OR IGNORE INTO kb_tags (name, date_created) VALUES (?, ?)",
                    (name.strip(), now),
                )
                conn.commit()
            return True
        except sqlite3.Error as exc:
            logger.error("Failed to add tag '%s': %s", name, exc)
            return False
        finally:
            conn.close()

    @_retry_db_op()
    def get_tags(self) -> List[str]:
        """
        Return all tag names sorted alphabetically.

        Returns:
            List of tag name strings.
        """
        conn = self._get_conn()
        try:
            c = conn.cursor()
            c.execute("SELECT name FROM kb_tags ORDER BY name")
            return [row["name"] for row in c.fetchall()]
        except sqlite3.Error as exc:
            logger.error("Failed to get tags: %s", exc)
            return []
        finally:
            conn.close()

    @_retry_db_op()
    def add_document_tags(self, document_id: str, tags: List[str]) -> None:
        """
        Attach tags to a document, creating any tags that don't exist yet.

        Args:
            document_id: UUID of the document.
            tags:        List of tag name strings.
        """
        if not tags:
            return

        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._get_conn()
        try:
            with self._lock:
                c = conn.cursor()
                for tag in tags:
                    tag = tag.strip()
                    if not tag:
                        continue
                    # Ensure the tag exists
                    c.execute(
                        "INSERT OR IGNORE INTO kb_tags (name, date_created) VALUES (?, ?)",
                        (tag, now),
                    )
                    # Link document ↔ tag
                    c.execute(
                        "INSERT OR IGNORE INTO kb_document_tags (document_id, tag_name) "
                        "VALUES (?, ?)",
                        (document_id, tag),
                    )
                conn.commit()
        except sqlite3.Error as exc:
            logger.error("Failed to add tags to document %s: %s", document_id, exc)
        finally:
            conn.close()

    @_retry_db_op()
    def remove_document_tag(self, document_id: str, tag_name: str) -> bool:
        """
        Remove a single tag from a document.

        Args:
            document_id: UUID of the document.
            tag_name:    Tag to detach.

        Returns:
            ``True`` if the association was removed, ``False`` otherwise.
        """
        conn = self._get_conn()
        try:
            with self._lock:
                c = conn.cursor()
                c.execute(
                    "DELETE FROM kb_document_tags WHERE document_id = ? AND tag_name = ?",
                    (document_id, tag_name),
                )
                conn.commit()
                return c.rowcount > 0
        except sqlite3.Error as exc:
            logger.error(
                "Failed to remove tag '%s' from document %s: %s",
                tag_name,
                document_id,
                exc,
            )
            return False
        finally:
            conn.close()

    @_retry_db_op()
    def get_document_tags(self, document_id: str) -> List[str]:
        """
        Get all tags for a specific document.

        Args:
            document_id: UUID of the document.

        Returns:
            List of tag name strings.
        """
        conn = self._get_conn()
        try:
            c = conn.cursor()
            c.execute(
                "SELECT tag_name FROM kb_document_tags WHERE document_id = ? ORDER BY tag_name",
                (document_id,),
            )
            return [row["tag_name"] for row in c.fetchall()]
        except sqlite3.Error as exc:
            logger.error("Failed to get tags for document %s: %s", document_id, exc)
            return []
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Analytics / Statistics
    # ------------------------------------------------------------------

    @_retry_db_op()
    def get_stats(self) -> Dict[str, Any]:
        """
        Return high-level Knowledge Base statistics.

        Returns:
            Dict with keys:
            - ``total_documents``: int
            - ``total_chunks``: int (sum of all chunk_count)
            - ``categories_used``: int (distinct categories on documents)
            - ``file_types``: list of distinct file type strings
            - ``recent_documents``: list of the last 5 document dicts
            - ``status_breakdown``: dict mapping status → count
        """
        conn = self._get_conn()
        try:
            c = conn.cursor()

            # Total documents
            c.execute("SELECT COUNT(*) FROM kb_documents")
            total_docs = c.fetchone()[0]

            # Total chunks
            c.execute("SELECT COALESCE(SUM(chunk_count), 0) FROM kb_documents")
            total_chunks = c.fetchone()[0]

            # Categories used
            c.execute("SELECT COUNT(DISTINCT category) FROM kb_documents")
            categories_used = c.fetchone()[0]

            # File types
            c.execute("SELECT DISTINCT file_type FROM kb_documents ORDER BY file_type")
            file_types = [row["file_type"] for row in c.fetchall()]

            # Recent documents
            c.execute(
                "SELECT id, title, category, date_added, status "
                "FROM kb_documents ORDER BY date_added DESC LIMIT 5"
            )
            recent = [dict(row) for row in c.fetchall()]

            # Status breakdown
            c.execute(
                "SELECT status, COUNT(*) AS cnt FROM kb_documents GROUP BY status"
            )
            status_breakdown = {row["status"]: row["cnt"] for row in c.fetchall()}

            return {
                "total_documents": total_docs,
                "total_chunks": total_chunks,
                "categories_used": categories_used,
                "file_types": file_types,
                "recent_documents": recent,
                "status_breakdown": status_breakdown,
            }
        except sqlite3.Error as exc:
            logger.error("Failed to get KB stats: %s", exc)
            return {
                "total_documents": 0,
                "total_chunks": 0,
                "categories_used": 0,
                "file_types": [],
                "recent_documents": [],
                "status_breakdown": {},
            }
        finally:
            conn.close()

    @_retry_db_op()
    def get_category_distribution(self) -> List[Dict[str, Any]]:
        """
        Return document counts per category for Plotly chart rendering.

        Returns:
            List of dicts ``[{category: str, count: int}, ...]``.
        """
        conn = self._get_conn()
        try:
            c = conn.cursor()
            c.execute("""
                SELECT category, COUNT(*) AS count
                FROM kb_documents
                GROUP BY category
                ORDER BY count DESC
                """)
            return [dict(row) for row in c.fetchall()]
        except sqlite3.Error as exc:
            logger.error("Failed to get category distribution: %s", exc)
            return []
        finally:
            conn.close()

    @_retry_db_op()
    def get_ingestion_timeline(self) -> List[Dict[str, Any]]:
        """
        Return daily document ingestion counts for Plotly timeline charts.

        Returns:
            List of dicts ``[{date: str, count: int}, ...]`` ordered by date
            ascending.
        """
        conn = self._get_conn()
        try:
            c = conn.cursor()
            c.execute("""
                SELECT
                    SUBSTR(date_added, 1, 10) AS date,
                    COUNT(*) AS count
                FROM kb_documents
                GROUP BY SUBSTR(date_added, 1, 10)
                ORDER BY date ASC
                """)
            return [dict(row) for row in c.fetchall()]
        except sqlite3.Error as exc:
            logger.error("Failed to get ingestion timeline: %s", exc)
            return []
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------

    @_retry_db_op()
    def export_document_list(self) -> str:
        """
        Export the full document inventory as a CSV string.

        Returns:
            UTF-8 encoded CSV string with headers.
        """
        conn = self._get_conn()
        try:
            c = conn.cursor()
            c.execute("""
                SELECT
                    id, title, source_path, category, date_added,
                    file_size, chunk_count, file_type, summary, status
                FROM kb_documents
                ORDER BY date_added DESC
                """)
            rows = c.fetchall()

            if not rows:
                return "ID,Title,Source Path,Category,Date Added,File Size (bytes),Chunk Count,File Type,Summary,Status,Tags\n"

            doc_ids = [row["id"] for row in rows]
            placeholders = ",".join("?" * len(doc_ids))
            query = f"SELECT document_id, tag_name FROM kb_document_tags WHERE document_id IN ({placeholders})"  # nosec B608
            c.execute(query, doc_ids)
            tags_by_doc: dict[str, list[str]] = {}
            for tag_row in c.fetchall():
                tags_by_doc.setdefault(tag_row["document_id"], []).append(
                    tag_row["tag_name"]
                )

            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(
                [
                    "ID",
                    "Title",
                    "Source Path",
                    "Category",
                    "Date Added",
                    "File Size (bytes)",
                    "Chunk Count",
                    "File Type",
                    "Summary",
                    "Status",
                    "Tags",
                ]
            )
            for row in rows:
                tags = tags_by_doc.get(row["id"], [])
                writer.writerow(
                    [
                        row["id"],
                        row["title"],
                        row["source_path"],
                        row["category"],
                        row["date_added"],
                        row["file_size"],
                        row["chunk_count"],
                        row["file_type"],
                        row["summary"],
                        row["status"],
                        "; ".join(tags),
                    ]
                )

            csv_str = output.getvalue()
            logger.info("Exported %d documents to CSV", len(rows))
            return csv_str
        except sqlite3.Error as exc:
            logger.error("Failed to export document list: %s", exc)
            return ""
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------


def _content_hash(text: str) -> str:
    """
    Return a short SHA-256 hex digest of *text* for use as a de-dup key.

    Args:
        text (str): The input text to hash.

    Returns:
        str: A 16-character hexadecimal string representing the hash.
    """
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


__all__ = ["KBDocument", "KnowledgeBaseManager"]
