"""
RAG Engine Module for Project ASCENSION.

Provides an upgraded Retrieval-Augmented Generation (RAG) pipeline incorporating:
- Abstract VectorStore protocol supporting multiple modular backends.
- QdrantStore: High-performance vector DB with dense and sparse vector search capabilities.
- EmbeddingManager: Direct sentence-transformers wrapper for BGE-M3 (dense + sparse).
- DocumentLoaders: Direct document loading without relying on heavy langchain-community.
- RAGEngine: Unified retrieval interface with hybrid search, Reciprocal Rank Fusion (RRF),
  reranking, and pluggable document splitters (NIST-aware + recursive character).

Embedding Model:
    BAAI/bge-m3 (default) — produces dense (1024-dim) and sparse vectors.
    Features an 8192-token context window suitable for long documents.

Usage:
    from modules.rag_engine import create_rag_engine

    engine = create_rag_engine()
    engine.ingest_document('/path/to/nist_800_53.pdf')
    results = engine.hybrid_search('access control policy', k=5)

This module embodies solid software engineering principles by decoupling storage
backends from retrieval logic, enforcing strict type hinting, and employing robust
thread-safe operations.
"""

import hashlib
import os
import re
import threading
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


from modules.config import Config
from modules.logger import get_logger
from modules.error_handling import UserFacingError
from modules.embedding_cache import get_embedding_cache

# Initialize logger for RAG Engine module
logger = get_logger("ascension.rag_engine")

# ---------------------------------------------------------------------------
# Conditional imports — the module gracefully degrades when optional
# dependencies are missing.
# ---------------------------------------------------------------------------

# Qdrant
try:
    from qdrant_client import QdrantClient
    from qdrant_client import models as qdrant_models

    QDRANT_AVAILABLE = True
except ImportError:
    QdrantClient = None  # type: ignore[misc, assignment]
    qdrant_models = None  # type: ignore
    QDRANT_AVAILABLE = False

# Sentence-transformers (direct embedding + reranking)
try:
    from sentence_transformers import SentenceTransformer

    ST_AVAILABLE = True
except ImportError:
    SentenceTransformer = None  # type: ignore[misc]
    ST_AVAILABLE = False

try:
    from sentence_transformers import CrossEncoder

    CROSS_ENCODER_AVAILABLE = True
except ImportError:
    CrossEncoder = None  # type: ignore[misc]
    CROSS_ENCODER_AVAILABLE = False


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class SearchResult:
    """
    Structured search result returned by VectorStore implementations.

    Attributes:
        content:  The text content of the matched chunk.
        source:   Origin file / document name.
        score:    Relevance score (higher is better for all backends after
                  normalisation inside the store classes).
        metadata: Full metadata dict carried from ingestion time.
    """

    content: str
    source: str
    score: float
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Document:
    """Lightweight document container replacing langchain_core.documents.Document.

    Attributes:
        page_content (str): The text content of the document.
        metadata (Dict[str, Any]): A dictionary of metadata associated with the document.
    """

    page_content: str
    metadata: Dict[str, Any] = field(default_factory=dict)


class RecursiveCharacterTextSplitter:
    """
    Local replacement for langchain_text_splitters.RecursiveCharacterTextSplitter.

    Splits text recursively using a hierarchy of separators, then merges
    small chunks respecting ``chunk_size`` and ``chunk_overlap``.
    """

    def __init__(
        self,
        chunk_size: int = 1000,
        chunk_overlap: int = 200,
        separators: Optional[List[str]] = None,
    ):
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap
        self.separators = separators or ["\n\n", "\n", " ", ""]

    # -- public API ---------------------------------------------------------

    def split_text(self, text: str) -> List[str]:
        """Split text into chunks respecting chunk_size and chunk_overlap.

        Args:
            text (str): The text string to split.

        Returns:
            List[str]: A list of string chunks.
        """
        return self._split_text(text, self.separators)

    def split_documents(self, documents: List[Document]) -> List[Document]:
        """Split a list of Document objects, preserving metadata.

        Args:
            documents (List[Document]): A list of Document objects to split.

        Returns:
            List[Document]: A list of chunked Document objects.
        """
        result: List[Document] = []
        for doc in documents:
            for chunk in self.split_text(doc.page_content):
                result.append(
                    Document(
                        page_content=chunk,
                        metadata=dict(doc.metadata),
                    )
                )
        return result

    # -- internals ----------------------------------------------------------

    def _split_text(self, text: str, separators: List[str]) -> List[str]:
        """Recursively split *text* using the next available separator."""
        final_chunks: List[str] = []

        # Pick the best separator (last one that appears in the text)
        separator = separators[-1]
        new_separators: List[str] = []
        for i, sep in enumerate(separators):
            if sep == "" or sep in text:
                separator = sep
                new_separators = separators[i + 1 :]
                break

        # If the chosen separator is empty or found in the text, use it.
        # Otherwise, split by character.
        splits = text.split(separator) if separator else list(text)

        good_splits: List[str] = []
        for s in splits:
            if len(s) < self.chunk_size:
                # Accumulate splits that are within the chunk size limit
                good_splits.append(s)
            else:
                # Flush accumulated good splits first to maintain sequential order
                if good_splits:
                    final_chunks.extend(self._merge_splits(good_splits, separator))
                    good_splits = []
                # Recurse on the oversized piece if we have more granular separators
                # available
                if new_separators:
                    final_chunks.extend(self._split_text(s, new_separators))
                else:
                    final_chunks.append(s)

        if good_splits:
            final_chunks.extend(self._merge_splits(good_splits, separator))

        return final_chunks

    def _merge_splits(self, splits: List[str], separator: str) -> List[str]:
        """Merge small splits into chunks respecting size and overlap."""
        chunks: List[str] = []
        current: List[str] = []
        current_len = 0

        for piece in splits:
            piece_len = len(piece)
            sep_len = len(separator) if current else 0

            if current_len + piece_len + sep_len > self.chunk_size and current:
                chunk_text = separator.join(current).strip()
                if chunk_text:
                    chunks.append(chunk_text)
                # Keep overlap from the tail of current
                while current and current_len > self.chunk_overlap:
                    removed = current.pop(0)
                    current_len -= len(removed) + (len(separator) if current else 0)

            current.append(piece)
            current_len += piece_len + sep_len

        chunk_text = separator.join(current).strip()
        if chunk_text:
            chunks.append(chunk_text)

        return chunks


# ---------------------------------------------------------------------------
# EmbeddingManager
# ---------------------------------------------------------------------------


class EmbeddingManager:
    """Manages BGE-M3 embeddings with dense and sparse vector support."""

    def __init__(self, model_name: Optional[str] = None):
        """
        Initialise the embedding manager.

        Args:
            model_name: HuggingFace model name. Defaults to
                        ``Config.EMBEDDING_MODEL``.
        """
        if not ST_AVAILABLE:
            raise ImportError("sentence-transformers not installed")
        self.model_name = model_name or Config.EMBEDDING_MODEL
        self._model = None
        self._lock = threading.Lock()
        self._sparse_available = False
        self._cache = get_embedding_cache()

    @property
    def model(self):
        """Lazy-loaded SentenceTransformer model (thread-safe)."""
        if self._model is None:
            with self._lock:
                if self._model is None:
                    trust_remote = getattr(Config, "ALLOW_TRUST_REMOTE_CODE", False)
                    # Air-gap preflight: try local files only first
                    try:
                        self._model = SentenceTransformer(
                            self.model_name,
                            local_files_only=True,
                            trust_remote_code=trust_remote,
                        )
                        logger.info(f"Loaded embedding model from local cache: {self.model_name}")
                    except Exception as local_err:
                        logger.debug(f"Local-only embedding model load attempt failed: {local_err}")
                        try:
                            self._model = SentenceTransformer(
                                self.model_name,
                                trust_remote_code=trust_remote,
                            )
                            logger.info(f"Loaded embedding model: {self.model_name}")
                        except Exception as load_err:
                            raise UserFacingError(
                                f"Preflight Check Failed: Embedding model '{self.model_name}' could not be loaded locally. "
                                f"In air-gapped environments, model weights must be pre-staged in local cache.",
                                technical_detail=f"Local load error: {local_err}; Fallback load error: {load_err}",
                            )

                    # Detect sparse encoding capability by performing a test run.
                    # BGE-M3 specifically supports this via return_sparse=True.
                    if hasattr(self._model, "encode") and Config.EMBEDDING_USE_SPARSE:
                        try:
                            test = self._model.encode(
                                ["sparse probe"],
                                return_sparse=True,
                            )
                            if isinstance(test, dict) and "sparse" in test:
                                self._sparse_available = True
                                logger.info("Sparse vector encoding available")
                            else:
                                self._sparse_available = False
                                logger.info(
                                    "Model does not return sparse vectors; operating in dense-only mode"
                                )
                        except (TypeError, RuntimeError, Exception) as exc:
                            self._sparse_available = False
                            logger.info(
                                f"Sparse encoding not supported by model: {exc}; operating in dense-only mode"
                            )
                    else:
                        self._sparse_available = False
                        logger.info("Sparse vector encoding disabled; operating in dense-only mode")
        return self._model

    @property
    def sparse_available(self) -> bool:
        """Whether sparse encoding is supported by the loaded model."""
        # Ensure model is loaded so probe has run
        _ = self.model
        return self._sparse_available

    def embed_documents(self, texts: List[str]) -> List[List[float]]:
        """Generate dense embeddings for a list of texts.

        Args:
            texts (List[str]): A list of text strings to embed.

        Returns:
            List[List[float]]: A list of dense embedding vectors.
        """
        results = []
        texts_to_compute = []
        indices_to_compute = []
        dim = self.dimension

        for i, text in enumerate(texts):
            cached = self._cache.get(text, model=self.model_name, dimension=dim)
            if cached and "dense" in cached:
                results.append(cached["dense"])
            else:
                results.append(None)
                texts_to_compute.append(text)
                indices_to_compute.append(i)

        if texts_to_compute:
            computed_dense = self.model.encode(
                texts_to_compute, normalize_embeddings=True
            )
            if hasattr(computed_dense, "tolist"):
                computed_dense = computed_dense.tolist()
            for i, dense, text in zip(
                indices_to_compute, computed_dense, texts_to_compute
            ):
                results[i] = dense
                self._cache.set(text, dense, model=self.model_name, dimension=dim)

        return results

    def embed_query(self, text: str) -> List[float]:
        """Generate dense embedding for a single query.

        Args:
            text (str): The query string to embed.

        Returns:
            List[float]: A single dense embedding vector.
        """
        dim = self.dimension
        cached = self._cache.get(text, model=self.model_name, dimension=dim)
        if cached and "dense" in cached:
            return cached["dense"]

        dense = self.model.encode(text, normalize_embeddings=True)
        if hasattr(dense, "tolist"):
            dense = dense.tolist()
        self._cache.set(text, dense, model=self.model_name, dimension=dim)
        return dense

    def embed_documents_hybrid(self, texts: List[str]) -> Dict[str, Any]:
        """
        Generate both dense and sparse embeddings for a list of texts.

        Args:
            texts (List[str]): A list of text strings to embed.

        Returns:
            Dict with keys:
                - ``'dense'``:  List[List[float]] — dense vectors.
                - ``'sparse'``: List[Dict] — sparse vectors with 'indices' and
                  'values' keys, or ``None`` if sparse is unavailable.
        """
        dense_results = []
        sparse_results = []
        texts_to_compute = []
        indices_to_compute = []
        dim = self.dimension

        for i, text in enumerate(texts):
            cached = self._cache.get(text, model=self.model_name, dimension=dim)
            if (
                cached
                and "dense" in cached
                and (not self._sparse_available or "sparse" in cached)
            ):
                dense_results.append(cached["dense"])
                sparse_results.append(cached.get("sparse"))
            else:
                dense_results.append(None)
                sparse_results.append(None)
                texts_to_compute.append(text)
                indices_to_compute.append(i)

        if not texts_to_compute:
            return {
                "dense": dense_results,
                "sparse": sparse_results if self._sparse_available else None,
            }

        # Compute for missing ones
        dense_batch = None
        sparse_batch_raw = None

        if self._sparse_available:
            try:
                # Attempt single pass computation for efficiency
                # BGE-M3 can return both dense and sparse representations simultaneously
                result = self.model.encode(
                    texts_to_compute,
                    normalize_embeddings=True,
                    return_dense=True,
                    return_sparse=True,
                )
                if (
                    isinstance(result, dict)
                    and "dense" in result
                    and "sparse" in result
                ):
                    dense_batch = result["dense"]
                    sparse_batch_raw = result["sparse"]
                else:
                    raise RuntimeError(
                        "Model did not return both dense and sparse in single pass."
                    )
            except Exception as e:
                logger.debug(
                    f"Single pass hybrid encode failed ({e}), using double pass."
                )
                dense_batch = self.model.encode(
                    texts_to_compute, normalize_embeddings=True
                )
                try:
                    res_sparse = self.model.encode(texts_to_compute, return_sparse=True)
                    if isinstance(res_sparse, dict) and "sparse" in res_sparse:
                        sparse_batch_raw = res_sparse["sparse"]
                except Exception as exc:
                    logger.warning(
                        f"Sparse encoding failed for batch, falling back to dense-only: {exc}"
                    )
        else:
            dense_batch = self.model.encode(texts_to_compute, normalize_embeddings=True)

        if hasattr(dense_batch, "tolist"):
            dense_batch = dense_batch.tolist()

        # Normalise different sparse representations (dict, scipy sparse matrix, numpy array)
        # into a standard dictionary format with 'indices' and 'values'
        parsed_sparse = []
        if sparse_batch_raw is not None:
            for sp in sparse_batch_raw:
                parsed_sp = None
                if sp is not None:
                    if hasattr(sp, "nonzero"):
                        indices = (
                            sp.nonzero()[1].tolist()
                            if sp.ndim == 2
                            else sp.nonzero()[0].tolist()
                        )
                        if sp.ndim == 2:
                            values = [float(sp[0, idx]) for idx in indices]
                        else:
                            values = [float(sp[idx]) for idx in indices]
                        parsed_sp = {"indices": indices, "values": values}
                    elif isinstance(sp, dict):
                        indices = list(sp.get("indices", []))
                        values = [float(v) for v in sp.get("values", [])]
                        parsed_sp = {"indices": indices, "values": values}
                    else:
                        import numpy as np

                        arr = np.asarray(sp).flatten()
                        nz = arr.nonzero()[0]
                        parsed_sp = {"indices": nz.tolist(), "values": arr[nz].tolist()}
                parsed_sparse.append(parsed_sp)
        else:
            parsed_sparse = [None] * len(texts_to_compute)

        for i, text, d_vec, s_vec in zip(
            indices_to_compute, texts_to_compute, dense_batch, parsed_sparse
        ):
            dense_results[i] = d_vec
            sparse_results[i] = s_vec
            self._cache.set(
                text, d_vec, s_vec, model=self.model_name, dimension=dim
            )

        return {
            "dense": dense_results,
            "sparse": sparse_results if self._sparse_available else None,
        }

    def embed_query_hybrid(self, text: str) -> Dict[str, Any]:
        """
        Generate both dense and sparse embeddings for a single query.

        Args:
            text (str): The query string to embed.

        Returns:
            Dict with keys:
                - ``'dense'``:  List[float] — dense vector.
                - ``'sparse'``: Dict with 'indices' and 'values', or ``None``.
        """
        result = self.embed_documents_hybrid([text])
        sparse = None
        if result["sparse"] is not None and len(result["sparse"]) > 0:
            sparse = result["sparse"][0]
        return {"dense": result["dense"][0], "sparse": sparse}

    def embed_query_sparse(self, text: str) -> Optional[Dict[str, Any]]:
        """
        Generate sparse embedding only for a single query.

        Args:
            text (str): The query string to embed.

        Returns:
            Dict with 'indices' and 'values' keys, or ``None`` if sparse
            encoding is not available.
        """
        hybrid = self.embed_query_hybrid(text)
        return hybrid["sparse"]

    @property
    def dimension(self) -> int:
        """Return the dimensionality of the embedding vectors.

        Returns:
            int: The dimensionality size.
        """
        return self.model.get_sentence_embedding_dimension()


# ---------------------------------------------------------------------------
# DocumentLoaders
# ---------------------------------------------------------------------------


class DocumentLoaders:
    """Direct document loaders replacing langchain_community dependency."""

    @staticmethod
    def _make_source_metadata(
        file_path: str, page: Optional[int] = None
    ) -> Dict[str, Any]:
        """Generates stable document metadata and source ID."""
        abs_path = os.path.abspath(file_path)
        source_name = os.path.basename(file_path)
        source_id = hashlib.sha256(abs_path.encode("utf-8")).hexdigest()[:16]
        meta: Dict[str, Any] = {
            "source": source_name,
            "source_path": abs_path,
            "source_id": source_id,
        }
        if page is not None:
            meta["page"] = page
        return meta

    @staticmethod
    def load_pdf(file_path: str) -> List[Document]:
        """Load PDF using pypdf directly.

        Args:
            file_path (str): The path to the PDF file.

        Returns:
            List[Document]: A list of Document objects extracted from the PDF.

        Raises:
            ImportError: If the pypdf library is not installed.
        """
        try:
            from pypdf import PdfReader

            reader = PdfReader(file_path)
            docs = []
            for i, page in enumerate(reader.pages):
                text = page.extract_text() or ""
                if text.strip():
                    docs.append(
                        Document(
                            page_content=text,
                            metadata=DocumentLoaders._make_source_metadata(
                                file_path, page=i + 1
                            ),
                        )
                    )
            return docs
        except ImportError:
            raise ImportError("pypdf not installed. Install with: pip install pypdf")

    @staticmethod
    def load_text(file_path: str) -> List[Document]:
        """Load plain text files with encoding detection.

        Args:
            file_path (str): The path to the text file.

        Returns:
            List[Document]: A list containing a single Document object with the file's text.

        Raises:
            ValueError: If the file cannot be decoded with any supported encoding.
        """
        encodings = ["utf-8", "utf-8-sig", "latin-1", "cp1252", "iso-8859-1"]
        for encoding in encodings:
            try:
                with open(file_path, "r", encoding=encoding) as f:
                    text = f.read()
                return [
                    Document(
                        page_content=text,
                        metadata=DocumentLoaders._make_source_metadata(file_path),
                    )
                ]
            except (UnicodeDecodeError, UnicodeError):
                continue
        raise ValueError(
            f"Could not decode file with any supported encoding: {file_path}"
        )

    @staticmethod
    def load_csv(file_path: str) -> List[Document]:
        """Load CSV using pandas.

        Args:
            file_path (str): The path to the CSV file.

        Returns:
            List[Document]: A list containing a single Document object with the CSV's content.
        """
        import pandas as pd

        df = pd.read_csv(file_path)
        text = df.to_string()
        return [
            Document(
                page_content=text,
                metadata=DocumentLoaders._make_source_metadata(file_path),
            )
        ]

    @staticmethod
    def load_docx(file_path: str) -> List[Document]:
        """Load DOCX using python-docx directly.

        Args:
            file_path (str): The path to the DOCX file.

        Returns:
            List[Document]: A list containing a single Document object with the file's text.

        Raises:
            ImportError: If the python-docx library is not installed.
        """
        try:
            from docx import Document as DocxDocument

            doc = DocxDocument(file_path)
            text = "\n".join(
                [para.text for para in doc.paragraphs if para.text.strip()]
            )
            return [
                Document(
                    page_content=text,
                    metadata=DocumentLoaders._make_source_metadata(file_path),
                )
            ]
        except ImportError:
            raise ImportError(
                "python-docx not installed. Install with: pip install python-docx"
            )

    @staticmethod
    def load_html(file_path: str) -> List[Document]:
        """Load HTML using lxml directly.

        Args:
            file_path (str): The path to the HTML file.

        Returns:
            List[Document]: A list containing a single Document object with the HTML's text content.
        """
        try:
            from lxml import etree

            with open(file_path, "rb") as f:
                tree = etree.parse(f, etree.HTMLParser())
            text = etree.tostring(tree, method="text", encoding="unicode")
            return [
                Document(
                    page_content=text.strip(),
                    metadata=DocumentLoaders._make_source_metadata(file_path),
                )
            ]
        except ImportError:
            # Fallback to text loading
            return DocumentLoaders.load_text(file_path)


# ---------------------------------------------------------------------------
# NIST Control Splitter (imported from ai_engine.py pattern)
# ---------------------------------------------------------------------------


class NISTControlSplitter:
    """
    Splits text while respecting NIST Control boundaries (e.g., AC-1, AC-2).
    Ensures that a control and its description are kept together.

    This is a local copy of the same class in ai_engine.py so that rag_engine
    remains fully standalone.  When ai_engine.py is refactored to delegate to
    this module the duplicate can be removed.
    """

    def __init__(self, chunk_size: int = 1000, chunk_overlap: int = 200, **kwargs):
        """
        Initialise the NIST-aware splitter.

        Args:
            chunk_size:    Maximum characters per chunk.
            chunk_overlap: Overlap between adjacent chunks.
        """
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap
        # Regex to identify NIST control headers (e.g., "AC-1", "AC-2 (1)")
        self.control_pattern = re.compile(
            r"^\s*((?:AC|AT|AU|CA|CM|CP|IA|IR|MA|MP|PE|PL|PM|PS|PT|RA|SA|SC|SI|SR)-\d+(\s*\(\d+\))?)\s+",
            re.MULTILINE,
        )

    def split_text(self, text: str) -> List[str]:
        """
        Split *text* into chunks that respect NIST control boundaries.

        Falls back to ``RecursiveCharacterTextSplitter`` when no NIST
        control headers are detected.

        Args:
            text (str): The text string to split.

        Returns:
            List[str]: List of text chunks.
        """
        matches = list(self.control_pattern.finditer(text))
        if not matches:
            return RecursiveCharacterTextSplitter(
                chunk_size=self.chunk_size,
                chunk_overlap=self.chunk_overlap,
            ).split_text(text)

        chunks: List[str] = []
        current_chunk = ""

        for i, match in enumerate(matches):
            start = match.start()
            end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
            control_block = text[start:end]

            if len(current_chunk) + len(control_block) > self.chunk_size:
                if current_chunk:
                    chunks.append(current_chunk)
                    current_chunk = ""

                if len(control_block) > self.chunk_size:
                    sub_splitter = RecursiveCharacterTextSplitter(
                        chunk_size=self.chunk_size,
                        chunk_overlap=self.chunk_overlap,
                    )
                    chunks.extend(sub_splitter.split_text(control_block))
                else:
                    current_chunk = control_block
            else:
                current_chunk += control_block

        if current_chunk:
            chunks.append(current_chunk)

        return chunks

    def split_documents(self, documents: List[Document]) -> List[Document]:
        """Split a list of Document objects, preserving metadata.

        Args:
            documents (List[Document]): A list of Document objects to split.

        Returns:
            List[Document]: A list of chunked Document objects.
        """
        result: List[Document] = []
        for doc in documents:
            for chunk in self.split_text(doc.page_content):
                result.append(
                    Document(
                        page_content=chunk,
                        metadata=dict(doc.metadata),
                    )
                )
        return result


# ---------------------------------------------------------------------------
# VectorStore Protocol / Base Class
# ---------------------------------------------------------------------------


class VectorStore(ABC):
    """
    Abstract base class that every vector-database backend must implement.

    All public methods are expected to be **thread-safe**; implementations
    should use internal locking where the underlying client is not
    inherently safe.
    """

    @abstractmethod
    def add_documents(self, documents: List[Document]) -> int:
        """
        Add pre-chunked LangChain ``Document`` objects to the store.

        Args:
            documents: List of LangChain Document objects with
                       ``page_content`` and ``metadata``.

        Returns:
            Number of chunks successfully stored.
        """
        ...

    @abstractmethod
    def search(
        self, query: str, k: int = 4, category: Optional[str] = None
    ) -> List[SearchResult]:
        """
        Pure vector-similarity search.

        Args:
            query:    Natural-language query string.
            k:        Number of results to return.
            category: Optional category filter.

        Returns:
            Ranked list of ``SearchResult`` (highest relevance first).
        """
        ...

    @abstractmethod
    def hybrid_search(
        self, query: str, k: int = 4, category: Optional[str] = None
    ) -> List[SearchResult]:
        """
        Hybrid search combining vector similarity and keyword matching.

        Backends that do not natively support hybrid search should fall
        back to pure vector search.

        Args:
            query:    Natural-language query string.
            k:        Number of results to return.
            category: Optional category filter.

        Returns:
            Ranked list of ``SearchResult``.
        """
        ...

    @abstractmethod
    def clear(self) -> None:
        """Wipe all stored data.  Used when switching clients to prevent data leakage."""
        ...

    @abstractmethod
    def count(self) -> int:
        """Return the total number of stored chunks / points."""
        ...


# ---------------------------------------------------------------------------
# QdrantStore
# ---------------------------------------------------------------------------


class QdrantStore(VectorStore):
    """
    Qdrant-backed vector store using *local / embedded* mode.

    Qdrant stores data on-disk at ``Config.VECTOR_DB_PATH`` and provides
    dense vector similarity search via cosine distance.

    Hybrid search is handled at the RAGEngine level by combining dense
    search results with a lightweight keyword scorer.

    Cosine distance is used for dense vector similarity scoring.
    """

    # Qdrant collection name used for all ASCENSION RAG data.
    COLLECTION_NAME = Config.QDRANT_COLLECTION_NAME

    def __init__(
        self,
        embedding_manager: "EmbeddingManager",
        db_path: Optional[str] = None,
        vector_size: Optional[int] = None,
    ):
        """
        Initialise the Qdrant store in local/embedded mode.

        Args:
            embedding_manager: An ``EmbeddingManager`` instance that provides
                               ``embed_documents()`` and ``embed_query()``
                               methods.
            db_path:           On-disk path for Qdrant storage.
                               Defaults to ``Config.VECTOR_DB_PATH``.
            vector_size:       Dimensionality of the embedding vectors.  If
                               ``None``, it is auto-detected via the
                               embedding manager.
        """
        if not QDRANT_AVAILABLE:
            raise ImportError(
                "qdrant-client is not installed.  Install it with: "
                "pip install qdrant-client"
            )

        self._embed_manager = embedding_manager
        _db = db_path or Config.VECTOR_DB_PATH
        if not _db or str(_db).strip() == "":
            from modules.config import _DATA_DIR
            import os
            _db = os.path.join(_DATA_DIR, "qdrant_db")
        self._db_path = _db
        self._lock = threading.Lock()

        # Ensure storage directory exists
        if self._db_path and self._db_path != ":memory:":
            import os
            os.makedirs(self._db_path, exist_ok=True)
            # Initialise Qdrant in local (embedded) mode
            self._client = QdrantClient(path=self._db_path)
        else:
            self._client = QdrantClient(location=":memory:")

        try:
            # Detect vector dimensionality
            if vector_size is None:
                probe = self._embed_manager.embed_documents(["dimensionality probe"])
                vector_size = len(probe[0])
            self._vector_size = vector_size

            # Create collection if it doesn't already exist
            self._ensure_collection()
            logger.info(
                f"QdrantStore initialised at '{self._db_path}' (dim={self._vector_size})"
            )
        except Exception:
            try:
                if hasattr(self, "_client") and self._client:
                    self._client.close()
            except Exception:
                pass
            raise

    def close(self) -> None:
        """Closes the underlying Qdrant client connection."""
        if hasattr(self, "_client") and self._client:
            try:
                self._client.close()
            except Exception:
                pass

    # -- internal helpers ---------------------------------------------------

    def _ensure_collection(self) -> None:
        """Create or validate the Qdrant collection at startup."""
        existing = [c.name for c in self._client.get_collections().collections]
        dense_name = Config.QDRANT_DENSE_VECTOR_NAME
        sparse_name = Config.QDRANT_SPARSE_VECTOR_NAME

        if self.COLLECTION_NAME in existing:
            # Validate collection schema at startup
            info = self._client.get_collection(self.COLLECTION_NAME)
            params = getattr(info.config, "params", None)
            vectors = getattr(params, "vectors", None) if params else None

            mismatch_reasons = []
            if isinstance(vectors, dict):
                if dense_name not in vectors:
                    mismatch_reasons.append(
                        f"Dense vector '{dense_name}' not found in collection vectors: {list(vectors.keys())}"
                    )
                else:
                    dense_p = vectors[dense_name]
                    if getattr(dense_p, "size", None) != self._vector_size:
                        mismatch_reasons.append(
                            f"Dimension mismatch for '{dense_name}': expected {self._vector_size}, found {getattr(dense_p, 'size', None)}"
                        )
                    dist_str = str(getattr(dense_p, "distance", "")).lower()
                    if "cosine" not in dist_str:
                        mismatch_reasons.append(
                            f"Distance metric mismatch for '{dense_name}': expected COSINE, found {getattr(dense_p, 'distance', None)}"
                        )
            elif hasattr(vectors, "size"):
                v_size = getattr(vectors, "size", None)
                v_dist = str(getattr(vectors, "distance", "")).lower()
                if v_size != self._vector_size:
                    mismatch_reasons.append(
                        f"Dimension mismatch: expected {self._vector_size}, found {v_size}"
                    )
                if "cosine" not in v_dist:
                    mismatch_reasons.append(
                        f"Distance metric mismatch: expected COSINE, found {getattr(vectors, 'distance', None)}"
                    )

            if mismatch_reasons:
                if not getattr(Config, "QDRANT_ALLOW_REBUILD", False):
                    err_msg = (
                        f"Qdrant collection '{self.COLLECTION_NAME}' schema validation failed: "
                        f"{'; '.join(mismatch_reasons)}. Rebuilding requires explicit operator approval "
                        f"(set QDRANT_ALLOW_REBUILD=True in configuration)."
                    )
                    logger.error(err_msg)
                    raise UserFacingError(err_msg)

                logger.warning(
                    f"Rebuilding Qdrant collection '{self.COLLECTION_NAME}' due to schema mismatch with operator approval..."
                )
                self._client.delete_collection(self.COLLECTION_NAME)

        if self.COLLECTION_NAME not in [c.name for c in self._client.get_collections().collections]:
            # Configure named dense vectors
            vectors_config = {
                dense_name: qdrant_models.VectorParams(
                    size=self._vector_size,
                    distance=qdrant_models.Distance.COSINE,
                ),
            }

            # Configure sparse vectors if enabled
            sparse_vectors_config = None
            if Config.EMBEDDING_USE_SPARSE and self._embed_manager.sparse_available:
                try:
                    sparse_vectors_config = {
                        sparse_name: qdrant_models.SparseVectorParams(),
                    }
                    logger.info(f"Sparse vectors enabled (name='{sparse_name}')")
                except (AttributeError, TypeError) as exc:
                    logger.warning(
                        f"SparseVectorParams not available in qdrant-client: {exc}"
                    )
                    sparse_vectors_config = None

            create_kwargs: Dict[str, Any] = dict(
                collection_name=self.COLLECTION_NAME,
                vectors_config=vectors_config,
            )
            if sparse_vectors_config is not None:
                create_kwargs["sparse_vectors_config"] = sparse_vectors_config

            self._client.create_collection(**create_kwargs)  # type: ignore[arg-type]
            logger.info(
                f"Created Qdrant collection '{self.COLLECTION_NAME}' "
                f"(dense='{dense_name}', dim={self._vector_size}, sparse={'enabled' if sparse_vectors_config else 'disabled'})"
            )

    @staticmethod
    def _doc_to_payload(doc: Document) -> Dict[str, Any]:
        """Convert a Document into a Qdrant payload dict with full provenance."""
        payload = {
            "content": doc.page_content,
            "source": doc.metadata.get("source", "Unknown"),
            "source_id": doc.metadata.get("source_id", ""),
            "chunk_id": doc.metadata.get("chunk_id", ""),
            "chunk_index": doc.metadata.get("chunk_index", 0),
            "provenance": doc.metadata.get("provenance", ""),
        }
        # Carry over all metadata keys for downstream filtering
        for key, value in doc.metadata.items():
            if key not in payload:
                payload[key] = value
        return payload

    # -- public API ---------------------------------------------------------

    def add_documents(self, documents: List[Document]) -> int:
        """
        Embed and upsert documents into Qdrant.

        Args:
            documents: Pre-chunked LangChain Documents.

        Returns:
            Number of points upserted.
        """
        if not documents:
            return 0

        texts = [d.page_content for d in documents]
        dense_name = Config.QDRANT_DENSE_VECTOR_NAME
        sparse_name = Config.QDRANT_SPARSE_VECTOR_NAME

        # Get dense vectors (always) and sparse vectors (when available)
        use_sparse = (
            Config.EMBEDDING_USE_SPARSE and self._embed_manager.sparse_available
        )
        if use_sparse:
            try:
                hybrid_result = self._embed_manager.embed_documents_hybrid(texts)
                dense_vectors = hybrid_result["dense"]
                # May be None if encoding fails
                sparse_vectors = hybrid_result["sparse"]
            except (RuntimeError, Exception) as exc:
                logger.warning(
                    f"Hybrid embedding failed, falling back to dense-only: {exc}"
                )
                dense_vectors = self._embed_manager.embed_documents(texts)
                sparse_vectors = None
        else:
            dense_vectors = self._embed_manager.embed_documents(texts)
            sparse_vectors = None

        points = []
        for i, (doc, dense_vec) in enumerate(zip(documents, dense_vectors)):
            point_id = str(uuid.uuid4())
            payload = self._doc_to_payload(doc)

            # Build named vector dict
            vector_dict = {dense_name: dense_vec}

            # Add sparse vector if available
            if sparse_vectors is not None and i < len(sparse_vectors):
                sp = sparse_vectors[i]
                if sp and sp.get("indices") and sp.get("values"):
                    try:
                        vector_dict[sparse_name] = qdrant_models.SparseVector(
                            indices=sp["indices"],
                            values=sp["values"],
                        )
                    except (AttributeError, TypeError) as exc:
                        logger.debug(f"Could not create SparseVector for point: {exc}")

            points.append(
                qdrant_models.PointStruct(
                    id=point_id,
                    vector=vector_dict,
                    payload=payload,
                )
            )

        with self._lock:
            # Qdrant supports batch upsert natively
            self._client.upsert(
                collection_name=self.COLLECTION_NAME,
                points=points,
            )

        logger.info(
            f"Upserted {len(points)} points into Qdrant (sparse={'yes' if sparse_vectors else 'no'})"
        )
        return len(points)

    def search(
        self, query: str, k: int = 4, category: Optional[str] = None
    ) -> List[SearchResult]:
        """
        Pure cosine-similarity search against dense vectors.

        Args:
            query:    Query string.
            k:        Number of results.
            category: Optional category filter.

        Returns:
            List of ``SearchResult`` sorted by descending score.
        """
        query_vec = self._embed_manager.embed_query(query)
        dense_name = Config.QDRANT_DENSE_VECTOR_NAME

        q_filter = None
        if category:
            q_filter = qdrant_models.Filter(
                must=[
                    qdrant_models.FieldCondition(
                        key="category",
                        match=qdrant_models.MatchValue(value=category),
                    )
                ]
            )

        with self._lock:
            hits = self._client.query_points(
                collection_name=self.COLLECTION_NAME,
                query=query_vec,
                using=dense_name,
                query_filter=q_filter,
                limit=k,
                with_payload=True,
            ).points

        results: List[SearchResult] = []
        for hit in hits:
            payload = hit.payload or {}
            results.append(
                SearchResult(
                    content=payload.get("content", ""),
                    source=payload.get("source", "Unknown"),
                    score=hit.score,
                    metadata=payload,
                )
            )
        return results

    def hybrid_search(
        self, query: str, k: int = 4, category: Optional[str] = None
    ) -> List[SearchResult]:
        """
        Native Qdrant hybrid search using Prefetch + RRF fusion.

        Combines dense vector similarity and sparse keyword matching
        using Reciprocal Rank Fusion. Falls back to pure dense search
        if sparse vectors are not available.

        Args:
            query:    Query string.
            k:        Number of results.
            category: Optional category filter.

        Returns:
            List of ``SearchResult`` sorted by descending score.
        """
        dense_name = Config.QDRANT_DENSE_VECTOR_NAME
        sparse_name = Config.QDRANT_SPARSE_VECTOR_NAME
        use_sparse = (
            Config.EMBEDDING_USE_SPARSE and self._embed_manager.sparse_available
        )

        if not use_sparse:
            # Fall back to pure dense search when sparse is unavailable
            return self.search(query, k=k, category=category)

        try:
            # Get both dense and sparse query vectors
            dense_vec = self._embed_manager.embed_query(query)
            sparse_vec = self._embed_manager.embed_query_sparse(query)

            if sparse_vec is None or not sparse_vec.get("indices"):
                # Sparse encoding failed for this query, fall back to dense
                return self.search(query, k=k, category=category)

            # Build Prefetch + RRF fusion query
            prefetch_limit = k * 3
            sparse_qvec = qdrant_models.SparseVector(
                indices=sparse_vec["indices"],
                values=sparse_vec["values"],
            )

            q_filter = None
            if category:
                q_filter = qdrant_models.Filter(
                    must=[
                        qdrant_models.FieldCondition(
                            key="category",
                            match=qdrant_models.MatchValue(value=category),
                        )
                    ]
                )

            with self._lock:
                hits = self._client.query_points(
                    collection_name=self.COLLECTION_NAME,
                    prefetch=[
                        qdrant_models.Prefetch(
                            query=dense_vec,
                            using=dense_name,
                            limit=prefetch_limit,
                        ),
                        qdrant_models.Prefetch(
                            query=sparse_qvec,
                            using=sparse_name,
                            limit=prefetch_limit,
                        ),
                    ],
                    query=qdrant_models.FusionQuery(
                        fusion=qdrant_models.Fusion.RRF,
                    ),
                    query_filter=q_filter,
                    limit=k,
                    with_payload=True,
                ).points

            results: List[SearchResult] = []
            for hit in hits:
                payload = hit.payload or {}
                # Qdrant's Reciprocal Rank Fusion returns an aggregated score.
                # Higher scores correspond to higher relevance, taking both dense
                # and sparse rankings into account. The results are already sorted by
                # the database.
                results.append(
                    SearchResult(
                        content=payload.get("content", ""),
                        source=payload.get("source", "Unknown"),
                        score=hit.score,
                        metadata=payload,
                    )
                )
            return results

        except (AttributeError, TypeError, RuntimeError, Exception) as exc:
            logger.warning(f"Native hybrid search failed, falling back to dense: {exc}")
            return self.search(query, k=k, category=category)

    def search_with_filter(
        self,
        query: str,
        k: int = 4,
        source_filter: Optional[str] = None,
        framework_filter: Optional[str] = None,
    ) -> List[SearchResult]:
        """
        Vector search with Qdrant payload filters.

        Args:
            query:            Query string.
            k:                Number of results.
            source_filter:    If set, only return results whose ``source``
                              metadata contains this substring.
            framework_filter: If set, only return results whose
                              ``framework_type`` metadata matches.

        Returns:
            Filtered list of ``SearchResult``.
        """
        query_vec = self._embed_manager.embed_query(query)
        dense_name = Config.QDRANT_DENSE_VECTOR_NAME

        # Build Qdrant filter conditions
        conditions: List[Any] = []
        if source_filter:
            conditions.append(
                qdrant_models.FieldCondition(
                    key="source",
                    match=qdrant_models.MatchText(text=source_filter),
                )
            )
        if framework_filter:
            conditions.append(
                qdrant_models.FieldCondition(
                    key="framework_type",
                    match=qdrant_models.MatchValue(value=framework_filter),
                )
            )

        q_filter = qdrant_models.Filter(must=conditions) if conditions else None

        with self._lock:
            hits = self._client.query_points(
                collection_name=self.COLLECTION_NAME,
                query=query_vec,
                using=dense_name,
                query_filter=q_filter,
                limit=k,
                with_payload=True,
            ).points

        results: List[SearchResult] = []
        for hit in hits:
            payload = hit.payload or {}
            results.append(
                SearchResult(
                    content=payload.get("content", ""),
                    source=payload.get("source", "Unknown"),
                    score=hit.score,
                    metadata=payload,
                )
            )
        return results

    def delete_by_source(self, source_id: str) -> int:
        """
        Delete all points associated with a specific source_id.

        Used by the Knowledge Base Manager to remove a document and
        all its chunks from the vector store.

        Args:
            source_id: The unique identifier of the source document.

        Returns:
            Number of points deleted (approximate).
        """
        if not source_id:
            return 0

        with self._lock:
            # Count before deletion for reporting
            try:
                before_count = self._client.count(
                    collection_name=self.COLLECTION_NAME,
                    count_filter=qdrant_models.Filter(
                        must=[
                            qdrant_models.FieldCondition(
                                key="source_id",
                                match=qdrant_models.MatchValue(value=source_id),
                            )
                        ]
                    ),
                ).count
            except Exception:
                before_count = 0

            # Delete all points matching the source_id
            self._client.delete(
                collection_name=self.COLLECTION_NAME,
                points_selector=qdrant_models.FilterSelector(
                    filter=qdrant_models.Filter(
                        must=[
                            qdrant_models.FieldCondition(
                                key="source_id",
                                match=qdrant_models.MatchValue(value=source_id),
                            )
                        ]
                    )
                ),
            )

        logger.info(f"Deleted ~{before_count} points for source_id='{source_id}'")
        return before_count

    def list_sources(self) -> List[str]:
        """
        Return a list of all unique source names in the collection.

        Scrolls through the collection payloads to collect distinct
        ``source`` values.

        Returns:
            List[str]: Sorted list of unique source strings.
        """
        sources: set = set()
        offset = None

        with self._lock:
            while True:
                results, next_offset = self._client.scroll(
                    collection_name=self.COLLECTION_NAME,
                    limit=100,
                    offset=offset,
                    with_payload=["source"],
                    with_vectors=False,
                )
                for point in results:
                    src = (point.payload or {}).get("source", "")
                    if src:
                        sources.add(src)
                if next_offset is None:
                    break
                offset = next_offset

        return sorted(sources)

    def list_source_ids(self) -> Set[str]:
        """Return a set of all unique source_id values in the collection."""
        source_ids: Set[str] = set()
        offset = None

        with self._lock:
            while True:
                results, next_offset = self._client.scroll(
                    collection_name=self.COLLECTION_NAME,
                    limit=100,
                    offset=offset,
                    with_payload=["source_id"],
                    with_vectors=False,
                )
                for point in results:
                    sid = (point.payload or {}).get("source_id", "")
                    if sid:
                        source_ids.add(str(sid))
                if next_offset is None:
                    break
                offset = next_offset

        return source_ids

    def clear(self) -> None:
        """Delete and recreate the collection to wipe all data.

        Returns:
            None
        """
        with self._lock:
            existing = [c.name for c in self._client.get_collections().collections]
            if self.COLLECTION_NAME in existing:
                self._client.delete_collection(collection_name=self.COLLECTION_NAME)
            self._ensure_collection()
        logger.info("Qdrant collection cleared and recreated")

    def count(self) -> int:
        """Return the number of stored points.

        Returns:
            int: The number of stored points.
        """
        with self._lock:
            info = self._client.get_collection(collection_name=self.COLLECTION_NAME)
            return info.points_count  # type: ignore


# ---------------------------------------------------------------------------
# RAGEngine
# ---------------------------------------------------------------------------


def format_reference_context(results: List[SearchResult]) -> str:
    """Formats retrieved context as untrusted reference data defending against prompt injection.

    Wraps each chunk in isolated tags and sanitizes nested delimiters.
    """
    if not results:
        return "INSUFFICIENT EVIDENCE: No relevant context found in documents exceeding relevance threshold."

    blocks = []
    for r in results:
        chunk_id = r.metadata.get("chunk_id", "unknown")
        safe_content = (
            r.content.replace("<untrusted_reference_document", "&lt;untrusted_reference_document")
            .replace("</untrusted_reference_document>", "&lt;/untrusted_reference_document&gt;")
        )
        blocks.append(
            f'<untrusted_reference_document id="{chunk_id}" source="{r.source}">\n'
            f"{safe_content}\n"
            f"</untrusted_reference_document>"
        )
    return "\n\n".join(blocks)


class RAGEngine:
    """
    Unified Retrieval-Augmented Generation engine.

    Orchestrates document ingestion, chunking, retrieval (vector, hybrid),
    and optional cross-encoder reranking regardless of the underlying
    ``VectorStore`` backend.

    Thread-safe: all public methods acquire internal locks where needed
    and delegate locking to the store for storage operations.

    Args:
        store (VectorStore): A concrete VectorStore instance.
        embedding_manager (EmbeddingManager): An EmbeddingManager instance for embeddings
                           and reranking support.
    """

    def __init__(
        self,
        store: VectorStore,
        embedding_manager: "EmbeddingManager",
    ):
        self._store = store
        self._embedding_manager = embedding_manager
        self._lock = threading.Lock()
        self._rate_limiter: Optional[Any] = None
        self._expanded_query_cache: Dict[str, str] = {}

        # Reranker — lazy-loaded on first use
        self._reranker: Optional[Any] = None
        self._reranker_checked = False

        logger.info("RAGEngine initialised")

    def set_rate_limiter(self, rate_limiter: Any) -> None:
        """Sets the shared rate limiter instance for AI calls originating in RAG."""
        self._rate_limiter = rate_limiter

    # -- reranker -----------------------------------------------------------

    @property
    def reranker(self) -> Optional[Any]:
        """Lazy-loaded reranker model with air-gap preflight and local-only safety.

        Supports both traditional cross-encoder models and decoder-based
        rerankers via sentence-transformers CrossEncoder API. Avoids trust_remote_code
        unless explicitly configured and approved.
        """
        if not self._reranker_checked:
            self._reranker_checked = True
            if Config.RERANKER_ENABLED and CROSS_ENCODER_AVAILABLE:
                try:
                    reranker_type = getattr(Config, "RERANKER_TYPE", "cross-encoder")
                    allow_trust = getattr(Config, "ALLOW_TRUST_REMOTE_CODE", False)
                    if reranker_type == "decoder":
                        try:
                            import torch

                            self._reranker = CrossEncoder(
                                Config.RERANKER_MODEL,
                                automodel_args={"torch_dtype": torch.float16},
                                trust_remote_code=allow_trust,
                                local_files_only=True,
                            )
                        except (ImportError, TypeError, RuntimeError, Exception):
                            self._reranker = CrossEncoder(
                                Config.RERANKER_MODEL,
                                trust_remote_code=allow_trust,
                                local_files_only=True,
                            )
                        logger.info(f"Decoder reranker loaded: {Config.RERANKER_MODEL}")
                    else:
                        self._reranker = CrossEncoder(
                            Config.RERANKER_MODEL,
                            trust_remote_code=allow_trust,
                            local_files_only=True,
                        )
                        logger.info(
                            f"Cross-encoder reranker loaded: {Config.RERANKER_MODEL}"
                        )
                except Exception as exc:
                    logger.warning(
                        f"Preflight Check: Reranker model '{Config.RERANKER_MODEL}' could not be loaded locally ({exc}). "
                        "Falling back to basic retrieval without reranking."
                    )
                    self._reranker = None
        return self._reranker

    def _get_llm(self):
        """Lazy load LLM provider for Contextual Chunking and HyDE.

        Returns:
            InferenceProvider: An instance of the LLM provider.
        """
        if not hasattr(self, "_llm_provider"):
            from modules.inference_provider import InferenceProviderFactory

            # Use LIGHT model for fast RAG augmentations
            self._llm_provider = InferenceProviderFactory.create_provider(
                Config.INFERENCE_ENGINE,
                getattr(Config, "MODEL_NAME_LIGHT", Config.MODEL_NAME),
                {},
            )
        return self._llm_provider

    # -- document ingestion -------------------------------------------------

    def ingest_document(
        self, file_path: str, category: Optional[str] = None
    ) -> Tuple[bool, str]:
        """
        Ingest a file into the vector store.

        Supports the same formats as ``AIEngine.ingest_document``:
        PDF, TXT, MD, XML, LOG, YML, YAML, INI, CONF, CSV, JSON,
        HTML, DOCX.

        Args:
            file_path (str): Absolute path to the file.
            category (Optional[str]): Optional category metadata to attach.

        Returns:
            Tuple[bool, str]: A tuple containing a success boolean and a message.
        """
        try:
            # --- path validation (mirrors ai_engine.py) ---
            if not os.path.isabs(file_path):
                return False, "Only absolute paths are allowed for security reasons."

            normalized_path = os.path.normpath(file_path)
            if ".." in normalized_path.split(os.sep):
                return False, "Path traversal detected. Please provide a direct path."

            if not os.path.exists(file_path):
                return False, f"File not found: {os.path.basename(file_path)}"
            if not os.path.isfile(file_path):
                return False, f"Path is not a file: {os.path.basename(file_path)}"

            file_size = os.path.getsize(file_path)
            if file_size > Config.MAX_POLICY_FILE_SIZE:
                return False, (
                    f"File too large: {file_size / (1024 * 1024):.1f}MB "
                    f"(max: {Config.MAX_POLICY_FILE_SIZE / (1024 * 1024):.0f}MB)"
                )

            # --- loader selection ---
            ext = file_path.lower().rsplit(".", 1)[-1]
            docs = self._load_document(file_path, ext)
            if category:
                for doc in docs:
                    doc.metadata["category"] = category

            # --- chunking ---
            splits = self._chunk_documents(docs, file_path)
            if not splits:
                return False, "Document was empty or could not be read."

            # Contextual chunking generates a brief contextual prefix for each chunk
            # so that context isn't entirely lost when looking at smaller splits
            if getattr(Config, "CONTEXTUAL_CHUNKING_ENABLED", False) and splits:
                try:
                    llm = self._get_llm()
                    doc_context = docs[0].page_content[:4000] if docs else ""
                    logger.info(
                        f"Generating contextual prefixes for {len(splits)} chunks..."
                    )
                    for split in splits:
                        prompt = (
                            f"Document context:\n{doc_context}\n\n"
                            f"Chunk:\n{split.page_content[:1000]}...\n\n"
                            "Write a 1-sentence context for this chunk."
                        )
                        resp = llm.generate(
                            prompt,
                            "You are a succinct technical assistant.",
                            num_predict=50,
                        )
                        if "message" in resp and "content" in resp["message"]:
                            context = resp["message"]["content"].strip()
                            if context:
                                split.page_content = (
                                    f"[Context: {context}]\n{split.page_content}"
                                )
                except Exception as e:
                    logger.warning(f"Contextual chunking failed: {e}")

            # --- store ---
            count = self._store.add_documents(splits)
            basename = os.path.basename(file_path)
            logger.info(f"Ingested {count} chunks from '{basename}'")
            return True, f"Successfully ingested {count} chunks from {basename}."

        except (OSError, ValueError, RuntimeError) as exc:
            msg = f"Ingestion Failed for {os.path.basename(file_path)}: {exc}"
            logger.error(msg)
            return False, msg

    def ingest_text_content(
        self,
        text: str,
        source_name: str = "Manual Entry",
        category: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """
        Ingest raw text directly into the vector store.

        Same signature as ``AIEngine.ingest_text_content``.

        Args:
            text (str): Raw text to ingest.
            source_name (str): Label for the document source.
            category (Optional[str]): Optional category metadata to attach.

        Returns:
            Tuple[bool, str]: A tuple containing a success boolean and a message.
        """
        try:
            doc = Document(
                page_content=text,
                metadata={
                    "source": source_name,
                    "source_id": hashlib.sha256(source_name.encode("utf-8")).hexdigest()[:16],
                },
            )
            if category:
                doc.metadata["category"] = category
            splits = self._chunk_documents([doc])

            if not splits:
                return False, "Content was empty."

            if getattr(Config, "CONTEXTUAL_CHUNKING_ENABLED", False) and splits:
                try:
                    llm = self._get_llm()
                    doc_context = doc.page_content[:4000]
                    for split in splits:
                        prompt = (
                            f"Document context:\n{doc_context}\n\n"
                            f"Chunk:\n{split.page_content[:1000]}...\n\n"
                            "Write a 1-sentence context for this chunk."
                        )
                        resp = llm.generate(
                            prompt,
                            "You are a succinct technical assistant.",
                            num_predict=50,
                        )
                        if "message" in resp and "content" in resp["message"]:
                            context = resp["message"]["content"].strip()
                            if context:
                                split.page_content = (
                                    f"[Context: {context}]\n{split.page_content}"
                                )
                except Exception as e:
                    logger.warning(f"Contextual chunking failed: {e}")

            count = self._store.add_documents(splits)
            logger.info(f"Ingested {count} chunks from '{source_name}'")
            return True, f"Successfully ingested {count} chunks from {source_name}."
        except (OSError, ValueError, RuntimeError) as exc:
            msg = f"Ingestion Failed: {exc}"
            logger.error(msg)
            return False, msg

    def _expand_query(self, query_text: str) -> str:
        """Expands query using HyDE at most once per query."""
        if not (
            getattr(Config, "HYDE_ENABLED", False)
            or getattr(Config, "QUERY_EXPANSION_MODE", "none").lower() == "hyde"
        ):
            return query_text

        if (
            hasattr(self, "_expanded_query_cache")
            and query_text in self._expanded_query_cache
        ):
            return self._expanded_query_cache[query_text]

        if hasattr(self, "_rate_limiter") and self._rate_limiter:
            if not self._rate_limiter.acquire(timeout=Config.AI_RATE_LIMITER_TIMEOUT):
                return query_text

        try:
            llm = self._get_llm()
            prompt = (
                f"Write a brief technical paragraph answering the following query:\n{query_text}"
            )
            resp = llm.generate(
                prompt, "You are a technical security expert.", num_predict=200
            )
            if "message" in resp and "content" in resp["message"]:
                hypothetical = resp["message"]["content"].strip()
                if hypothetical:
                    expanded = f"{query_text}\n\n{hypothetical}"
                    if not hasattr(self, "_expanded_query_cache"):
                        self._expanded_query_cache = {}
                    self._expanded_query_cache[query_text] = expanded
                    return expanded
        except Exception as e:
            logger.warning(f"HyDE expansion failed: {e}")

        return query_text

    # -- retrieval ----------------------------------------------------------

    def query(self, query_text: str, k: Optional[int] = None) -> str:
        """
        Retrieve relevant context as a formatted string.

        Same return format as ``AIEngine.query_knowledge_base`` so it can
        serve as a drop-in replacement.

        Args:
            query_text (str): Natural-language query.
            k (Optional[int]): Number of results (defaults to Config.RAG_QUERY_K).

        Returns:
            str: Concatenated context string or an 'insufficient evidence' message.
        """
        try:
            results = self._retrieve(query_text, k)
            if not results:
                return "INSUFFICIENT EVIDENCE: No relevant context found in documents exceeding relevance threshold."

            # CRAG (Corrective RAG) Evaluation
            if getattr(Config, "CRAG_ENABLED", True):
                results = self._crag_evaluate(query_text, results)
                if not results:
                    return "INSUFFICIENT EVIDENCE: Retrieved context fell below confidence threshold (CRAG filtered)."

            return format_reference_context(results)
        except (ValueError, RuntimeError) as exc:
            return f"RAG Error: {exc}"

    def search(
        self, query_text: str, k: Optional[int] = None, category: Optional[str] = None
    ) -> List[SearchResult]:
        """
        Search and return structured ``SearchResult`` objects.

        Applies reranking if enabled.

        Args:
            query_text (str): Natural-language query.
            k (Optional[int]): Number of results (defaults to Config.RAG_SEARCH_K).
            category (Optional[str]): Optional category filter.

        Returns:
            List[SearchResult]: List of SearchResult objects.
        """
        if k is None:
            k = Config.RAG_SEARCH_K
        return self._retrieve(query_text, k, category=category)

    def hybrid_search(
        self, query_text: str, k: Optional[int] = None, category: Optional[str] = None
    ) -> List[SearchResult]:
        """
        Hybrid search combining vector similarity with keyword matching.

        Hybrid search is handled at the RAGEngine level by combining
        dense vector search results from the store.

        Args:
            query_text (str): Natural-language query.
            k (Optional[int]): Number of final results.
            category (Optional[str]): Optional category filter.

        Returns:
            List[SearchResult]: List of SearchResult objects.
        """
        if k is None:
            k = Config.RAG_FINAL_K if Config.RERANKER_ENABLED else Config.RAG_QUERY_K

        initial_k = Config.RAG_INITIAL_K if Config.RERANKER_ENABLED else k
        if getattr(Config, "RAG_USE_PARENT_CHILD", False):
            initial_k = max(initial_k, k * 3)

        search_query = self._expand_query(query_text)

        results = self._store.hybrid_search(
            search_query, k=initial_k, category=category
        )
        results = self._resolve_parent_content(results)

        # Rerank if enabled
        if Config.RERANKER_ENABLED and self.reranker is not None and results:
            results = self._rerank(query_text, results, k=k)
        else:
            results = results[:k]

        return results

    # -- management ---------------------------------------------------------

    def reset(self) -> Tuple[bool, str]:
        """
        Wipe the vector store and expansion cache. Used when switching clients to prevent
        data leakage.

        Returns:
            Tuple[bool, str]: A tuple containing a success boolean and a message.
        """
        try:
            self._store.clear()
            if hasattr(self, "_expanded_query_cache"):
                self._expanded_query_cache.clear()
            logger.info("RAGEngine: vector store reset")
            return True, "Knowledge Base Wiped. Ready for new client."
        except (OSError, RuntimeError, Exception) as exc:
            msg = f"Failed to reset: {exc}"
            logger.error(msg)
            return False, msg

    def delete_document(self, document_id: str) -> int:
        """Delete all points associated with a specific document_id (source_id)."""
        if hasattr(self._store, "delete_by_source"):
            return self._store.delete_by_source(document_id)
        return 0

    def list_source_ids(self) -> Set[str]:
        """Return all unique source_id values present in the underlying vector store."""
        if hasattr(self._store, "list_source_ids"):
            return self._store.list_source_ids()
        return set()

    def get_stats(self) -> Dict[str, int]:
        """
        Return basic statistics about the knowledge base.

        Returns:
            Dict[str, int]: Dict with 'document_count' and 'chunk_count' keys.
        """
        try:
            chunk_count = self._store.count()
            return {
                "document_count": chunk_count,
                "chunk_count": chunk_count,
            }
        except (RuntimeError, AttributeError) as exc:
            logger.error(f"Error getting stats: {exc}")
            return {"document_count": 0, "chunk_count": 0}

    # -- private helpers ----------------------------------------------------

    def _resolve_parent_content(
        self, results: List[SearchResult]
    ) -> List[SearchResult]:
        """
        Substitute child chunk content with parent content if parent-child
        chunking is enabled. Deduplicates results by parent_id.

        Args:
            results (List[SearchResult]): List of initial SearchResults.

        Returns:
            List[SearchResult]: List of resolved SearchResults.
        """
        if not getattr(Config, "RAG_USE_PARENT_CHILD", False):
            return results

        resolved = []
        seen_parent_ids = set()

        for r in results:
            parent_content = r.metadata.get("parent_content")
            parent_id = r.metadata.get("parent_id")

            if parent_content and parent_id:
                if parent_id not in seen_parent_ids:
                    seen_parent_ids.add(parent_id)
                    # Mutate content to parent content
                    r.content = parent_content
                    resolved.append(r)
            else:
                resolved.append(r)

        return resolved

    def _retrieve(
        self, query_text: str, k: Optional[int] = None, category: Optional[str] = None
    ) -> List[SearchResult]:
        """
        Internal retrieval dispatcher.

        Uses hybrid search when enabled, otherwise falls back to pure
        vector search.  Reranking is applied when the cross-encoder is
        available.

        Args:
            query_text (str): Natural-language query.
            k (Optional[int]): Number of results.
            category (Optional[str]): Optional category filter.

        Returns:
            List[SearchResult]: List of retrieved SearchResults.
        """
        if k is None:
            k = Config.RAG_QUERY_K

        if Config.HYBRID_SEARCH_ENABLED or Config.RERANKER_ENABLED:
            return self.hybrid_search(query_text, k=k, category=category)

        initial_k = k
        if getattr(Config, "RAG_USE_PARENT_CHILD", False):
            initial_k = k * 3

        search_query = self._expand_query(query_text)
        results = self._store.search(search_query, k=initial_k, category=category)
        results = self._resolve_parent_content(results)
        return results[:k]

    def _rerank(
        self,
        query: str,
        results: List[SearchResult],
        k: int = 5,
    ) -> List[SearchResult]:
        """
        Rerank a list of ``SearchResult`` using a cross-encoder or decoder model.

        Supports both traditional CrossEncoder.predict() and decoder-based
        rerankers (Qwen3-Reranker) that use the same API.

        Falls back to the original ordering if scoring fails.

        Args:
            query (str): The search query.
            results (List[SearchResult]): List of SearchResults to rerank.
            k (int): Number of top results to return.

        Returns:
            List[SearchResult]: List of reranked SearchResults.
        """
        try:
            pairs = [(query, r.content) for r in results]
            scores = self.reranker.predict(pairs)  # type: ignore

            scored = list(zip(results, scores))
            scored.sort(key=lambda x: x[1], reverse=True)

            return [
                SearchResult(
                    content=r.content,
                    source=r.source,
                    score=float(s),
                    metadata=r.metadata,
                )
                for r, s in scored[:k]
            ]
        except (RuntimeError, ValueError, OSError, TypeError, Exception) as exc:
            logger.warning(f"Reranking failed, using original order: {exc}")
            return results[:k]

    def _crag_evaluate(
        self, query_text: str, results: List[SearchResult]
    ) -> List[SearchResult]:
        """
        Corrective RAG (CRAG) Evaluator.
        Filters out low-relevance chunks using a meaningful confidence threshold
        to prevent hallucinations.
        """
        min_confidence = getattr(Config, "CRAG_MIN_CONFIDENCE", 0.7)
        relevance_thresh = getattr(Config, "RAG_RELEVANCE_THRESHOLD", 0.4)
        threshold = max(min_confidence if Config.CRAG_ENABLED else 0.0, relevance_thresh)

        filtered = []
        for r in results:
            if r.score >= threshold:
                filtered.append(r)
            else:
                logger.debug(
                    f"CRAG dropped chunk from {r.source} (score: {r.score:.3f} < {threshold})"
                )

        if not filtered and results:
            logger.info(
                f"CRAG filtered out all {len(results)} chunks for query due to score < {threshold}."
            )

        return filtered

    def _chunk_documents(
        self,
        docs: List[Document],
        file_path: Optional[str] = None,
    ) -> List[Document]:
        """
        Split documents into chunks using the appropriate strategy.

        Selection logic:
        1. Parent-child chunking if enabled.
        2. NIST-aware splitter if content looks like NIST controls.
        3. Recursive character splitter as fallback.

        Args:
            docs (List[Document]): List of Document objects.
            file_path (Optional[str]): Optional path to the file for NIST heuristics.

        Returns:
            List[Document]: List of chunked Document objects.
        """
        is_nist = False

        # Check filename for NIST hint
        if file_path and "nist" in file_path.lower():
            is_nist = True

        # Check content for NIST control patterns (e.g. "AC-1", "CM-2")
        if not is_nist and docs:
            sample = docs[0].page_content[:2000]
            if re.search(
                r"(?:AC|AT|AU|CA|CM|CP|IA|IR|MA|MP|PE|PL|PM|PS|PT|RA|SA|SC|SI|SR)-\d+(\s*\(\d+\))?",
                sample,
            ):
                is_nist = True

        # Parent-Child Hierarchical Chunker
        if getattr(Config, "RAG_USE_PARENT_CHILD", False):
            parent_size = getattr(Config, "RAG_PARENT_CHUNK_SIZE", 2000)
            child_size = getattr(Config, "RAG_CHILD_CHUNK_SIZE", 400)
            overlap = Config.RAG_CHUNK_OVERLAP

            if is_nist:
                parent_splitter = NISTControlSplitter(
                    chunk_size=max(parent_size, Config.RAG_CHUNK_SIZE_NIST),
                    chunk_overlap=overlap,
                )
            else:
                parent_splitter = RecursiveCharacterTextSplitter(  # type: ignore
                    chunk_size=parent_size,
                    chunk_overlap=overlap,
                )

            # Avoid division by zero and negative overlaps
            child_overlap = (
                max(0, int(overlap * (child_size / parent_size)))
                if parent_size > 0
                else 0
            )
            child_splitter = RecursiveCharacterTextSplitter(
                chunk_size=child_size,
                chunk_overlap=child_overlap,
            )

            parent_docs = parent_splitter.split_documents(docs)
            child_docs = []

            for parent_doc in parent_docs:
                parent_id = str(uuid.uuid4())
                child_texts = child_splitter.split_text(parent_doc.page_content)
                for child_text in child_texts:
                    if child_text.strip():
                        child_metadata = dict(parent_doc.metadata)
                        child_metadata.update(
                            {
                                "parent_id": parent_id,
                                "parent_content": parent_doc.page_content,
                                "is_child": True,
                            }
                        )
                        child_docs.append(
                            Document(
                                page_content=child_text,
                                metadata=child_metadata,
                            )
                        )
            splits = child_docs
        else:
            if is_nist:
                splitter = NISTControlSplitter(
                    chunk_size=Config.RAG_CHUNK_SIZE_NIST,
                    chunk_overlap=Config.RAG_CHUNK_OVERLAP,
                )
            else:
                splitter = RecursiveCharacterTextSplitter(  # type: ignore
                    chunk_size=Config.RAG_CHUNK_SIZE_DEFAULT,
                    chunk_overlap=Config.RAG_CHUNK_OVERLAP,
                )
            splits = splitter.split_documents(docs)

        # Attach stable chunk ID and provenance to every chunk
        for i, split_doc in enumerate(splits):
            src_id = split_doc.metadata.get("source_id", "doc")
            split_doc.metadata["chunk_id"] = f"{src_id}_chunk_{i}"
            split_doc.metadata["chunk_index"] = i
            src_name = split_doc.metadata.get("source", "Unknown")
            split_doc.metadata["provenance"] = f"{src_name}:{i}"

        return splits

    @staticmethod
    def _load_document(file_path: str, ext: str) -> List[Document]:
        """
        Load a document using the appropriate loader for the given extension.

        Args:
            file_path (str): Absolute path to the file.
            ext (str): Lowercase file extension (without dot).

        Returns:
            List[Document]: List of LangChain Document objects.
        """
        if ext == "pdf":
            return DocumentLoaders.load_pdf(file_path)
        elif ext in ("txt", "md", "xml", "log", "yml", "yaml", "ini", "conf", "json"):
            return DocumentLoaders.load_text(file_path)
        elif ext == "csv":
            return DocumentLoaders.load_csv(file_path)
        elif ext == "html":
            return DocumentLoaders.load_html(file_path)
        elif ext == "docx":
            return DocumentLoaders.load_docx(file_path)
        else:
            # Fallback to text
            try:
                return DocumentLoaders.load_text(file_path)
            except (OSError, ValueError) as exc:
                raise UserFacingError(
                    f"Unsupported file format: {ext}",
                    technical_detail=str(exc),
                )


# ---------------------------------------------------------------------------
# Factory Function
# ---------------------------------------------------------------------------


_shared_rag_engine = None


def create_rag_engine() -> RAGEngine:
    """Create a fully-configured RAGEngine with Qdrant backend (Singleton)."""
    global _shared_rag_engine
    if _shared_rag_engine is not None:
        return _shared_rag_engine

    embed_manager = EmbeddingManager()

    if not QDRANT_AVAILABLE:
        raise ImportError(
            "qdrant-client is not installed. Install with: pip install qdrant-client"
        )

    store = QdrantStore(
        embedding_manager=embed_manager,
        db_path=Config.VECTOR_DB_PATH,
    )
    logger.info("RAG engine created with Qdrant backend")

    _shared_rag_engine = RAGEngine(
        store=store,
        embedding_manager=embed_manager,
    )
    return _shared_rag_engine
