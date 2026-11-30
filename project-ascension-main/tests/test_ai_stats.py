"""
AI Statistics Unit Test Suite.

This module contains comprehensive unit tests verifying the correctness and
reliability of the knowledge base statistics retrieval logic within the `AIEngine`.
It ensures that the AI engine correctly delegates statistics extraction to the
underlying RAG (Retrieval-Augmented Generation) engine and accurately reports
metrics such as document and chunk counts, which are critical for monitoring
system health and data ingestion completeness.
"""

from unittest.mock import MagicMock, patch

from modules.ai_engine import AIEngine
from modules.config import Config


def test_get_knowledge_base_stats():
    """Verify the retrieval and mapping of knowledge base statistics.

    What is being tested:
        This test case validates the `get_knowledge_base_stats` method of the `AIEngine`.
        It sets up a mocked RAG engine to return a predetermined set of statistics and
        asserts that the `AIEngine` accurately retrieves and forwards these metrics
        without unexpected modification.

    Setup/Mocking Strategy:
        Mocks the RAG engine factory, InferenceProviderFactory, and internal loading
        methods (`load_prompts`, `load_remediation_times`) to prevent actual initializations.
        The `get_stats` method of the mock RAG engine is set to return hardcoded counts.

    Expected Assertions:
        - The dictionary contains the exact 'document_count' (42) and 'chunk_count' (42).

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    # Ensure isolation by mocking global configuration parameters,
    # preventing test execution from interfering with or depending on external
    # environments.
    if True:
        Config.MODEL_NAME = "test-model"
        Config.VECTOR_DB_PATH = "/tmp/test_db"

        # Isolate the AIEngine from external dependencies (e.g., file system, vector DB).
        # We mock the RAG engine initialization and specific file-loading methods
        # to guarantee the test exclusively evaluates the statistics reporting logic.
        with (
            patch("modules.ai_engine.create_rag_engine") as mock_rag_factory,
            patch("modules.ai_engine.InferenceProviderFactory.create_provider"),
            patch.object(AIEngine, "load_prompts"),
            patch.object(AIEngine, "load_remediation_times"),
        ):
            # Construct a mock RAG engine that provides deterministic, known statistics
            # rather than performing actual database queries.
            mock_rag = MagicMock()
            mock_rag._embedding_manager = MagicMock()
            mock_rag.get_stats.return_value = {
                "document_count": 42,
                "chunk_count": 42,
            }
            mock_rag_factory.return_value = mock_rag

            # Initialize the Engine which uses the mocked RAG engine
            engine = AIEngine()

            # Call the method under test
            stats = engine.get_knowledge_base_stats()

            # Verify that the engine correctly passed the stats through
            assert stats["document_count"] == 42
            assert stats["chunk_count"] == 42
