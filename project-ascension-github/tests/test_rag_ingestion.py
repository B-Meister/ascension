"""Test module for RAG document ingestion capabilities.

This module contains comprehensive unit tests verifying the correctness, robustness,
and error handling of the RAG (Retrieval-Augmented Generation) document ingestion
functionality. It ensures the AI Engine correctly parses, processes, and persists
supported file formats (CSV, JSON, Markdown) while gracefully mitigating unsupported
or malformed file types, maintaining system stability.
"""

import os
import tempfile
from unittest.mock import ANY, MagicMock, patch

import pytest

from modules.ai_engine import AIEngine


class TestRAGIngestion:
    """Test suite for RAGIngestion functionality.

    What is being tested:
        Ensures the AI Engine correctly parses and ingests various supported file
        types (CSV, JSON, Markdown) and handles unsupported formats gracefully.

    Setup/Mocking Strategy:
        Utilizes a comprehensively mocked AIEngine fixture that intercepts
        the internal RAG engine and embedding manager.

    Expected Assertions:
        Validates ingestion success states and error handling outputs.
    """

    @pytest.fixture
    def ai_engine(self):
        """Provide a comprehensively mocked AIEngine fixture for isolated testing.

        What is being tested:
            This fixture provides the core testing environment for the AI Engine ingestion capabilities.

        Setup/Mocking Strategy:
            Intercepts and mocks the internal RAG engine and embedding manager via `unittest.mock.patch`.
            Prevents the test suite from making live database queries or incurring
            expensive LLM inference costs.

        Expected Assertions:
            - Yields a sterile, deterministic AIEngine instance equipped with mock dependencies.

        Yields:
            AIEngine: An instance of the AIEngine equipped with isolated, mocked components.
        """
        with (
            patch("modules.ai_engine.create_rag_engine") as mock_rag_factory,
            patch("modules.ai_engine.InferenceProviderFactory.create_provider"),
        ):
            mock_rag = MagicMock()
            mock_rag._embedding_manager = MagicMock()
            # Set up successful return values for ingest methods
            mock_rag.ingest_document.return_value = 1
            mock_rag.ingest_text_content.return_value = 1
            mock_rag_factory.return_value = mock_rag

            engine = AIEngine()
            engine.db_path = "/tmp/test_rag_db"
            engine._mock_rag = mock_rag  # Store reference for test assertions
            return engine

    def test_ingest_csv(self, ai_engine):
        """Verify the behavior of CSV ingestion.

        What is being tested:
            Ensures that a properly formatted CSV file is successfully processed
            and passed down to the underlying RAG engine.

        Setup/Mocking Strategy:
            Receives the isolated `ai_engine` fixture.
            Provisions a temporary CSV file populated with controlled dummy data
            to simulate an end-user file upload.

        Expected Assertions:
            - Asserts that the ingestion returns a success flag (True).
            - Asserts that the mocked RAG engine's `ingest_document` method
              is invoked exactly once with the expected file path.

        Args:
            ai_engine (AIEngine): The mocked AI Engine fixture.

        Returns:
            None
        """
        # Provision a temporary CSV file with controlled dummy data to simulate a
        # user upload
        with tempfile.NamedTemporaryFile(suffix=".csv", mode="w", delete=False) as f:
            f.write("col1,col2\nval1,val2")
            path = f.name

        try:
            success, msg = ai_engine.ingest_document(path)
            assert success, f"Ingestion failed: {msg}"
            # Verify the underlying RAG engine was called with the file path
            ai_engine._mock_rag.ingest_document.assert_called_with(path, category=ANY)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_ingest_json(self, ai_engine):
        """Verify the behavior of JSON ingestion.

        What is being tested:
            Ensures that a valid JSON file is successfully processed and
            forwarded to the RAG engine component.

        Setup/Mocking Strategy:
            Leverages the `ai_engine` mock fixture.
            Creates a temporary JSON file with dummy key-value data to simulate
            a standard document upload.

        Expected Assertions:
            - Asserts the ingestion operation returns a boolean True flag.
            - Asserts the underlying mock RAG engine is called with the correct path.

        Args:
            ai_engine (AIEngine): The mocked AI Engine fixture.

        Returns:
            None
        """
        # Create a temporary JSON file with dummy data
        with tempfile.NamedTemporaryFile(suffix=".json", mode="w", delete=False) as f:
            f.write('{"key": "value"}')
            path = f.name

        try:
            success, msg = ai_engine.ingest_document(path)
            assert success, f"Ingestion failed: {msg}"
            # Verify the underlying RAG engine was called
            ai_engine._mock_rag.ingest_document.assert_called_with(path, category=ANY)
        finally:
            os.remove(path)

    def test_ingest_markdown(self, ai_engine):
        """Verify the behavior of Markdown ingestion.

        What is being tested:
            Ensures that a valid Markdown file is correctly ingested
            without errors.

        Setup/Mocking Strategy:
            Uses the `ai_engine` fixture for deterministic testing.
            Provisions a temporary Markdown file with a standard header and content.

        Expected Assertions:
            - Asserts the ingestion status is True.
            - Asserts the underlying mock RAG engine's `ingest_document` is invoked
              with the generated temporary file path.

        Args:
            ai_engine (AIEngine): The mocked AI Engine fixture.

        Returns:
            None
        """
        # Create a temporary Markdown file
        with tempfile.NamedTemporaryFile(suffix=".md", mode="w", delete=False) as f:
            f.write("# Title\nContent")
            path = f.name

        try:
            success, msg = ai_engine.ingest_document(path)
            assert success, f"Ingestion failed: {msg}"
            # Verify the underlying RAG engine was called
            ai_engine._mock_rag.ingest_document.assert_called_with(path, category=ANY)
        finally:
            os.remove(path)

    def test_ingest_unsupported(self, ai_engine):
        """Verify the behavior when ingesting unsupported file types.

        What is being tested:
            Ensures that an unsupported file type (like an executable) results
            in a controlled failure and informative error message rather than a crash.

        Setup/Mocking Strategy:
            Uses the `ai_engine` fixture. Configures the underlying mock RAG engine
            to raise a ValueError simulating an unsupported format exception.
            Creates a dummy executable (.exe) file.

        Expected Assertions:
            - Asserts that the ingestion returns a failure flag (False).
            - Asserts that the resulting error message contains expected failure strings.

        Args:
            ai_engine (AIEngine): The mocked AI Engine fixture.

        Returns:
            None
        """
        # Create a temporary file with an unsupported extension
        with tempfile.NamedTemporaryFile(suffix=".exe", mode="w", delete=False) as f:
            f.write("binary")
            path = f.name

        try:
            # Simulate the RAG engine raising an error on unsupported file formats
            ai_engine._mock_rag.ingest_document.side_effect = ValueError(
                "Unsupported file format: .exe"
            )

            success, msg = ai_engine.ingest_document(path)
            assert not success
            # Ensure the failure message bubbles up or is appropriately formatted
            assert "Unsupported file format" in msg or "Ingestion Failed" in msg
        finally:
            os.remove(path)
