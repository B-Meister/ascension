"""Unit tests for Parent-Child Hierarchical RAG chunking and retrieval strategies.

This module rigorously validates the hierarchical document chunking architecture.
It ensures that extensive documents are appropriately segmented into large 'parent'
chunks for broader context, and further subdivided into granular 'child' chunks
for precise semantic retrieval. It also tests the resolution logic where a matched
child chunk correctly maps back to its parent, avoiding context fragmentation.
"""

import uuid
from unittest.mock import MagicMock, patch

import pytest

from modules.config import Config
from modules.rag_engine import Document, RAGEngine, SearchResult


class TestRAGParentChild:
    """Test suite verifying parent-child document splitting and retrieval resolution.

    What is being tested:
        Ensures that when a document is chunked, the relationships between
        parent and child pieces are correctly preserved in metadata and that
        during search, matched child chunks successfully resolve to their
        full parent context.

    Setup/Mocking Strategy:
        Overrides global configuration settings via the `setup_config_overrides`
        fixture to enforce deterministic chunk sizes. Employs a mocked storage
        and embedding component for RAGEngine.

    Expected Assertions:
        Validates metadata attribution on child chunks and verifies deduplication
        logic upon parent resolution.
    """

    @pytest.fixture(autouse=True)
    def setup_config_overrides(self):
        """Provide deterministic configuration overrides for testing parent-child RAG processing.

        What is being tested:
            Provides a consistent configuration baseline for text chunking parameters.

        Setup/Mocking Strategy:
            Overrides the global Config object attributes (RAG_USE_PARENT_CHILD,
            RAG_PARENT_CHUNK_SIZE, RAG_CHILD_CHUNK_SIZE, RAG_CHUNK_OVERLAP) using
            `unittest.mock.patch.object` to establish a controlled text splitting baseline.

        Expected Assertions:
            - Yields control to the test with predictable, mocked chunking parameters.

        Yields:
            None
        """
        with (
            patch.object(Config, "RAG_USE_PARENT_CHILD", True),
            patch.object(Config, "RAG_PARENT_CHUNK_SIZE", 200),
            patch.object(Config, "RAG_CHILD_CHUNK_SIZE", 50),
            patch.object(Config, "RAG_CHUNK_OVERLAP", 10),
        ):
            yield

    def test_parent_child_chunking_logic(self):
        """Verify that a document is split into parent and child chunks with metadata mapping.

        What is being tested:
            Tests whether the RAG engine correctly annotates the smaller child
            chunks with references and content belonging to the larger parent chunk.

        Setup/Mocking Strategy:
            Initializes the RAG engine with mocked storage and embedding components
            to isolate the chunking logic. Provisions a dummy Document containing text.

        Expected Assertions:
            - Asserts that child chunks are successfully generated.
            - Asserts that each child contains the correct 'is_child', 'parent_id',
              and 'parent_content' metadata fields.
            - Asserts that the text boundaries correctly nest within the parent context.

        Returns:
            None
        """
        # Initialize the RAG engine with mocked storage and embedding components
        # to isolate the chunking logic from actual database/inference operations.
        mock_store = MagicMock()
        mock_embed = MagicMock()

        engine = RAGEngine(store=mock_store, embedding_manager=mock_embed)

        # Test text: approximately 300 characters
        test_text = (
            "This is a long security policy document. Access controls must be applied "
            "rigidly to prevent unauthorized logins. All systems must log audit events "
            "consistently to the central syslog server. Firewall rules should block all "
            "incoming traffic except ports 80, 443, and 22 by default."
        )
        doc = Document(page_content=test_text, metadata={"source": "test.txt"})

        # Run internal chunking to produce parent/child structure
        chunks = engine._chunk_documents([doc], file_path="test.txt")

        # Verify that chunks were actually generated
        assert len(chunks) > 0

        # Verify metadata properties of the generated child chunks
        for chunk in chunks:
            assert chunk.metadata.get("is_child") is True
            assert "parent_id" in chunk.metadata
            assert "parent_content" in chunk.metadata
            assert chunk.metadata["source"] == "test.txt"

            # Child content must be a strict substring of the parent content
            assert chunk.page_content in chunk.metadata["parent_content"]
            # Parent content must be a substring of the original full text
            assert chunk.metadata["parent_content"] in test_text

    def test_parent_resolution_and_deduplication(self):
        """Verify that matched child chunks are resolved to parent text and deduplicated.

        What is being tested:
            Simulates a scenario where multiple child chunks corresponding to the
            same parent document match a query, and ensures the RAG engine returns
            the deduplicated parent context.

        Setup/Mocking Strategy:
            Mocks the underlying storage and embedding dependencies. Creates a list
            of simulated `SearchResult` objects representing matched child chunks,
            some of which share the same `parent_id`.

        Expected Assertions:
            - Asserts that the resolved list is deduplicated appropriately.
            - Asserts that the resulting content corresponds to the full parent text.
            - Asserts that the scoring order is maintained.

        Returns:
            None
        """
        mock_store = MagicMock()
        mock_embed = MagicMock()

        engine = RAGEngine(store=mock_store, embedding_manager=mock_embed)

        # Generate some search results simulating child chunk matches referencing
        # the same parent
        parent_id_1 = str(uuid.uuid4())
        parent_id_2 = str(uuid.uuid4())

        parent_text_1 = (
            "Parent text block number one. Contains security controls details."
        )
        parent_text_2 = "Parent text block number two. Focuses on compliance mappings."

        # Mock query results containing 2 hits for parent 1, and 1 hit for parent 2
        child_results = [
            SearchResult(
                content="Parent text block",
                source="doc1.pdf",
                score=0.9,
                metadata={
                    "parent_id": parent_id_1,
                    "parent_content": parent_text_1,
                    "is_child": True,
                },
            ),
            SearchResult(
                content="Contains security",
                source="doc1.pdf",
                score=0.85,
                metadata={
                    "parent_id": parent_id_1,
                    "parent_content": parent_text_1,
                    "is_child": True,
                },
            ),
            SearchResult(
                content="compliance mappings",
                source="doc2.pdf",
                score=0.8,
                metadata={
                    "parent_id": parent_id_2,
                    "parent_content": parent_text_2,
                    "is_child": True,
                },
            ),
        ]

        # Resolve child content up to parent content
        resolved_results = engine._resolve_parent_content(child_results)

        # Should deduplicate from 3 to 2 results (since 2 matches belong to parent_id_1)
        assert len(resolved_results) == 2

        # Verify that the final text contents are successfully swapped to the
        # parent content
        assert resolved_results[0].content == parent_text_1
        assert resolved_results[1].content == parent_text_2

        # Order should be preserved based on the original highest scoring child match
        assert resolved_results[0].source == "doc1.pdf"
        assert resolved_results[1].source == "doc2.pdf"
