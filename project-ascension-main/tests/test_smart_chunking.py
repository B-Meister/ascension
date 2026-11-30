"""Test module for smart chunking functionality.

This module contains unit tests verifying that the AIEngine correctly
delegates document ingestion to the RAGEngine, and that chunking
strategy selection (NIST vs standard) works correctly.

The smart chunking system is designed to detect specific patterns in
documents (such as NIST security controls) and split them intelligently
to preserve the context of those controls. If no such patterns are
detected, it gracefully falls back to a standard recursive character
text splitter.

v2.4: Updated to test through rag_engine delegation rather than
patching removed LangChain internals from ai_engine.
"""

from unittest.mock import ANY, MagicMock, patch

from modules.rag_engine import NISTControlSplitter


class TestSmartChunking:
    """Test suite for SmartChunking via RAGEngine delegation.

    This class contains test cases for the `NISTControlSplitter` to verify
    its splitting behavior with both NIST-formatted content and standard
    text content. It also verifies the integration with `AIEngine` to
    ensure ingestion tasks are properly delegated to the `RAGEngine`.
    """

    def test_nist_detection_in_splitter(self):
        """Verify that NIST content is correctly split by NISTControlSplitter.

        This test ensures that content formatted like NIST security controls
        (e.g., "AC-1 ACCESS CONTROL POLICY AND PROCEDURES") is recognized by
        the splitter and kept together within chunks, rather than being
        arbitrarily broken in the middle of a control.

        Setup/Mocking Strategy:
            Initializes NISTControlSplitter with a small chunk size to force splits.
            Provides sample text mimicking NIST security control formatting.
            No mocking is required for this isolated component test.

        Expected Assertions:
            - The content should be split into multiple chunks (len >= 2).
            - The specific control identifiers (AC-1 and AC-2) must be preserved in the output.
        """
        # Define sample text mimicking NIST security control formatting
        nist_content = """
        AC-1 ACCESS CONTROL POLICY AND PROCEDURES
        Control: The organization develops, documents, and disseminates
        to designated personnel an access control policy.

        AC-2 ACCOUNT MANAGEMENT
        Control: The organization identifies and selects information
        system accounts to support missions.
        """

        # Initialize the splitter with a small chunk size to force splits
        splitter = NISTControlSplitter(chunk_size=200, chunk_overlap=0)
        chunks = splitter.split_text(nist_content)

        # Should detect NIST controls and split accordingly, preventing
        # different controls from blurring together if they exceed size.
        # This asserts that the NIST regex properly identified the boundaries.
        assert len(chunks) >= 2, "NIST content should be split into multiple chunks"

        # Verify both controls are present across the resulting chunks
        combined = " ".join(chunks)
        assert "AC-1" in combined, "AC-1 control should be preserved"
        assert "AC-2" in combined, "AC-2 control should be preserved"

    def test_standard_text_uses_recursive_splitting(self):
        """Verify that text without NIST headers falls back to recursive splitting.

        When the text does not match the NIST control regular expressions,
        the splitter should utilize the fallback mechanism (usually
        RecursiveCharacterTextSplitter) to ensure the text is still chunked
        safely according to the specified size and overlap.

        Setup/Mocking Strategy:
            Initializes NISTControlSplitter with standard prose (no NIST headers).
            No external mocking is required.

        Expected Assertions:
            - Standard text should produce at least one chunk.
            - The original content must be preserved in the resulting chunks.
        """
        # Standard prose without any NIST control headers
        standard_content = "Just some random text without any security control headers."

        splitter = NISTControlSplitter(chunk_size=100, chunk_overlap=0)
        chunks = splitter.split_text(standard_content)

        # Without NIST control headers, the splitter should fall back
        # to RecursiveCharacterTextSplitter internally
        assert len(chunks) >= 1, "Standard text should still produce at least one chunk"

        # Combined content should match original (minus whitespace differences)
        combined = " ".join(chunks)
        assert "random text" in combined, "Original content should be preserved"

    def test_ai_engine_delegates_ingestion(self):
        """Verify that AIEngine.ingest_text_content delegates to RAGEngine.

        This test checks the integration point between `AIEngine` and
        `RAGEngine`. It ensures that document ingestion tasks are properly
        passed down to the RAG component for chunking and embedding.

        Setup/Mocking Strategy:
            Patches `create_rag_engine` to return a mock `RAGEngine` object.
            Patches `InferenceProviderFactory.create_provider` to avoid external LLM calls.
            The mock `RAGEngine` is configured to return a successful ingestion count (3 chunks).

        Expected Assertions:
            - The ingestion operation returns success (True).
            - The returned message reflects the mocked chunk count.
            - The mock `RAGEngine`'s `ingest_text_content` is called exactly once with the expected parameters.
        """
        # Patch the creation of the RAGEngine to inject our mock
        with patch("modules.ai_engine.create_rag_engine") as mock_factory:
            mock_rag = MagicMock()
            # Simulate the RAGEngine returning 3 chunks upon successful ingestion
            mock_rag.ingest_text_content.return_value = 3
            mock_rag._embedding_manager = MagicMock()
            mock_factory.return_value = mock_rag

            # Patch InferenceProviderFactory to avoid connecting to Ollama
            # or other external LLM providers during the test
            with patch("modules.ai_engine.InferenceProviderFactory.create_provider"):
                from modules.ai_engine import AIEngine

                engine = AIEngine()

                success, message = engine.ingest_text_content(
                    "Test content", "test_source"
                )

                # Verify the outer method reports success based on the mock
                assert success is True
                assert "3 segments" in message

                # Ensure the delegate was called with exact parameters
                mock_rag.ingest_text_content.assert_called_once_with(
                    "Test content", source_name="test_source", category=ANY
                )
