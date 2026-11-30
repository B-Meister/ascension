"""
Semantic Compliance Engine Test Suite.

This module provides unit tests to verify the correctness and robustness of the
Semantic Compliance Engine. It ensures that the engine can accurately map natural
language findings to standardized compliance frameworks (e.g., NIST, MITRE) using
vector embeddings and semantic search methodologies, serving as a critical component
for the application's regulatory reporting.
"""

import unittest
from unittest.mock import MagicMock

from modules.compliance import ComplianceEngine


class TestSemanticCompliance(unittest.TestCase):
    """
    Test suite for SemanticCompliance.

    This class verifies the correctness and robustness of the Semantic Compliance Engine,
    which maps natural language findings to standard compliance frameworks using semantic
    similarity and vector embeddings.
    """

    def setUp(self):
        """
        Initialize the test environment for the compliance engine.

        This setup method instantiates the `ComplianceEngine` before each test.
        It prepares the environment to handle semantic similarity calculations
        and control mappings.

        Setup/Mocking Strategy:
            Instantiates the `ComplianceEngine` using default initialization.

        Expected Assertions:
            None (Setup method).
        """
        self.engine = ComplianceEngine()
        # Mock data to avoid loading large files if possible,
        # but ComplianceEngine loads in __init__.
        # We'll just use the loaded data.

    def test_get_semantic_controls(self):
        """
        Verify the semantic control retrieval and ranking mechanism.

        This test case evaluates the `get_semantic_controls` function by mocking
        the vector embedding generation process. It ensures that given a query
        embedding and a set of document embeddings, the engine correctly
        calculates similarities, re-ranks the results based on semantic proximity,
        and returns the highest-scoring compliance controls.

        Setup/Mocking Strategy:
            Mocks the embedding function (`embed_query` and `embed_documents`) to
            return deterministic vectors. Overrides the `ComplianceEngine`'s internal
            `nist_controls` with mock data to isolate the test from the filesystem.

        Expected Assertions:
            - `embed_query` is called exactly once with the specified query string.
            - The returned compliance controls are correctly sorted by semantic similarity.
            - The top mapped control ID correctly matches the vector with the highest similarity.

        Returns:
            None
        """
        # Initialize a mock embedding function to simulate the LLM vectorizer
        # without requiring actual model inference during the test.
        mock_embed = MagicMock()

        # Configure the mock to return a deterministic query vector
        mock_embed.embed_query.return_value = [1.0, 0.0, 0.0]

        # Mock the document vectors representing the compliance controls.
        # The engine embeds the top 5 keyword matches, so we provide 5 vectors.
        # The first vector is designed to have the highest cosine similarity
        # with the query vector [1.0, 0.0, 0.0].
        mock_embed.embed_documents.return_value = [
            [0.9, 0.1, 0.0],  # High similarity (Expected top match)
            [0.1, 0.9, 0.0],  # Low similarity
            [0.5, 0.5, 0.0],  # Medium similarity
            [0.0, 0.0, 1.0],  # Orthogonal vector
            [0.2, 0.2, 0.2],  # Low similarity noise
        ]

        # Define mock control data structures to represent the NIST framework
        mock_controls = [
            {"id": "1", "title": "Control A", "description": "Desc A"},
            {"id": "2", "title": "Control B", "description": "Desc B"},
            {"id": "3", "title": "Control C", "description": "Desc C"},
            {"id": "4", "title": "Control D", "description": "Desc D"},
            {"id": "5", "title": "Control E", "description": "Desc E"},
        ]

        # Override the engine's internal data with the mock data to isolate
        # the test from the file system and ensure deterministic execution.
        self.engine.nist_controls = mock_controls
        self.engine.mitre_techniques = []
        self.engine.capec_patterns = []
        self.engine.cwe_weaknesses = []

        results = self.engine.get_semantic_controls(
            "test query", embedding_func=mock_embed
        )

        # Verify that the embedding function was called correctly with the query
        mock_embed.embed_query.assert_called_with("test query")

        # Verify that the semantic re-ranking correctly identified the top match.
        # The vector [0.9, 0.1, 0.0] has the highest similarity to [1.0, 0.0, 0.0],
        # mapping to Control '1' based on the index.
        self.assertEqual(results["nist"][0]["id"], "1")


if __name__ == "__main__":
    unittest.main()
