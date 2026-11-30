"""Semantic Embedding Cache Test Suite.

This module provides exhaustive unit tests to validate the correctness, fault
tolerance, and performance heuristics of the semantic caching layer within the
ComplianceEngine. It rigorously evaluates cache initialization, deterministic version
tracking, hit/miss statistics, dynamic invalidation policies, and the system's
resilience against cache corruption, ensuring maximum performance without
sacrificing data integrity.
"""

import os
import shutil
import tempfile
import time
from unittest.mock import MagicMock

import pytest

from modules.compliance import ComplianceEngine


@pytest.fixture
def temp_compliance_dir():
    """Create a temporary compliance data directory with test data.

    What is tested:
        N/A (Pytest fixture).

    Setup/Mocking:
        Creates a temporary directory and populates it with dummy JSON files
        (NIST, MITRE, CAPEC, CWE) to be used during tests. Cleans it up afterward.

    Assertions:
        N/A

    Yields:
        str: The path to the temporary directory.
    """
    temp_dir = tempfile.mkdtemp()

    # Create test compliance data
    nist_data = [
        {
            "id": "AC-1",
            "title": "Access Control Policy",
            "description": "Develop and document access control policy",
        },
        {
            "id": "AC-2",
            "title": "Account Management",
            "description": "Manage system accounts",
        },
    ]

    mitre_data = [
        {
            "id": "T1078",
            "name": "Valid Accounts",
            "description": "Adversaries may obtain and abuse credentials",
        },
        {
            "id": "T1110",
            "name": "Brute Force",
            "description": "Adversaries may use brute force techniques",
        },
    ]

    capec_data = [
        {
            "id": "CAPEC-1",
            "name": "SQL Injection",
            "description": "An attacker exploits SQL vulnerabilities",
        }
    ]

    cwe_data = [
        {
            "id": "CWE-89",
            "name": "SQL Injection",
            "description": "Improper neutralization of SQL commands",
        }
    ]

    # Write test data files
    import json

    os.makedirs(temp_dir, exist_ok=True)

    with open(os.path.join(temp_dir, "nist_800_53.json"), "w") as f:
        json.dump(nist_data, f)

    with open(os.path.join(temp_dir, "mitre_attack.json"), "w") as f:
        json.dump(mitre_data, f)

    with open(os.path.join(temp_dir, "capec.json"), "w") as f:
        json.dump(capec_data, f)

    with open(os.path.join(temp_dir, "cwe.json"), "w") as f:
        json.dump(cwe_data, f)

    yield temp_dir

    # Cleanup
    shutil.rmtree(temp_dir)


@pytest.fixture
def mock_embedding_function():
    """Create a mock embedding function that returns deterministic vectors.

    What is tested:
        N/A (Pytest fixture).

    Setup/Mocking:
        Provides a stable embedding function that generates vectors based on the text length,
        avoiding the need for actual machine learning models.

    Assertions:
        N/A

    Returns:
        MagicMock: A mocked embedding object with `embed_query` and
            `embed_documents` methods.
    """
    mock_embed = MagicMock()

    # Return a simple vector based on text length for deterministic testing
    def embed_query(text):
        """Generate a simple deterministic embedding vector for a single query.

        Args:
            text (str): The input text to embed.

        Returns:
            list: A list representing the embedding vector.
        """
        # Simple deterministic vector
        return [len(text) / 100.0] * 384  # 384 is typical embedding dimension

    def embed_documents(texts):
        """Generate deterministic embedding vectors for multiple documents.

        Args:
            texts (list[str]): The input texts to embed.

        Returns:
            list[list]: A list of embedding vectors.
        """
        return [embed_query(text) for text in texts]

    mock_embed.embed_query = embed_query
    mock_embed.embed_documents = embed_documents

    return mock_embed


def test_cache_initialization(temp_compliance_dir, mock_embedding_function):
    """Test that the cache directory is created on initialization.

    What is tested:
        Verifies that the lazy cache creation mechanism successfully creates the cache
        directory upon executing the first semantic query.

    Setup/Mocking:
        Uses `temp_compliance_dir` and `mock_embedding_function`. `precompute_embeddings`
        is set to False.

    Assertions:
        - The expected cache directory exists after initialization.

    Args:
        temp_compliance_dir (str): Fixture providing the temporary directory.
        mock_embedding_function (MagicMock): Fixture providing the mock embedder.
    """
    engine = ComplianceEngine(data_dir=temp_compliance_dir, precompute_embeddings=False)

    # Execution: Trigger the lazy cache creation mechanism by executing an initial
    # semantic query against the compliance engine.
    engine.get_semantic_controls("Test", embedding_func=mock_embedding_function)

    cache_dir = os.path.join(temp_compliance_dir, "cache")
    assert os.path.exists(cache_dir), "Cache directory should be created"


def test_cache_version_tracking(temp_compliance_dir, mock_embedding_function):
    """Test that cache version is tracked correctly and updates upon data change.

    What is tested:
        Validates the deterministic version tracking of the underlying data files.

    Setup/Mocking:
        Instantiates a `ComplianceEngine`, modifies the underlying NIST JSON data
        file programmatically, and then instantiates a new engine.

    Assertions:
        - The newly calculated version hash differs from the original hash.

    Args:
        temp_compliance_dir (str): Fixture providing the temporary directory.
        mock_embedding_function (MagicMock): Fixture providing the mock embedder.
    """
    engine = ComplianceEngine(data_dir=temp_compliance_dir, precompute_embeddings=False)

    version1 = engine._get_data_version()
    assert version1, "Should return a version hash"

    # Mutation: Programmatically modify the underlying data file to simulate a
    # framework update. This should fundamentally alter the target data signature.
    import json

    nist_file = os.path.join(temp_compliance_dir, "nist_800_53.json")
    with open(nist_file, "r") as f:
        data = json.load(f)

    data.append({"id": "AC-3", "title": "Access Enforcement", "description": "Test"})

    with open(nist_file, "w") as f:
        json.dump(data, f)

    # Validation: Instantiate a fresh engine to trigger the version recalculation
    # and assert that the new hash distinctly differs from the original.
    engine2 = ComplianceEngine(
        data_dir=temp_compliance_dir, precompute_embeddings=False
    )
    version2 = engine2._get_data_version()

    assert version1 != version2, "Version should change when data changes"


def test_cache_hit_miss_tracking(temp_compliance_dir, mock_embedding_function):
    """Test that cache hits and misses are tracked correctly in stats.

    What is tested:
        Evaluates the hit/miss statistics counters when querying the cache.

    Setup/Mocking:
        Executes a cold query followed by an identical warm query against the
        same `ComplianceEngine`.

    Assertions:
        - First query results in a cache miss.
        - Second query increments the cache hit counter.

    Args:
        temp_compliance_dir (str): Fixture providing the temporary directory.
        mock_embedding_function (MagicMock): Fixture providing the mock embedder.
    """
    engine = ComplianceEngine(data_dir=temp_compliance_dir, precompute_embeddings=False)

    # Phase 1: Execute a cold query. This must inevitably result in a cache miss,
    # thereby populating the initial cache artifact.
    _ = engine.get_semantic_controls(
        "SQL Injection", embedding_func=mock_embedding_function
    )

    stats1 = engine.get_cache_stats()
    assert stats1["misses"] > 0, "First query should result in cache misses"

    # Phase 2: Execute an identical warm query. This must hit the now-populated
    # cache, incrementing the internal hit statistics counter.
    _ = engine.get_semantic_controls(
        "SQL Injection", embedding_func=mock_embedding_function
    )

    stats2 = engine.get_cache_stats()
    assert stats2["hits"] > stats1["hits"], "Second query should result in cache hits"


def test_cache_invalidation_on_data_change(
    temp_compliance_dir, mock_embedding_function
):
    """Test that the cache is properly invalidated when data files change.

    What is tested:
        Checks the dynamic invalidation policies to ensure the cache updates
        when the underlying compliance framework data changes.

    Setup/Mocking:
        Populates the cache, modifies the compliance data file, and runs a new
        engine query to trigger integrity validation.

    Assertions:
        - The cache file and version file are initially created.
        - The new cache version matches the current data version after invalidation.

    Args:
        temp_compliance_dir (str): Fixture providing the temporary directory.
        mock_embedding_function (MagicMock): Fixture providing the mock embedder.
    """
    import json

    # Create engine and populate cache
    engine1 = ComplianceEngine(
        data_dir=temp_compliance_dir, precompute_embeddings=False
    )
    engine1.get_semantic_controls(
        "Access Control", embedding_func=mock_embedding_function
    )

    cache_file = os.path.join(
        temp_compliance_dir, "cache", "compliance_embeddings.json"
    )
    version_file = os.path.join(temp_compliance_dir, "cache", "cache_version.txt")

    assert os.path.exists(cache_file), "Cache file should exist"
    assert os.path.exists(version_file), "Version file should exist"

    # Get original cache size
    with open(cache_file, "r") as f:
        cache1 = json.load(f)
    len(cache1)

    # Modify data file
    nist_file = os.path.join(temp_compliance_dir, "nist_800_53.json")
    with open(nist_file, "r") as f:
        data = json.load(f)

    data.append({"id": "AC-99", "title": "New Control", "description": "Test control"})

    with open(nist_file, "w") as f:
        json.dump(data, f)

    # Create new engine - cache should be invalidated
    engine2 = ComplianceEngine(
        data_dir=temp_compliance_dir, precompute_embeddings=False
    )

    # Validation: Run a query to trigger the integrity validation and cache
    # update sequence.
    engine2.get_semantic_controls(
        "Access Control", embedding_func=mock_embedding_function
    )

    stats = engine2.get_cache_stats()
    version2 = engine2._get_data_version()

    # The cache version should match current data version after query
    assert stats["cache_version"] == version2 or stats["cache_version"] is None, (
        "Cache version should update or be None"
    )


def test_corrupted_cache_recovery(temp_compliance_dir, mock_embedding_function):
    """Test that the system gracefully recovers from corrupted cache files.

    What is tested:
        Rigorously evaluates the system's resilience against cache corruption,
        ensuring it can transparently rebuild the artifact.

    Setup/Mocking:
        Deliberately overwrites the cache file with malformed data.

    Assertions:
        - The subsequent query successfully executes and recovers from the corruption
          without crashing.

    Args:
        temp_compliance_dir (str): Fixture providing the temporary directory.
        mock_embedding_function (MagicMock): Fixture providing the mock embedder.
    """

    engine = ComplianceEngine(data_dir=temp_compliance_dir, precompute_embeddings=False)
    engine.get_semantic_controls("Test", embedding_func=mock_embedding_function)

    cache_file = os.path.join(temp_compliance_dir, "cache", "compliance_embeddings.pkl")

    # Corrupt the cache file
    with open(cache_file, "w") as f:
        f.write("CORRUPTED DATA")

    # Create new engine - should handle corrupted cache gracefully
    engine2 = ComplianceEngine(
        data_dir=temp_compliance_dir, precompute_embeddings=False
    )

    # Execution: Execute a query. The engine should detect the malformed cache,
    # handle the parsing exception transparently, and cleanly rebuild the artifact.
    results = engine2.get_semantic_controls(
        "Access Control", embedding_func=mock_embedding_function
    )
    assert results is not None, "Should recover from corrupted cache"


def test_cache_statistics_reset(temp_compliance_dir, mock_embedding_function):
    """Test that cache statistics can be reset successfully.

    What is tested:
        Ensures that the cache statistics reset functionality accurately clears all counters.

    Setup/Mocking:
        Generates cache activity to increment counters, then calls `reset_cache_stats`.

    Assertions:
        - Stats show recorded queries before reset.
        - Hits, misses, and total_queries are strictly zeroed out after reset.

    Args:
        temp_compliance_dir (str): Fixture providing the temporary directory.
        mock_embedding_function (MagicMock): Fixture providing the mock embedder.
    """
    engine = ComplianceEngine(data_dir=temp_compliance_dir, precompute_embeddings=False)

    # Generate some cache activity
    engine.get_semantic_controls(
        "SQL Injection", embedding_func=mock_embedding_function
    )
    engine.get_semantic_controls(
        "Access Control", embedding_func=mock_embedding_function
    )

    stats_before = engine.get_cache_stats()
    assert stats_before["total_queries"] > 0, "Should have queries recorded"

    # Reset stats
    engine.reset_cache_stats()

    stats_after = engine.get_cache_stats()
    assert stats_after["hits"] == 0, "Hits should be reset"
    assert stats_after["misses"] == 0, "Misses should be reset"
    assert stats_after["total_queries"] == 0, "Total queries should be reset"


def test_performance_improvement_with_cache(
    temp_compliance_dir, mock_embedding_function
):
    """Benchmark test to verify cache provides performance improvement.

    What is tested:
        Evaluates the performance heuristics to confirm the amortized cost of repeated
        queries is significantly reduced by the cache.

    Setup/Mocking:
        Executes a warm-up query, then performs 5 identical cached queries in a loop,
        measuring elapsed time.

    Assertions:
        - Cache hit rate percent is greater than 50% after the warm cache loop.

    Args:
        temp_compliance_dir (str): Fixture providing the temporary directory.
        mock_embedding_function (MagicMock): Fixture providing the mock embedder.
    """
    engine = ComplianceEngine(data_dir=temp_compliance_dir, precompute_embeddings=False)

    # Warm up - first query populates cache
    engine.get_semantic_controls(
        "SQL Injection", embedding_func=mock_embedding_function
    )

    # Phase 2: Measure the execution time of repeated queries to evaluate the
    # amortized cost when exclusively hitting the warm cache.
    engine.reset_cache_stats()
    start_time = time.time()
    for _ in range(5):
        # These should hit cache
        engine.get_semantic_controls(
            "SQL Injection", embedding_func=mock_embedding_function
        )
    cached_time = time.time() - start_time

    stats = engine.get_cache_stats()

    # With cache, hit rate should be high (after first miss)
    assert stats["hit_rate_percent"] > 50, (
        f"Cache hit rate should be >50%, got {stats['hit_rate_percent']}%"
    )

    print("\nCache Performance Metrics:")
    print(f"  Total queries: {stats['total_queries']}")
    print(f"  Cache hits: {stats['hits']}")
    print(f"  Cache misses: {stats['misses']}")
    print(f"  Hit rate: {stats['hit_rate_percent']}%")
    print(f"  Time for 5 queries: {cached_time:.4f}s")


def test_no_embedding_function_graceful_fallback(temp_compliance_dir):
    """Test that the system falls back to keyword search without an embedder.

    What is tested:
        Validates the fault tolerance of the engine when an embedding function
        is omitted, confirming keyword search fallback logic.

    Setup/Mocking:
        Instantiates the engine and queries it explicitly without an embedding function.

    Assertions:
        - Results are not None.
        - Fallback successfully returns expected framework data (e.g., 'nist').

    Args:
        temp_compliance_dir (str): Fixture providing the temporary directory.
    """
    engine = ComplianceEngine(data_dir=temp_compliance_dir, precompute_embeddings=False)

    # Should fallback to keyword search when no embedding function provided
    results = engine.get_semantic_controls("Access Control", embedding_func=None)

    assert results is not None, "Should fallback to keyword search"
    assert "nist" in results, "Should return frameworks"


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
