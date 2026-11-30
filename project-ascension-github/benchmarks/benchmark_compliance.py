"""Compliance Performance Benchmarks.

This module provides benchmarking tools to measure the latency and performance
of the ComplianceEngine, specifically focusing on the semantic search
capabilities and security control mapping speeds. It sets up the required
RAG (Retrieval-Augmented Generation) components and runs repeated semantic
queries to calculate average response times.
"""

from typing import Any, Dict, List

from benchmarks import BenchmarkRunner
from modules.compliance import ComplianceEngine
from modules.rag_engine import EmbeddingManager


def init_engine() -> ComplianceEngine:
    """Initialize the ComplianceEngine for benchmarking.

    This function sets up the compliance engine instance and ensures
    any necessary state (like vector availability) is prepared for the tests.
    It simulates the startup overhead that would occur in the production environment.

    Args:
        None: Takes no arguments.

    Returns:
        ComplianceEngine: An initialized instance of the compliance engine ready
            for querying and control mapping.

    Raises:
        Exception: Wraps errors during engine initialization.
    """
    # Instantiate the core compliance engine which manages the SQLite vectors
    # or semantic index containing the NIST/other security controls.
    engine = ComplianceEngine()
    # Ensure vectors exist for testing (if any)
    return engine


def run_semantic_search(
    engine: ComplianceEngine, embedding_func: EmbeddingManager, query: str
) -> Dict[str, List[Dict[str, Any]]]:
    """Run a semantic search benchmark for a specific query.

    Args:
        engine (ComplianceEngine): The compliance engine instance to use for
            executing the search against the vector database.
        embedding_func (EmbeddingManager): The embedding manager used for
            vectorizing the raw text query into an embedding representation.
        query (str): The natural language search query (e.g., a vulnerability
            description) to benchmark.

    Returns:
        Dict[str, List[Dict[str, Any]]]: A dictionary grouping semantic controls
            returned by the search operation.

    Raises:
        Exception: General exception wrapper for vector search operations.
    """
    # This delegates to the core retrieval method which performs the vector
    # similarity search and returns the top matching controls.
    return engine.get_semantic_controls(query, embedding_func)


def run_compliance_benchmarks(iterations: int = 10) -> BenchmarkRunner:
    """Execute all compliance-related performance benchmarks.

    Sets up the benchmarking environment, initializes the required engines
    and embedding functions, and registers the semantic search benchmark.
    This suite focuses on the raw latency of the text-to-vector and
    vector-to-control pipeline.

    Args:
        iterations (int, optional): The number of times to run each benchmark
            to get an accurate average latency and account for temporary system
            fluctuations. Defaults to 10.

    Returns:
        BenchmarkRunner: The runner instance containing the benchmark results
            and execution statistics.

    Raises:
        Exception: If setting up the environment or engines fails.
    """
    runner = BenchmarkRunner(iterations=iterations)

    # Initialize the compliance engine which holds the control mappings
    engine = init_engine()

    # Initialize the embedding function once prior to the benchmark loop.
    # We do this because model loading time is a one-time startup cost
    # and shouldn't skew the per-query latency metrics we care about.
    embedding_function = EmbeddingManager()

    # Define a standard, realistic query for the benchmark test
    # that reflects a typical vulnerability report summary.
    query = "Server allows anonymous unauthenticated access via FTP protocol."

    # Register and run the semantic search benchmark
    runner.benchmark(
        "Compliance",
        "Semantic Search (NIST Controls)",
        run_semantic_search,
        engine,
        embedding_function,
        query,
    )

    return runner


if __name__ == "__main__":
    print("Running Compliance Benchmarks...")
    print("=" * 80)
    runner = run_compliance_benchmarks(iterations=5)
    runner.print_summary()
