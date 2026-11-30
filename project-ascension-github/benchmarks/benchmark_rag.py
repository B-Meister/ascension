"""Benchmark RAG Module.

Provides core functionality and utilities for benchmarking the Retrieval-Augmented Generation (RAG) system.
This includes setting up temporary vector databases, testing document ingestion performance, and testing
vector search retrieval speeds under controlled conditions. This module is essential for evaluating
the scalability and responsiveness of the AI engine's core components.
"""

import os
import shutil
import tempfile
from typing import Any, List

from benchmarks import BenchmarkRunner
from modules.ai_engine import AIEngine
from modules.config import Config


def _run_ingest(engine: AIEngine, test_file: str) -> Any:
    """Executes the document ingestion operation for benchmarking.

    This internal function isolates the `ingest_document` call so that its execution time
    can be accurately measured by the BenchmarkRunner without measuring setup overhead.

    Args:
        engine (AIEngine): The AI engine instance used to parse, chunk, and store the document.
        test_file (str): The absolute path to the temporary test file to be ingested.

    Returns:
        Any: The result of the document ingestion process, typically indicating success
             or returning document metadata, though the return value is discarded by the runner.

    Raises:
        Exception: Wraps ingestion or parsing errors generated internally.
    """
    # Isolate the core ingest call for accurate timing
    return engine.ingest_document(test_file)


def _run_search(engine: AIEngine, query: str) -> List[Any]:
    """Executes the vector search operation for benchmarking.

    This internal function isolates the `search_knowledge_base` call. By default, it requests
    the top 4 (k=4) most relevant chunks matching the provided query to simulate a typical
    RAG retrieval scenario.

    Args:
        engine (AIEngine): The AI engine instance initialized with the vector database.
        query (str): The search query to be executed against the knowledge base.

    Returns:
        List[Any]: The search results returned by the engine, typically a list of dicts
              containing chunk text and metadata.

    Raises:
        Exception: General vector search failures.
    """
    # Execute search with k=4 to mimic standard RAG retrieval configurations
    return engine.search_knowledge_base(query, k=4)


def run_rag_benchmarks(iterations: int = 10) -> BenchmarkRunner:
    """Run all AI / RAG benchmarks.

    Sets up an isolated, temporary vector database to prevent polluting the production database.
    It generates synthetic text data simulating real-world documents, and then runs comprehensive
    benchmarks for both document ingestion and vector search operations.

    Args:
        iterations (int, optional): The number of times to run each benchmark operation.
                                    Higher iterations yield more statistically significant
                                    timing data. Defaults to 10.

    Returns:
        BenchmarkRunner: A configured runner instance containing the aggregated statistical
                         results (mean, median, p95, etc.) of the executed benchmarks.

    Raises:
        Exception: Errors related to temp file handling or database connection.
    """
    # Initialize the benchmark runner with the requested number of iterations
    runner = BenchmarkRunner(iterations=iterations)

    # Setup isolated temporary DB to ensure benchmark operations don't modify actual application state
    temp_dir = tempfile.mkdtemp()

    # Cache the original database path to restore it later (context-manager pattern logic)
    original_db_path = Config.VECTOR_DB_PATH
    Config.VECTOR_DB_PATH = temp_dir

    try:
        # Instantiate the AI Engine to use the overridden temporary database path
        engine = AIEngine()

        # ---------------------------------------------------------------------
        # 1. Document Ingestion Benchmark
        # ---------------------------------------------------------------------
        # Create a dummy 1MB text file simulating a moderately sized knowledge document.
        # This tests the parser, chunker, embedding generation, and DB insertion speeds.
        test_file = os.path.join(temp_dir, "bench_doc.txt")
        with open(test_file, "w") as f:
            # Writing 20,000 repetitions of an average length string to roughly equate to 1MB of text.
            f.write("This is a test document for benchmarking. " * 20000)

        # Run the ingestion benchmark, recording timings for each iteration
        runner.benchmark(
            "AI / RAG", "Document Ingestion (1MB Text)", _run_ingest, engine, test_file
        )

        # ---------------------------------------------------------------------
        # 2. Vector Search Benchmark
        # ---------------------------------------------------------------------
        # Setup specific, highly-structured data for vector search benchmarking.
        # This ensures the search function has consistent semantic targets to retrieve.
        search_file = os.path.join(temp_dir, "bench_search.txt")
        with open(search_file, "w") as f:
            f.write("Security control AC-1: Access Control Policy. " * 100)

        # Pre-ingest the search document so the DB is populated before timing the searches
        engine.ingest_document(search_file)

        # Run the search benchmark using a relevant semantic query
        runner.benchmark(
            "AI / RAG", "Vector Search (k=4)", _run_search, engine, "Access Control"
        )
    finally:
        # Guarantee cleanup: Restore the original vector DB path so subsequent system operations
        # function normally, and delete the temporary directory containing the mock database.
        Config.VECTOR_DB_PATH = original_db_path
        shutil.rmtree(temp_dir)

    return runner


if __name__ == "__main__":
    # If script is run directly, execute benchmarks and output summary to stdout
    print("Running RAG Benchmarks...")
    print("=" * 80)
    # Use 5 iterations for quick standalone execution
    runner = run_rag_benchmarks(iterations=5)
    runner.print_summary()
