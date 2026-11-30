"""Main Benchmark Runner.

Orchestrates the execution of all subsystem benchmarks (parsers, AI, database, compliance)
and generates a comprehensive performance report. It acts as the centralized CLI entry point
for tracking performance regressions and establishing performance baselines for the application.

Usage:
    python benchmarks/run_benchmarks.py                    # Run all benchmarks and display summary
    python benchmarks/run_benchmarks.py --save-baseline    # Save current run as the authoritative baseline
    python benchmarks/run_benchmarks.py --compare-baseline # Compare current run against the saved baseline
"""

import argparse
import os
import sys

# Add project root to Python path so we can run directly
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from benchmarks import BenchmarkRunner
from benchmarks.benchmark_parsers import run_parser_benchmarks


def run_all_benchmarks(iterations: int = 10) -> BenchmarkRunner:
    """Run all benchmark suites and combine results.

    Executes the individual benchmark suites for parsers, AI/RAG, database, and compliance
    in a predefined sequence. It aggregates the results from each suite into a single,
    unified BenchmarkRunner instance to facilitate centralized reporting and baseline comparison.

    Args:
        iterations (int, optional): The number of times to run each specific benchmark operation.
                                    More iterations reduce variance and improve statistical
                                    reliability. Defaults to 10.

    Returns:
        BenchmarkRunner: A master BenchmarkRunner instance containing the combined
                         results of all executed benchmark suites.

    Raises:
        Exception: Catch-all for sub-benchmark crashes.
    """
    print("\n" + "=" * 80)
    print("PROJECT ASCENSION - PERFORMANCE BENCHMARK SUITE")
    print("=" * 80)
    print(f"Iterations per benchmark: {iterations}\n")

    # 1. Run parser benchmarks
    # Note: Parsers are critical for data ingestion pipelines, so we benchmark them first.
    print("\n[1/4] Running Parser Benchmarks...")
    parser_runner = run_parser_benchmarks(iterations)

    # Delay imports to avoid circular dependencies and unnecessary overhead if a specific
    # module fails to load or isn't required for partial runs (though currently we run all).
    from benchmarks.benchmark_compliance import run_compliance_benchmarks
    from benchmarks.benchmark_db import run_database_benchmarks
    from benchmarks.benchmark_rag import run_rag_benchmarks

    # 2. Run AI / RAG benchmarks
    # Evaluates embedding generation, document chunking, and vector search performance.
    print("\n[2/4] Running AI Benchmarks...")
    ai_runner = run_rag_benchmarks(iterations)
    # Aggregate results into the master runner (parser_runner is used as the base here)
    parser_runner.results.extend(ai_runner.results)

    # 3. Run Database benchmarks
    # Assesses relational query speeds, caching performance, and concurrency handling.
    print("\n[3/4] Running Database Benchmarks...")
    db_runner = run_database_benchmarks(iterations)
    parser_runner.results.extend(db_runner.results)

    # 4. Run Compliance benchmarks
    # Checks performance of heavy ruleset parsing (NIST, MITRE) and compliance mapping.
    print("\n[4/4] Running Compliance Benchmarks...")
    compliance_runner = run_compliance_benchmarks(iterations)
    parser_runner.results.extend(compliance_runner.results)

    # Return the master runner now populated with all benchmark results
    return parser_runner


def main() -> None:
    """Entry point for the benchmark runner script.

    Parses command line arguments to determine execution parameters (like iteration count)
    and post-execution actions (like saving or comparing baselines). It then invokes
    the master benchmark function and delegates output formatting.

    Args:
        None: Takes arguments directly via standard command line execution.

    Returns:
        None: Side-effect driven execution for performance output.

    Raises:
        SystemExit: Via argparse on error.
    """
    # Configure the argument parser for CLI usage
    parser = argparse.ArgumentParser(description="Run ASCENSION performance benchmarks")
    parser.add_argument(
        "--iterations",
        type=int,
        default=10,
        help="Number of iterations per benchmark (default: 10)",
    )
    parser.add_argument(
        "--save-baseline",
        action="store_true",
        help="Save results as baseline for future comparisons",
    )
    parser.add_argument(
        "--compare-baseline",
        action="store_true",
        help="Compare results with saved baseline to detect regressions",
    )

    # Parse arguments from sys.argv
    args = parser.parse_args()

    # Execute all benchmarks with the specified iteration count
    runner = run_all_benchmarks(iterations=args.iterations)

    # Output a formatted textual summary to the console
    runner.print_summary()

    # Always save the results of the current run to a generic log file
    # for historical tracking or external CI/CD tool ingestion.
    runner.save_results()

    # Handle optional baseline comparison logic based on user flags.
    # Saving a baseline establishes the "gold standard" for future runs.
    # Comparing against it highlights operations that have slowed down or sped up.
    if args.save_baseline:
        runner.save_as_baseline()
    elif args.compare_baseline:
        runner.compare_with_baseline()

    print("\n[SUCCESS] Benchmarking complete!\n")


if __name__ == "__main__":
    main()
