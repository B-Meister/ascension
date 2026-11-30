"""Database Performance Benchmarks.

This module provides performance profiling tools for the application's reporting
database. It uses a temporary SQLite file to simulate production database IO,
measuring insert and read latencies under synthetic bulk loads. This is useful
for evaluating the impact of Write-Ahead Logging (WAL) and concurrency settings.
"""

import os
import tempfile
from typing import Dict, Any

from benchmarks import BenchmarkRunner
from modules.reporting import database


def create_mock_report() -> Dict[str, Any]:
    """Generate a mock vulnerability report for database testing.

    Constructs a dictionary containing standard report fields such as program,
    contract, finding details, severity, and a simulated long content string
    to test database insertion load under realistic payload sizes.

    Args:
        None: Takes no arguments.

    Returns:
        Dict[str, Any]: A dictionary representing a mock vulnerability report.

    Raises:
        Exception: Wrapped error during mock dictionary generation.
    """
    # We multiply the content string by 10 to simulate a bulky narrative
    # or AI-generated action plan that typical reports contain.
    return {
        "program": "Test Program",
        "contract": "TEST-1234",
        "finding": "SQL Injection in Login",
        "severity": "Critical",
        "content": "A critical SQL injection vulnerability was found in the login endpoint. Details: ..."
        * 10,
    }


def run_db_insert(db_path: str, count: int = 100) -> None:
    """Insert multiple mock records into the database to measure write latency.

    Temporarily overrides the application's global database path configuration
    to use a test database, initializes it, and inserts a specified number of
    mock reports sequentially. This simulates the daemon ingesting many findings.

    Args:
        db_path (str): The absolute file path to the temporary database.
        count (int, optional): The number of mock records to insert in a single
            batch run. Defaults to 100.

    Returns:
        None: Executes entirely via side effects (database writes).

    Raises:
        sqlite3.Error: If the database path cannot be resolved or insertions fail.
    """
    # Temporarily override config to use test db path.
    # This ensures benchmarks don't pollute the production database.
    from modules.config import Config

    old_db_path = Config.DB_PATH
    Config.DB_PATH = db_path

    try:
        # Initialize the database schema if it doesn't exist
        database.init_db()
        report = create_mock_report()
        # Perform bulk insertions to test database write performance.
        # This loop acts as a synthetic workload generator.
        for i in range(count):
            database.save_report(
                program=f"{report['program']}_{i}",
                contract=report["contract"],
                finding=report["finding"],
                severity=report["severity"],
                content=report["content"],
            )
    finally:
        # Safely restore the original database path configuration
        # even if an exception occurs during the benchmark.
        Config.DB_PATH = old_db_path


def run_db_read(db_path: str) -> None:
    """Read metrics and summaries from the database to measure read latency.

    Temporarily overrides the application's global database path configuration
    to point to the test database and executes an aggregate read operation,
    simulating dashboard load times.

    Args:
        db_path (str): The absolute file path to the temporary database.

    Returns:
        None: Executes entirely via side effects (database reads).

    Raises:
        sqlite3.Error: If the database path cannot be resolved or read fails.
    """
    from modules.config import Config

    old_db_path = Config.DB_PATH
    Config.DB_PATH = db_path

    try:
        # Fetch metrics to test database read performance
        # get_metrics() performs GROUP BY and aggregation queries
        _ = database.get_metrics()
    finally:
        # Restore the original database path configuration
        Config.DB_PATH = old_db_path


def run_database_benchmarks(iterations: int = 10) -> BenchmarkRunner:
    """Execute all database performance benchmarks.

    Sets up a temporary SQLite database file to safely run bulk insert and
    read benchmarks without affecting the production database, then cleans
    up the temporary file afterward.

    Args:
        iterations (int, optional): The number of times to run each benchmark.
            Defaults to 10.

    Returns:
        BenchmarkRunner: The runner instance containing the database benchmark results.

    Raises:
        OSError: If there is an issue deleting or creating the temporary file.
    """
    runner = BenchmarkRunner(iterations=iterations)

    # We use a temporary file for safety to avoid clobbering real databases.
    # delete=False is required so we can manually control cleanup after the benchmarks.
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as temp_db:
        temp_db_path = temp_db.name

    try:
        # DB Insert Benchmarks: Tests how fast the DB can accept 100 new rows sequentially
        runner.benchmark(
            "Database", "Bulk Insert (100 reports)", run_db_insert, temp_db_path, 100
        )

        # DB Read Benchmarks: Tests the latency of aggregation queries against the newly inserted data
        runner.benchmark(
            "Database", "Read Metrics & Summaries", run_db_read, temp_db_path
        )
    finally:
        # Cleanup the temporary database file after benchmarking is complete
        # to ensure we don't leave orphaned temporary files on the filesystem.
        if os.path.exists(temp_db_path):
            try:
                os.remove(temp_db_path)
            except OSError:
                pass

    return runner


if __name__ == "__main__":
    print("Running Database Benchmarks...")
    print("=" * 80)
    runner = run_database_benchmarks(iterations=5)
    runner.print_summary()
