"""Test module for database concurrency operations.

This module contains unit tests verifying the correctness and robustness
of multi-threaded write operations to the reporting SQLite database. It
ensures the database layer can handle high-throughput simultaneous write
requests without encountering race conditions or database locks, maintaining
data integrity under stress.
"""

import threading

import pytest

from modules.config import Config
from modules.reporting import database


@pytest.fixture
def setup_test_db(tmp_path):
    """Provide an isolated database for concurrent testing.

    Temporarily redirects the Config.DB_PATH to a pytest-managed temporary path
    and initializes the SQLite database schema. This guarantees a pristine
    database state for each test execution, preventing test cross-contamination.

    Args:
        tmp_path (pathlib.Path): Pytest fixture providing a temporary directory.

    Yields:
        None
    """
    # Arrange: Store the original database path to restore it later
    original_db_path = Config.DB_PATH

    # Act: Redirect DB path to an isolated temporary location
    test_db_path = tmp_path / "test_db.sqlite"
    Config.DB_PATH = str(test_db_path)

    # Initialize DB schema
    database.init_db()

    yield

    # Cleanup: Restore the original configuration path after test completion
    Config.DB_PATH = original_db_path


def test_concurrent_writes(setup_test_db):
    """Verify that concurrent writes do not fail with 'database is locked'.

    Spawns multiple threads to simultaneously write records to the database,
    ensuring that the underlying SQLite instance handles concurrent access properly
    without throwing exceptions. This proves thread safety of the database connector.

    What is tested:
        Thread safety of the database `save_report` function during simultaneous writes.

    Setup/Mocking:
        Uses `setup_test_db` to provide an isolated DB instance.
        Spawns 10 independent threads to invoke write operations concurrently.

    Assertions:
        Asserts no sqlite3 'database is locked' or other exceptions are raised by any threads.
        Asserts that the metrics reflect exactly 10 successful writes.

    Args:
        setup_test_db: Fixture that sets up an isolated test database.
    """
    errors = []

    def write_op(thread_id):
        """Write a single record to the database and capture exceptions.

        Args:
            thread_id (int): Identifier for the thread simulating concurrent writes.
        """
        try:
            # Act: Attempt to save a report concurrently
            database.save_report(
                program="TestProgram",
                contract="TestContract",
                finding=f"Finding-{thread_id}",
                severity="High",
                content=f"Content from thread {thread_id}",
            )
        except Exception as e:
            # Capture any thread-level exceptions (e.g., locking errors)
            errors.append(e)

    # Arrange: Create and start multiple threads to simulate concurrent access.
    # The GIL allows multi-threading for I/O bounds like database writes,
    # ensuring threads interleave operations efficiently.
    threads = []
    for i in range(10):
        t = threading.Thread(target=write_op, args=(i,))
        threads.append(t)
        t.start()

    # Act: Wait for all threads to finish execution
    for t in threads:
        t.join()

    # Assert: Verify that no errors were caught during execution
    assert len(errors) == 0, f"Encountered errors during concurrent writes: {errors}"

    # Assert: Verify that all 10 records were successfully written to the database
    total_saved, count, df = database.get_metrics()
    assert count == 10
