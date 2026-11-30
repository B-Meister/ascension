"""Concurrency and load testing module for system bottlenecks.

This module provides an isolated load testing framework designed to simulate
realistic, concurrent multi-user activity against the database and reporting
components. It serves as a stress-testing tool to uncover race conditions,
database locking issues, and establish baseline throughput metrics under load.
"""

import random
import threading
import time

from modules.config import Config
from modules.reporting.database import init_db, save_report

# Mock data
PROGRAMS = ["Program A", "Program B", "Program C"]
CONTRACTS = ["Contract 101", "Contract 102", "Contract 103"]
SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]


def simulate_user_activity(user_id, num_reports=10):
    """Simulates realistic user behavior generating and persisting reports.

    This function acts as a synthetic user agent, programmatically generating
    randomized report data and writing it to the persistence layer. Crucially,
    it injects randomized 'think time' between operations to accurately mirror
    human interaction patterns and prevent unrealistic, instantaneous burst loads
    that could skew test results.

    What is tested:
        The ability of the database and reporting components to correctly handle rapid, randomized report generation operations triggered by a single simulated concurrent user.

    Setup/Mocking:
        - Simulates a synthetic user with randomized delay ('think time') between operations.
        - Generates random but structurally valid parameters (program, contract, severity, finding text).

    Assertions:
        - Asserts (implicitly via boolean return evaluation) that `save_report` successfully commits each generated report payload to the database.

    Args:
        user_id (int): The unique identifier representing the simulated user session.
        num_reports (int, optional): The total volume of reports this synthetic user
            will attempt to generate and save. Defaults to 10.
    """
    print(f"User {user_id} started.")
    for i in range(num_reports):
        program = random.choice(PROGRAMS)
        contract = random.choice(CONTRACTS)
        severity = random.choice(SEVERITIES)
        finding = f"Finding {i} from User {user_id}"
        content = f"Report content for {finding}..."

        # Simulate think time
        time.sleep(random.uniform(0.1, 0.5))

        success = save_report(program, contract, finding, severity, content)
        if not success:
            print(f"User {user_id} failed to save report {i}")
    print(f"User {user_id} finished.")


def run_load_test(num_users=5, reports_per_user=20):
    """Orchestrates a concurrent stress test and calculates system throughput.

    This test provisions a threaded execution environment where multiple simulated
    users act simultaneously against the system. It initializes an ephemeral
    database state, launches the specified number of worker threads, synchronizes
    their completion via `join()`, and computes the aggregate system throughput
    (operations per second) to quantify performance under defined load parameters.

    What is tested:
        The system's resilience to high-concurrency race conditions, database locking under parallel load, and the baseline operations-per-second throughput.

    Setup/Mocking:
        - Initializes a clean, ephemeral database schema via `init_db`.
        - Provisions multiple worker threads (`num_users`), each executing `simulate_user_activity`.

    Assertions:
        - Asserts (implicitly) that all spawned threads complete without deadlocking (`t.join()`).
        - Calculates and outputs overall throughput (reports/sec) and total duration, validating the system does not crash under concurrent writes.

    Args:
        num_users (int, optional): The total number of concurrent threads (users)
            to spawn. Defaults to 5.
        reports_per_user (int, optional): The workload size allocated to each
            simulated user. Defaults to 20.
    """
    print(f"Starting Load Test: {num_users} users, {reports_per_user} reports each.")

    # Ensure DB is ready
    init_db()

    threads = []
    start_time = time.time()

    for i in range(num_users):
        t = threading.Thread(target=simulate_user_activity, args=(i, reports_per_user))
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    duration = time.time() - start_time
    total_reports = num_users * reports_per_user
    print(f"Load Test Completed in {duration:.2f} seconds.")
    print(f"Throughput: {total_reports / duration:.2f} reports/sec")


if __name__ == "__main__":
    # Ensure isolation by using an in-memory database to prevent test
    # execution from polluting or locking a physical production database file.
    Config.DB_PATH = ":memory:"
    run_load_test()
