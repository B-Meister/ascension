"""Database Operations Test Module.

This module provides comprehensive unit tests verifying the correctness, robustness,
and integrity of the SQLite database integration. It rigorously tests database
initialization, record insertion, metrics aggregation, and Return on Investment (ROI)
calculations for vulnerability reporting. Ensuring the reliability of the persistence
layer is critical for accurate reporting and metrics tracking.
"""

import os
import sqlite3

from modules.config import Config
from modules.reporting import database as reporting

# Fixtures are now imported from conftest.py


def test_init_db(test_db):
    """Verify the database initialization behavior.

    This test ensures that the `init_db` function correctly creates the underlying
    database file and instantiates the necessary schema, specifically validating
    the existence of the 'reports' table. This guarantees a clean, predictable
    state for subsequent database operations.

    What is tested:
        Database initialization logic and schema setup.

    Setup/Mocking:
        Uses the `test_db` fixture which provides an isolated temporary database path.

    Assertions:
        Asserts the database file is successfully created on disk.
        Asserts the 'reports' table exists in sqlite_master.

    Args:
        test_db (str): Pytest fixture providing an isolated, temporary database path.
    """
    assert os.path.exists(test_db)
    # Open connection to the created database to verify schema components
    conn = sqlite3.connect(test_db)
    c = conn.cursor()
    c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='reports'")
    assert c.fetchone() is not None
    conn.close()


def test_save_report(test_db):
    """Verify the data persistence behavior of report generation.

    This test validates that invoking `save_report` successfully translates
    in-memory vulnerability report attributes into an accessible, well-formed
    row in the database. It explicitly checks column assignments to ensure
    data integrity during the insertion process.

    What is tested:
        Insertion of a vulnerability finding into the database via `save_report`.

    Setup/Mocking:
        Uses the `test_db` fixture for an isolated DB environment.

    Assertions:
        Asserts the `save_report` function returns True.
        Asserts a row matching the inserted finding can be retrieved.
        Asserts that the retrieved row has correct 'program_name', 'contract_id', 'finding', and 'severity'.

    Args:
        test_db (str): Pytest fixture providing an isolated, temporary database path.
    """
    # Execute the save_report function to trigger database insert logic
    success = reporting.save_report(
        program="Test Program",
        contract="CTR-Test",
        finding="Test Finding",
        severity="High",
        content="Test Content",
    )
    assert success

    conn = sqlite3.connect(test_db)
    conn.row_factory = sqlite3.Row  # Enable name-based access
    c = conn.cursor()
    c.execute("SELECT * FROM reports WHERE finding='Test Finding'")
    row = c.fetchone()
    assert row is not None

    # Check columns using named access
    assert row["program_name"] == "Test Program"
    assert row["contract_id"] == "CTR-Test"
    assert row["finding"] == "Test Finding"
    assert row["severity"] == "High"
    conn.close()


def test_get_metrics(test_db):
    """Verify the aggregation and calculation of reporting metrics.

    This test validates that the metrics aggregation engine computes cumulative
    financial savings correctly. It dynamically cross-references severity multipliers
    with global base hourly rates, ensuring the accuracy of ROI metrics presented
    to the user.

    What is tested:
        Retrieval and calculation of aggregate metrics (count, total savings, and history).

    Setup/Mocking:
        Uses the `test_db` fixture.
        Directly creates two reports using `save_report` to seed the database with known data.

    Assertions:
        Asserts the report count metric equals exactly 2.
        Asserts total financial savings accurately match expected sums calculated dynamically from config.
        Asserts the resulting metrics DataFrame contains exactly 2 rows and is not empty.

    Args:
        test_db (str): Pytest fixture providing an isolated, temporary database path.
    """
    # Setup: Insert mock reports with varying severities to simulate real-world data.
    # High severity simulates 4.0 hours saved * $200 rate = $800 expected savings.
    reporting.save_report("P1", "C1", "F1", "High", "C1")
    # Medium severity simulates 2.0 hours saved * $200 rate = $400 expected savings.
    reporting.save_report("P1", "C1", "F2", "Medium", "C2")

    metrics = reporting.get_metrics()
    total_saved = metrics.total_saved
    report_count = metrics.report_count
    df = metrics.history_df

    assert report_count == 2

    # Calculation: Compute expected savings dynamically using the centralized Config
    # to ensure the test remains robust against future configuration changes.
    expected_high = Config.SEVERITY_HOURS["High"] * Config.HOURLY_RATE
    expected_medium = Config.SEVERITY_HOURS["Medium"] * Config.HOURLY_RATE
    expected_total = expected_high + expected_medium

    assert total_saved == expected_total
    assert not df.empty
    assert len(df) == 2


def test_roi_calculation(test_db):
    """Verify the precision of ROI calculations across discrete severity levels.

    This test explicitly checks the database entries to validate that the
    `saved_hours` and `cost_saved` columns are accurately computed and persisted
    during the report insertion phase. It uses 'Critical' and 'Low' severity
    findings as boundary cases to test the multiplier logic.

    What is tested:
        Accurate computation and persistence of ROI (saved_hours, cost_saved) during DB insertion.

    Setup/Mocking:
        Uses the `test_db` fixture.
        Inserts one 'Critical' and one 'Low' report finding directly using `save_report`.

    Assertions:
        Asserts the retrieved database row for the 'Critical' finding exactly matches configured Critical ROI constraints.
        Asserts the retrieved database row for the 'Low' finding exactly matches configured Low ROI constraints.

    Args:
        test_db (str): Pytest fixture providing an isolated, temporary database path.
    """
    # Critical - Triggers high multiplier for ROI logic
    reporting.save_report("P1", "C1", "F_Crit", "Critical", "C")

    # Low
    reporting.save_report("P1", "C1", "F_Low", "Low", "C")

    conn = sqlite3.connect(test_db)
    c = conn.cursor()

    # Check Critical
    c.execute("SELECT saved_hours, cost_saved FROM reports WHERE finding='F_Crit'")
    row_crit = c.fetchone()
    expected_hours_crit = Config.SEVERITY_HOURS["Critical"]
    expected_cost_crit = expected_hours_crit * Config.HOURLY_RATE

    assert row_crit[0] == expected_hours_crit
    assert row_crit[1] == expected_cost_crit

    # Check Low
    c.execute("SELECT saved_hours, cost_saved FROM reports WHERE finding='F_Low'")
    row_low = c.fetchone()
    expected_hours_low = Config.SEVERITY_HOURS["Low"]
    expected_cost_low = expected_hours_low * Config.HOURLY_RATE

    assert row_low[0] == expected_hours_low
    assert row_low[1] == expected_cost_low

    conn.close()


def test_get_metrics_filtered(test_db):
    """Verify that get_metrics accurately filters by program name and contract ID."""
    reporting.save_report("AlphaCorp", "CTR-001", "Vuln 1", "High", "Details 1")
    reporting.save_report("AlphaCorp", "CTR-002", "Vuln 2", "Medium", "Details 2")
    reporting.save_report("BetaLLC", "CTR-003", "Vuln 3", "Critical", "Details 3")

    # Filter by program name only
    alpha_metrics = reporting.get_metrics(program_name="AlphaCorp")
    assert alpha_metrics.report_count == 2
    assert all(row["program_name"] == "AlphaCorp" for _, row in alpha_metrics.history_df.iterrows())

    # Filter by contract ID only
    ctr_metrics = reporting.get_metrics(contract_id="CTR-003")
    assert ctr_metrics.report_count == 1
    assert ctr_metrics.history_df.iloc[0]["program_name"] == "BetaLLC"

    # Filter by both program and contract
    match_metrics = reporting.get_metrics(program_name="AlphaCorp", contract_id="CTR-001")
    assert match_metrics.report_count == 1
    assert match_metrics.history_df.iloc[0]["finding"] == "Vuln 1"

    # Non-matching filter returns empty
    empty_metrics = reporting.get_metrics(program_name="AlphaCorp", contract_id="CTR-999")
    assert empty_metrics.report_count == 0
    assert empty_metrics.total_saved == 0.0
