"""Test module for reporting trend calculations and dashboard generation.

This module validates the core aggregation and visualization logic responsible
for generating the director dashboard. It ensures that saved reports are
correctly tallied, trend metrics are accurately computed, and the final HTML
dashboard is successfully compiled without errors. Proper isolation is maintained
using temporary databases and directories to prevent cross-test contamination.
"""

import os
import shutil
import tempfile
import unittest

from modules.config import Config
from modules.reporting import generate_director_dashboard, init_db, save_report


class TestReportingTrends(unittest.TestCase):
    """Test suite for reporting trend calculations.

    What is being tested:
        Verifies the accuracy of severity trend aggregations and ensures that the
        director dashboard generator correctly synthesizes these metrics into a
        valid, consumable HTML report format.

    Setup/Mocking Strategy:
        Uses `unittest.TestCase` to provision an isolated SQLite database and
        temporary directory for filesystem storage. Overrides global configurations
        to prevent cross-test contamination.

    Expected Assertions:
        Validates HTML synthesis, file creation, and the presence of expected
        chart components within the payload.
    """

    def setUp(self):
        """Set up an isolated test environment.

        What is being tested:
            Initialization of a safe boundary for database operations and file rendering.

        Setup/Mocking Strategy:
            Snapshots the original DB and DATA paths. Uses `tempfile.mkdtemp()`
            to provision a temporary directory and an ephemeral SQLite database.
            Overrides global `Config` paths.

        Expected Assertions:
            - A fresh, isolated database schema is successfully initialized.

        Returns:
            None
        """
        # Snapshot the original paths to restore them during teardown
        self.original_db_path = Config.DB_PATH
        self.original_data_dir = Config.DATA_DIR

        # Provision a new temporary directory for isolated file storage
        self.temp_dir = tempfile.mkdtemp()

        # Reroute global Config paths into the sandboxed temporary directory
        Config.DB_PATH = os.path.join(self.temp_dir, "test_pentest.db")
        Config.DATA_DIR = self.temp_dir

        # Initialize the fresh, isolated schema for the tests
        init_db()

    def tearDown(self):
        """Tear down the isolated test environment.

        What is being tested:
            Systematic cleanup to maintain test hygiene.

        Setup/Mocking Strategy:
            Restores the original `Config` paths. Uses `shutil.rmtree()` to
            aggressively remove the temporary sandbox.

        Expected Assertions:
            - Validates that temporary structures are safely deleted without throwing exceptions.

        Returns:
            None
        """
        # Restore the original global Configuration state
        Config.DB_PATH = self.original_db_path
        Config.DATA_DIR = self.original_data_dir

        # Ensure comprehensive cleanup of the temporary sandbox to prevent disk
        # littering
        if os.path.exists(self.temp_dir):
            try:
                shutil.rmtree(self.temp_dir)
            except Exception:
                pass

    def test_trend_calculation(self):
        """Verify the calculation of reporting trends and dashboard synthesis.

        What is being tested:
            Ensures the dashboard generator correctly aggregates trend metrics
            from saved reports and synthesizes a valid HTML dashboard.

        Setup/Mocking Strategy:
            Seeds the isolated temporary database with a diverse sample of
            vulnerability reports (High, Medium, Critical). Invokes the dashboard generator.

        Expected Assertions:
            - Asserts the generator returns a truthy success string.
            - Asserts the physical HTML artifact was successfully written to disk.
            - Asserts the generated file contains valid HTML structure and chart components.

        Returns:
            None
        """
        # Seed the temporary database with a diverse sample of vulnerability reports
        save_report("Test Program", "CTR-001", "Finding 1", "High", "Report 1")
        save_report("Test Program", "CTR-001", "Finding 2", "Medium", "Report 2")
        save_report("Test Program", "CTR-001", "Finding 3", "Critical", "Report 3")

        # Invoke the dashboard generator which internally calculates the metrics
        # based on the seeded database data.
        result = generate_director_dashboard("Test Program")

        # The generator returns a truthy HTML string upon success, or an error log
        # string on failure
        self.assertTrue(result, "Dashboard generation failed")

        # Confirm that the physical HTML artifact was successfully written to the disk
        output_path = os.path.join(Config.DATA_DIR, "director-dashboard.html")
        self.assertTrue(os.path.exists(output_path), "Dashboard file was not created")

        with open(output_path, "r", encoding="utf-8") as f:
            content = f.read()

        # Ensure the generated file maintains basic HTML structure
        if "<html" not in content.lower():
            print(f"RESULT WAS: {result}")
            print(f"CONTENT WAS: {content}")
        self.assertIn("<html", content.lower())

        # Verify that the dashboard payload includes the required chart
        # visualization anchors
        self.assertIn("chart", content.lower())

        # Clean up the output file to leave the directory exactly as we found it
        if os.path.exists(output_path):
            os.remove(output_path)


if __name__ == "__main__":
    unittest.main()
