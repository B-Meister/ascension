"""Test module for dynamic dashboard generation.

This module contains unit tests verifying the correctness and robustness
of dynamic HTML report generation for pentest cycle dashboards. It confirms
that data from security scans and operational events are accurately translated
into dynamic, interactive HTML dashboards, ensuring reliability in final
report artifacts.
"""

from unittest.mock import patch
import tempfile
import os

import pandas as pd
import pytest

from modules.config import Config
from modules.reporting import generate_pentest_dashboard


@pytest.fixture
def mock_scan_df():
    """Provide a mock DataFrame representing typical vulnerability scan results.

    Simulates the data structure returned by the database layer, including
    vulnerability findings, severities, CVSS scores, status identifiers,
    and target host information. This ensures tests have predictable,
    isolated input data.

    Returns:
        pd.DataFrame: A mock DataFrame containing vulnerability scanning findings,
            severities, CVSS scores, and status identifiers.
    """
    data = {
        "Finding": ["SQL Injection", "XSS", "Weak Password"],
        "Severity": ["Critical", "High", "Low"],
        "CVSS": [9.8, 7.5, 3.0],
        "CVSSv4": [9.5, 7.0, 2.5],
        "Status": ["Exploited", "Tested", "Remediated"],
        "Details": [
            "Vulnerable to T1190",
            "Vulnerable to T1059.007",
            "Weak auth",
        ],
        "Host": ["192.168.1.10", "192.168.1.11", "192.168.1.12"],
    }
    return pd.DataFrame(data)


@pytest.fixture
def mock_events():
    """Provide a mocked timeline of operational events.

    Returns:
        list: A list of dictionaries representing mock event logs for the dashboard,
            capturing simulated timestamps, sources, and action statuses.
    """
    return [
        {
            "timestamp": "10:00:00",
            "event": "Exploit Attempt",
            "source": "192.168.1.10",
            "status": "SUCCESS",
        },
        {
            "timestamp": "10:05:00",
            "event": "Scan Completed",
            "source": "192.168.1.11",
            "status": "BLOCKED",
        },
    ]


def test_dashboard_generation_dynamic(mock_scan_df, mock_events):
    """Verify the behavior of generate_pentest_dashboard.

    Ensures that dynamic HTML dashboards are correctly generated, writing to a
    temporary file and validating that the output incorporates the mock scan
    data and event logs without rendering errors or missing data points.

    What is tested:
        HTML dashboard generation integrating mock scan data and events.

    Setup/Mocking:
        Uses `mock_scan_df` and `mock_events` fixtures for input data.
        Patches `Config.DATA_DIR` in relevant modules to a temporary directory
        to isolate the file generation output.

    Assertions:
        Asserts `generate_pentest_dashboard` returns True upon success.
        Asserts the `pentest-cycle-dashboard.html` file is successfully written to disk.
        Asserts the generated HTML string contains expected mock event strings and finding details.

    Args:
        mock_scan_df (pd.DataFrame): Mocked scan findings DataFrame.
        mock_events (list): Mocked timeline events.
    """
    # Arrange: Set up a temporary directory to isolate file generation
    with tempfile.TemporaryDirectory() as temp_dir:
        # Patch both the tests and modules usages of DATA_DIR to ensure isolated
        # test state
        with (
            patch("modules.reporting.dashboard.Config.DATA_DIR", temp_dir),
            patch("tests.test_dashboard_dynamic.Config.DATA_DIR", temp_dir),
        ):
            # Ensure templates directory exists before running test logic
            if not os.path.exists(os.path.join(Config.BASE_DIR, "templates")):
                pytest.fail("Templates directory not found")

            # Act: Call the report generation function with mocked data
            result = generate_pentest_dashboard(mock_scan_df, events=mock_events)

            # Assert: Validate the function reported success
            assert result is True

            # Assert: Check if the HTML dashboard file was physically created in the
            # isolated dir
            dashboard_path = os.path.join(temp_dir, "pentest-cycle-dashboard.html")
            assert os.path.exists(dashboard_path)

            # Act: Read the generated HTML file content for substring validation
            with open(dashboard_path, "r", encoding="utf-8") as f:
                content = f.read()

            # Assert: Check for presence of mocked event strings
            assert "Exploit Attempt" in content
            assert "Scan Completed" in content
            assert "SUCCESS" in content

            # Assert: Check for presence of MITRE mapping extraction (T1190 should be
            # present)
            assert "T1190" in content
            assert "T1059.007" in content

            # Assert: Check for presence of raw finding data and CVSS scores
            assert "SQL Injection" in content
            assert "9.8" in content
