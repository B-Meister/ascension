"""
Analytics Reporting Unit Test Suite.

This module provides comprehensive unit tests verifying the mathematical correctness,
data handling, and edge-case resilience of the analytics and reporting components.
It strictly validates calculations related to expected manual remediation hours
and automated efficiency percentages, ensuring the reliability of executive reports.
"""

import pandas as pd

from modules.config import Config
from modules.reporting import analytics


class TestAnalytics:
    """Test suite for the Analytics component.

    Verifies expected behavior, boundary conditions, and error handling
    for analytics metric calculations.
    """

    def test_calculate_expected_manual_hours_with_severity(self):
        """Verify the expected manual hours calculation using configured severity mappings.

        What is being tested:
            Constructs a synthetic DataFrame populated with standard vulnerability
            severity levels ('Critical', 'High', 'Medium', 'Low', 'Info'). Asserts
            that the analytics module accurately aggregates the configured hourly cost.

        Setup/Mocking Strategy:
            A simple pandas DataFrame is constructed. No external mocking needed.

        Expected Assertions:
            - The result equals the sum of the configured severity hours.

        Args:
            None

        Returns:
            None

        Raises:
            None
        """
        # Initialize test data containing the complete spectrum of standard severity values
        # to ensure the mapping dictionary is fully exercised.
        data = {"severity": ["Critical", "High", "Medium", "Low", "Info"]}
        df = pd.DataFrame(data)

        # Calculate expected
        expected = 0
        for sev in data["severity"]:
            expected += Config.SEVERITY_HOURS.get(sev, 0)

        result = analytics.calculate_expected_manual_hours(df)
        assert result == expected

    def test_calculate_expected_manual_hours_with_uppercase_severity(self):
        """Verify case-insensitivity in severity column name resolution.

        What is being tested:
            Ensures that the analytics processing accurately identifies and utilizes the
            severity column even when named 'Severity' instead of the standard lowercase.

        Setup/Mocking Strategy:
            A simple pandas DataFrame is constructed with an uppercase column.

        Expected Assertions:
            - The result correctly calculates the total manual hours despite case differences.

        Args:
            None

        Returns:
            None

        Raises:
            None
        """
        # Construct DataFrame with an uppercase 'Severity' column to simulate
        # data source inconsistencies.
        data = {"Severity": ["Critical", "High", "Medium", "Low", "Info"]}
        df = pd.DataFrame(data)

        # Calculate expected
        expected = 0
        for sev in data["Severity"]:
            expected += Config.SEVERITY_HOURS.get(sev, 0)

        result = analytics.calculate_expected_manual_hours(df)
        assert result == expected

    def test_calculate_expected_manual_hours_without_severity(self):
        """Verify fallback calculation logic when severity data is entirely absent.

        What is being tested:
            In scenarios where vulnerability data lacks a severity column, the system
            must not fail. Instead, it applies an average expected duration across
            all configured severity levels.

        Setup/Mocking Strategy:
            Setup data lacking any severity identifier, relying purely on index/id.

        Expected Assertions:
            - The result equals the number of items multiplied by the average severity hours.

        Args:
            None

        Returns:
            None

        Raises:
            None
        """
        # Setup data lacking any severity identifier, relying purely on index/id.
        df = pd.DataFrame({"id": range(5)})

        # Calculate expected fallback behavior (average across all severities)
        avg_hours = sum(Config.SEVERITY_HOURS.values()) / len(Config.SEVERITY_HOURS)
        expected = 5 * avg_hours

        result = analytics.calculate_expected_manual_hours(df)
        assert result == expected

    def test_calculate_expected_manual_hours_empty(self):
        """Verify resilient calculation behavior when provided an empty DataFrame.

        What is being tested:
            Empty datasets should return a logical 0.0 value without raising exceptions.

        Setup/Mocking Strategy:
            An empty DataFrame is used.

        Expected Assertions:
            - The calculation returns 0.0.

        Args:
            None

        Returns:
            None

        Raises:
            None
        """
        df = pd.DataFrame()
        assert analytics.calculate_expected_manual_hours(df) == 0.0

    def test_calculate_efficiency(self):
        """Verify the mathematical correctness of efficiency percentage calculations.

        What is being tested:
            Validates the application of the efficiency formula: (saved / expected) * 100.

        Setup/Mocking Strategy:
            Basic mathematical values are used.

        Expected Assertions:
            - Returns 50.0 given 50 saved out of 100 expected.

        Args:
            None

        Returns:
            None

        Raises:
            None
        """
        saved = 50.0
        expected = 100.0
        assert analytics.calculate_efficiency(saved, expected) == 50.0

    def test_calculate_efficiency_zero_expected(self):
        """Verify divide-by-zero protection in efficiency calculations.

        What is being tested:
            This test ensures the function intercepts a ZeroDivisionError case
            (when expected hours is zero) and gracefully returns 0.0.

        Setup/Mocking Strategy:
            Basic mathematical values with zero expected hours.

        Expected Assertions:
            - Returns 0.0.

        Args:
            None

        Returns:
            None

        Raises:
            None
        """
        assert analytics.calculate_efficiency(10, 0) == 0.0

    def test_calculate_ai_turnaround_hours(self):
        """Verify AI turnaround hours formula: count * AI_HOURS_PER_REPORT."""
        count = 10
        expected = count * Config.AI_HOURS_PER_REPORT
        assert analytics.calculate_ai_turnaround_hours(count) == expected
        assert analytics.calculate_ai_turnaround_hours(0) == 0.0
        assert analytics.calculate_ai_turnaround_hours(-5) == 0.0

    def test_calculate_net_hours_saved(self):
        """Verify net hours saved: manual baseline hours minus AI turnaround hours."""
        manual_hours = 40.0
        count = 10
        ai_hours = count * Config.AI_HOURS_PER_REPORT
        expected_net = manual_hours - ai_hours
        assert analytics.calculate_net_hours_saved(manual_hours, count) == expected_net
        # Boundary: when AI hours exceed manual hours
        assert analytics.calculate_net_hours_saved(0.05, 10) == 0.0
        assert analytics.calculate_net_hours_saved(0, 0) == 0.0

    def test_calculate_cost_savings_delta(self):
        """Verify cost savings delta formula: net hours saved * $200/hr billing rate."""
        net_hours = 39.2
        expected_delta = net_hours * Config.HOURLY_RATE
        assert analytics.calculate_cost_savings_delta(net_hours) == expected_delta
        assert analytics.calculate_cost_savings_delta(0) == 0.0
        assert analytics.calculate_cost_savings_delta(-10) == 0.0

    def test_calculate_roi_summary_standard(self):
        """Verify comprehensive ROI calculation formulas with severity-weighted findings."""
        data = {"severity": ["Critical", "High", "Medium", "Low"]}
        df = pd.DataFrame(data)

        # Baseline manual hours: 8.0 + 4.0 + 2.0 + 1.0 = 15.0 hrs
        manual_hours = (
            Config.SEVERITY_HOURS["Critical"]
            + Config.SEVERITY_HOURS["High"]
            + Config.SEVERITY_HOURS["Medium"]
            + Config.SEVERITY_HOURS["Low"]
        )
        ai_hours = 4 * Config.AI_HOURS_PER_REPORT
        net_hours = manual_hours - ai_hours
        manual_cost = manual_hours * Config.HOURLY_RATE
        ai_cost = ai_hours * Config.HOURLY_RATE
        cost_savings_delta = net_hours * Config.HOURLY_RATE

        roi = analytics.calculate_roi_summary(df)
        assert roi["report_count"] == 4
        assert roi["manual_hours"] == round(manual_hours, 2)
        assert roi["ai_hours"] == round(ai_hours, 2)
        assert roi["net_hours_saved"] == round(net_hours, 2)
        assert roi["manual_cost"] == round(manual_cost, 2)
        assert roi["ai_cost"] == round(ai_cost, 2)
        assert roi["cost_savings_delta"] == round(cost_savings_delta, 2)
        assert roi["efficiency_gain"] > 90.0

    def test_calculate_roi_summary_empty(self):
        """Verify graceful return for empty DataFrame in ROI calculation."""
        df = pd.DataFrame()
        roi = analytics.calculate_roi_summary(df)
        assert roi["report_count"] == 0
        assert roi["net_hours_saved"] == 0.0
        assert roi["cost_savings_delta"] == 0.0
        assert roi["efficiency_gain"] == 0.0

    def test_get_metrics_reflects_scan_data(self):
        """Verify that reporting.get_metrics accurately reflects findings updated in scan_data."""
        from modules import reporting

        scan_df = pd.DataFrame(
            [
                {"Finding": "Vuln A", "Severity": "High", "Status": "Tested"},
                {"Finding": "Vuln B", "Severity": "Critical", "Status": "Exploited"},
                {"Finding": "Vuln C", "Severity": "Medium", "Status": "Blocked"},
                {"Finding": "Vuln D", "Severity": "Low", "Status": "Remediated"},
            ]
        )
        metrics = reporting.get_metrics(scan_df=scan_df)
        assert metrics.report_count >= 4
        statuses = set(metrics.history_df["status"].dropna().unique())
        assert {"Tested", "Exploited", "Blocked", "Remediated"}.issubset(statuses)
