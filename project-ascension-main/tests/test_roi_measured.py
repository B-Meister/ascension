"""ROI Accounting and Executive Metrics Tests for Project ASCENSION.

Validates:
- Storing measured AI start/end duration for successful report generations.
- Savings are calculated only for successfully generated/reviewed work.
- Failed reports contribute 0 savings and are excluded from financial totals.
- A fixed 0.08 hours is NOT used when unmeasured; unmeasured durations are labeled as assumptions.
- Duplicate findings across different hosts are counted as distinct records.
- Executive metrics classify their basis as measured, configured, derived, projected, or unavailable.
"""

import os
import tempfile
import pandas as pd
import pytest

from modules.config import Config
from modules.reporting.analytics import calculate_roi_summary
from modules.reporting.database import (
    get_db_connection,
    get_metrics,
    init_db,
    save_report,
)


@pytest.fixture
def temp_roi_db():
    """Provides an isolated database for ROI testing."""
    fd, path = tempfile.mkstemp(suffix="_roi_test.db")
    os.close(fd)
    init_db(path)
    yield path
    if os.path.exists(path):
        try:
            os.remove(path)
        except Exception:
            pass


def test_measured_ai_duration_storage(temp_roi_db):
    """Verify storing measured AI start/end duration and exact measured runtime."""
    # Save a report with measured AI duration (e.g. 15.5 seconds)
    success = save_report(
        program="AlphaProg",
        contract="CTR-101",
        finding="SQL Injection",
        severity="High",
        content="Report body",
        host="10.0.0.1",
        ai_duration_seconds=15.5,
        ai_start_time="2026-10-15T02:00:00Z",
        ai_end_time="2026-10-15T02:00:15.5Z",
        generation_status="success",
        db_path=temp_roi_db,
    )
    assert success is True

    conn = get_db_connection(temp_roi_db)
    try:
        c = conn.cursor()
        c.execute(
            "SELECT ai_duration_seconds, ai_start_time, ai_end_time, saved_hours, cost_saved "
            "FROM reports WHERE finding='SQL Injection'"
        )
        row = c.fetchone()
        assert row is not None
        measured_secs, start_t, end_t, saved_h, cost = row
        assert measured_secs == 15.5
        assert start_t == "2026-10-15T02:00:00Z"
        assert end_t == "2026-10-15T02:00:15.5Z"

        # High manual hours = 4.0; measured AI = 15.5s = 0.0043 hrs
        expected_ai_hrs = 15.5 / 3600.0
        expected_saved_h = 4.0 - expected_ai_hrs
        assert abs(saved_h - expected_saved_h) < 0.001
        assert abs(cost - (expected_saved_h * Config.HOURLY_RATE)) < 0.01
    finally:
        conn.close()


def test_failed_reports_contribute_zero_savings(temp_roi_db):
    """Verify that failed/error reports contribute 0 saved hours and 0 cost saved."""
    save_report(
        program="AlphaProg",
        contract="CTR-101",
        finding="Remote Code Execution",
        severity="Critical",
        content="Error: generation timed out",
        host="10.0.0.2",
        generation_status="failed",
        db_path=temp_roi_db,
    )

    conn = get_db_connection(temp_roi_db)
    try:
        c = conn.cursor()
        c.execute("SELECT saved_hours, cost_saved FROM reports WHERE finding='Remote Code Execution'")
        row = c.fetchone()
        assert row is not None
        assert row[0] == 0.0, "Failed report must have 0 saved hours"
        assert row[1] == 0.0, "Failed report must have $0 cost saved"
    finally:
        conn.close()

    metrics = get_metrics(program_name="AlphaProg", db_path=temp_roi_db)
    # Total saved must be $0 because the only report failed
    assert metrics.total_saved == 0.0


def test_unmeasured_duration_does_not_use_fixed_008_as_measured(temp_roi_db):
    """Verify that when no measured runtime is recorded, fixed 0.08 is not treated as measured runtime."""
    # Saving report without ai_duration_seconds
    save_report(
        program="BetaProg",
        contract="CTR-202",
        finding="Weak Password Policy",
        severity="Medium",
        content="Report content",
        host="10.0.0.5",
        generation_status="success",
        db_path=temp_roi_db,
    )

    conn = get_db_connection(temp_roi_db)
    try:
        c = conn.cursor()
        c.execute("SELECT saved_hours, ai_duration_seconds FROM reports WHERE finding='Weak Password Policy'")
        row = c.fetchone()
        assert row is not None
        saved_h, ai_secs = row
        assert ai_secs == 0.0
        # When unmeasured, saved_hours equals the full configured manual baseline (2.0 hrs for Medium)
        # without silently subtracting 0.08 as if it were measured
        expected_medium = Config.SEVERITY_HOURS["Medium"]
        assert saved_h == expected_medium
    finally:
        conn.close()


def test_duplicate_findings_across_different_hosts_counted_correctly(temp_roi_db):
    """Verify that identical findings occurring on different hosts are counted as distinct records."""
    scan_df = pd.DataFrame(
        [
            {
                "Host": "192.168.1.10",
                "Port": "445/tcp",
                "Service": "smb",
                "Finding": "MS17-010 EternalBlue",
                "Severity": "Critical",
                "Status": "Remediated",
            },
            {
                "Host": "192.168.1.20",
                "Port": "445/tcp",
                "Service": "smb",
                "Finding": "MS17-010 EternalBlue",
                "Severity": "Critical",
                "Status": "Remediated",
            },
            {
                "Host": "192.168.1.30",
                "Port": "445/tcp",
                "Service": "smb",
                "Finding": "MS17-010 EternalBlue",
                "Severity": "Critical",
                "Status": "Tested",  # Still unmitigated
            },
        ]
    )

    metrics = get_metrics(program_name="TestNetwork", scan_df=scan_df, db_path=temp_roi_db)

    # All 3 host instances must be preserved as distinct records
    assert metrics.report_count == 3
    df = metrics.history_df
    assert len(df) == 3
    unique_hosts = set(df["host"].unique())
    assert unique_hosts == {"192.168.1.10", "192.168.1.20", "192.168.1.30"}


def test_roi_summary_metric_classifications():
    """Verify that every executive metric specifies its classification:
    measured, configured, derived, projected, or unavailable.
    """
    df = pd.DataFrame(
        [
            {
                "finding": "CVE-2024-0001",
                "severity": "High",
                "ai_duration_seconds": 12.0,
                "generation_status": "success",
            },
            {
                "finding": "CVE-2024-0002",
                "severity": "Medium",
                "ai_duration_seconds": 8.0,
                "generation_status": "success",
            },
            {
                "finding": "CVE-2024-0003",
                "severity": "Critical",
                "ai_duration_seconds": 0.0,
                "generation_status": "failed",
            },
        ]
    )

    summary = calculate_roi_summary(df)

    assert "metric_types" in summary
    m_types = summary["metric_types"]

    assert m_types["report_count"] == "measured"
    assert m_types["manual_hours"] == "configured"
    assert m_types["ai_hours"] == "measured"
    assert m_types["net_hours_saved"] == "derived"
    assert m_types["cost_savings_delta"] == "derived"
    assert m_types["efficiency_gain"] == "derived"
    assert m_types["hourly_rate"] == "configured"

    # Failed count tracked and excluded from valid calculations
    assert summary["failed_count"] == 1
    assert summary["valid_count"] == 2
    assert summary["has_measured_ai"] is True
