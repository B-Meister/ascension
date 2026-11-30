"""Analytics module for centralized metric calculations within ASCENSION.

This module provides foundational functions to calculate expected manual hours
and efficiency metrics based on finding data and program configurations. It is
critical for generating ROI (Return on Investment) reports and evaluating the
time-saving impact of automated security analysis compared to manual workflows.

Designed with robust error handling to gracefully process missing or varying
schemas from different vulnerability scanners and data sources.
"""

from typing import Optional

import pandas as pd

from modules.config import Config
from modules.logger import get_logger

logger = get_logger("ascension.reporting.analytics")


def calculate_expected_manual_hours(
    df: pd.DataFrame, count: Optional[int] = None
) -> float:
    """Calculates the expected manual hours required based on severity distribution.

    This function determines the baseline effort required to process findings manually,
    which is essential for calculating ROI and efficiency metrics. It maps the severity
    of each finding in the DataFrame to the corresponding manual effort defined in the
    application configuration (Config.SEVERITY_HOURS).

    Args:
        df (pd.DataFrame): DataFrame containing finding data. Must have a 'Severity'
            or 'severity' column for accurate calculation. If missing, a fallback
            average will be applied.
        count (Optional[int]): Optional total count of findings. If not provided,
            it defaults to `len(df)`.

    Returns:
        float: Total expected manual hours representing the estimated baseline effort.
               Returns 0.0 if the DataFrame is empty.

    Raises:
        ValueError: If the provided df is not a valid pandas DataFrame.
    """
    if df.empty:
        # Fast exit if there are no findings to analyze
        return 0.0

    if count is None:
        count = len(df)

    expected_manual = 0.0

    # Handle both 'Severity' (schema standard) and 'severity' (database/lowercase)
    # This schema-agnostic approach provides robustness against differing data formats.
    severity_col = None
    if "Severity" in df.columns:
        severity_col = "Severity"
    elif "severity" in df.columns:
        severity_col = "severity"

    if severity_col:
        # Use value_counts() for highly optimized O(N) performance instead of iterating
        # over rows. This groups findings by severity level efficiently.
        counts = df[severity_col].value_counts()

        # Iterate over configured severities to calculate total projected hours.
        # Unknown severities in the DataFrame will be implicitly ignored here (treated as 0 impact),
        # which acts as a safe default in production environments.
        for sev, hours in Config.SEVERITY_HOURS.items():
            count_for_sev = counts.get(sev, 0)
            expected_manual += count_for_sev * hours
    else:
        # Fallback mechanism: use the average severity hours if no severity column exists.
        # This provides a reasonable estimation when input data is incomplete or
        # malformed.
        if Config.SEVERITY_HOURS:
            avg_severity_hours = sum(Config.SEVERITY_HOURS.values()) / len(
                Config.SEVERITY_HOURS
            )
        else:
            avg_severity_hours = (
                0.0  # Failsafe if Config.SEVERITY_HOURS dictionary is empty
            )

        expected_manual = count * avg_severity_hours

    return expected_manual


def calculate_efficiency(saved_hours: float, expected_manual_hours: float) -> float:
    """Calculates the operational efficiency percentage based on time saved.

    This metric represents the proportion of expected manual effort that was bypassed
    through automation. A value of 100% means the automated system took zero time
    compared to the manual baseline, achieving maximum efficiency.

    Args:
        saved_hours (float): Total hours saved by the automated analysis.
        expected_manual_hours (float): Total hours projected for manual processing.

    Returns:
        float: Efficiency percentage (0.0 to 100.0+). Returns 0.0 if
               expected_manual_hours is <= 0 to prevent ZeroDivisionError.

    Raises:
        TypeError: If the input parameters are not numeric.
    """
    # Prevent division by zero and handle edge cases where no manual hours were expected
    if expected_manual_hours <= 0:
        return 0.0

    # Calculate the percentage of expected time that was effectively saved
    return (saved_hours / expected_manual_hours) * 100.0


def calculate_ai_turnaround_hours(
    count: int, ai_hours_per_report: Optional[float] = None
) -> float:
    """Calculates total AI turnaround hours based on finding/report volume.

    Args:
        count (int): Volume of processed findings or reports.
        ai_hours_per_report (Optional[float]): Turnaround hours per report.
            Defaults to Config.AI_HOURS_PER_REPORT (~0.08 hrs / ~5 mins).

    Returns:
        float: Total estimated AI turnaround hours. Returns 0.0 if count <= 0.
    """
    if count <= 0:
        return 0.0
    rate = (
        ai_hours_per_report
        if ai_hours_per_report is not None
        else Config.AI_HOURS_PER_REPORT
    )
    return float(count * rate)


def calculate_net_hours_saved(
    manual_hours: float,
    count: int,
    ai_hours_per_report: Optional[float] = None,
) -> float:
    """Calculates net hours returned: manual hours baseline minus AI turnaround time.

    Formula:
        Net Hours Saved = Manual Hours Baseline - (Report Count * AI Turnaround Time)

    Args:
        manual_hours (float): Baseline manual effort hours (severity-weighted or default 4.0 hrs/report).
        count (int): Total findings/reports processed.
        ai_hours_per_report (Optional[float]): AI hours per report (default ~0.08 hrs).

    Returns:
        float: Net hours saved, non-negative.
    """
    if manual_hours <= 0 or count <= 0:
        return 0.0
    ai_hours = calculate_ai_turnaround_hours(count, ai_hours_per_report)
    return max(0.0, float(manual_hours - ai_hours))


def calculate_cost_savings_delta(
    net_hours_saved: float,
    hourly_rate: Optional[float] = None,
) -> float:
    """Calculates financial cost savings delta: net hours saved multiplied by hourly billing rate.

    Formula:
        Cost Savings Delta = Net Hours Saved * Standard Billing Rate ($200/hr)

    Args:
        net_hours_saved (float): Net hours returned from automated analysis.
        hourly_rate (Optional[float]): Hourly billing rate (default Config.HOURLY_RATE = $200.0).

    Returns:
        float: Dollar cost savings delta, non-negative.
    """
    if net_hours_saved <= 0:
        return 0.0
    rate = hourly_rate if hourly_rate is not None else Config.HOURLY_RATE
    return max(0.0, float(net_hours_saved * rate))


def calculate_roi_summary(
    df: pd.DataFrame,
    count: Optional[int] = None,
    hourly_rate: Optional[float] = None,
    manual_hours_baseline: Optional[float] = None,
    ai_hours_per_report: Optional[float] = None,
) -> dict:
    """Calculates comprehensive executive ROI metrics for engagement findings.

    Separates measured metrics from projections and assumptions:
    1. Baseline manual hours: configurable assumption based on severity or Config.MANUAL_HOURS_PER_REPORT.
    2. AI turnaround time: measured runtime if recorded in df ('ai_duration_seconds'),
       otherwise clearly labeled as an assumption (~0.08 hrs/report).
    3. Net hours saved: manual hours minus AI turnaround time for successfully completed work.
    4. Cost savings delta: net hours saved multiplied by configured billing rate ($200/hr).
    5. Failed reports are strictly excluded from financial savings.

    Args:
        df (pd.DataFrame): DataFrame containing finding records.
        count (Optional[int]): Volume of findings (defaults to len(df)).
        hourly_rate (Optional[float]): Standard billing rate (defaults to Config.HOURLY_RATE = $200.0).
        manual_hours_baseline (Optional[float]): Explicit manual baseline override.
        ai_hours_per_report (Optional[float]): AI time per report override.

    Returns:
        dict: A dictionary of calculated ROI metrics with basis and classification metadata.
    """
    actual_count = len(df) if count is None else count
    rate = hourly_rate if hourly_rate is not None else Config.HOURLY_RATE
    ai_unit = (
        ai_hours_per_report
        if ai_hours_per_report is not None
        else Config.AI_HOURS_PER_REPORT
    )

    if actual_count <= 0 or df.empty:
        return {
            "report_count": 0,
            "manual_hours": 0.0,
            "ai_hours": 0.0,
            "net_hours_saved": 0.0,
            "hourly_rate": rate,
            "manual_cost": 0.0,
            "ai_cost": 0.0,
            "cost_savings_delta": 0.0,
            "efficiency_gain": 0.0,
            "has_measured_ai": False,
            "ai_runtime_basis": "unavailable",
            "manual_baseline_basis": "configured",
            "realized_count": 0,
            "failed_count": 0,
            "metric_types": {
                "report_count": "measured",
                "manual_hours": "configured",
                "ai_hours": "unavailable",
                "net_hours_saved": "derived",
                "hourly_rate": "configured",
                "manual_cost": "derived",
                "ai_cost": "derived",
                "cost_savings_delta": "derived",
                "efficiency_gain": "derived",
            },
        }

    # Filter out failed reports from savings calculations
    if "generation_status" in df.columns:
        valid_df = df[df["generation_status"] != "failed"]
        failed_count = int((df["generation_status"] == "failed").sum())
    else:
        valid_df = df
        failed_count = 0

    valid_count = len(valid_df)

    # Determine manual baseline hours (severity-weighted if available, else fallback)
    if manual_hours_baseline is not None:
        manual_hours = float(manual_hours_baseline)
        manual_baseline_basis = "configured"
    else:
        manual_hours = calculate_expected_manual_hours(valid_df, valid_count)
        if manual_hours <= 0:
            manual_hours = float(valid_count * Config.MANUAL_HOURS_PER_REPORT)
        manual_baseline_basis = "configured"

    # AI Turnaround Duration: check for measured execution runtime
    has_measured_ai = False
    if "ai_duration_seconds" in valid_df.columns:
        measured_mask = valid_df["ai_duration_seconds"] > 0
        if measured_mask.any():
            has_measured_ai = True
            total_measured_secs = float(valid_df.loc[measured_mask, "ai_duration_seconds"].sum())
            unmeasured_count = int((~measured_mask).sum())
            ai_hours = float(total_measured_secs / 3600.0) + calculate_ai_turnaround_hours(unmeasured_count, ai_unit)
            ai_runtime_basis = "measured" if unmeasured_count == 0 else "hybrid_measured_and_assumed"
        else:
            ai_hours = calculate_ai_turnaround_hours(valid_count, ai_unit)
            ai_runtime_basis = "configured"
    else:
        ai_hours = calculate_ai_turnaround_hours(valid_count, ai_unit)
        ai_runtime_basis = "configured"

    net_hours_saved = max(0.0, float(manual_hours - ai_hours)) if valid_count > 0 else 0.0
    manual_cost = manual_hours * rate
    ai_cost = ai_hours * rate
    cost_savings_delta = calculate_cost_savings_delta(net_hours_saved, rate)
    efficiency_gain = calculate_efficiency(net_hours_saved, manual_hours)

    return {
        "report_count": actual_count,
        "valid_count": valid_count,
        "failed_count": failed_count,
        "manual_hours": round(manual_hours, 2),
        "ai_hours": round(ai_hours, 2),
        "net_hours_saved": round(net_hours_saved, 2),
        "hourly_rate": rate,
        "manual_cost": round(manual_cost, 2),
        "ai_cost": round(ai_cost, 2),
        "cost_savings_delta": round(cost_savings_delta, 2),
        "efficiency_gain": round(efficiency_gain, 1),
        "has_measured_ai": has_measured_ai,
        "ai_runtime_basis": ai_runtime_basis,
        "manual_baseline_basis": manual_baseline_basis,
        "metric_types": {
            "report_count": "measured",
            "manual_hours": "configured",
            "ai_hours": "measured" if has_measured_ai else "configured",
            "net_hours_saved": "derived",
            "hourly_rate": "configured",
            "manual_cost": "derived",
            "ai_cost": "derived",
            "cost_savings_delta": "derived",
            "efficiency_gain": "derived",
        },
    }
