"""Dashboard generation and reporting logic module for Project ASCENSION.

Provides the core functionality and utilities for synthesizing complex security
assessment data into actionable, high-fidelity HTML dashboards. It includes
specialized generation engines for various stakeholder perspectives:
- Director Dashboard: High-level ROI, efficiency, and schedule metrics.
- Pentest Cycle Dashboard: Deep-dive vulnerability tracking and attack path visualization.
- War Room Dashboard: Real-time threat data and critical operational impact.

Designed for maintainability, this module features robust error handling,
seamless Jinja2 templating integration, and scalable data aggregation techniques.
"""

import html as html_escape
import os
import re
import sqlite3
import traceback
from typing import Optional

from jinja2 import Environment, FileSystemLoader, TemplateNotFound
import pandas as pd

from modules.config import Config
from modules.logger import get_logger
from modules.reporting.database import get_metrics
from modules.compliance import ComplianceEngine

logger = get_logger("ascension.reporting.dashboard")

# --- MITRE ATT&CK TACTIC-TECHNIQUE MAPPING ---
# Moved to Config.MITRE_TACTIC_MAP


# --- DASHBOARD GENERATION ENGINE ---
def generate_director_dashboard(
    program_name: str = Config.DEFAULT_PROGRAM_NAME,
    contract_id: Optional[str] = None,
    scan_df: Optional[pd.DataFrame] = None,
):
    """Generates the Director Dashboard HTML.

    Calculates core, ROI, time, cost, schedule, and quarterly metrics from
    the database history and active scan findings, and renders the 'director-dashboard.html'
    template. The output is saved to the configured data directory. This dashboard is
    intended for high-level executive review.

    Args:
        program_name (str, optional): Name of the security program to display.
            Defaults to Config.DEFAULT_PROGRAM_NAME.
        contract_id (str, optional): Contract identifier for scoping metrics.
        scan_df (pd.DataFrame, optional): Active scan findings DataFrame for metric grounding.

    Returns:
        str | bool: The rendered HTML string if successful, or False/error string
            if an error occurs (e.g., database connection failure, template missing).

    Raises:
        Exception: Captures and logs any unexpected errors during generation.
    """
    try:
        # get_metrics() returns DirectorMetrics(total_saved, count, history_df)
        # Fetch high-level historical data and active scan findings consistently
        director_metrics = get_metrics(
            program_name=program_name,
            contract_id=contract_id,
            scan_df=scan_df,
        )
        df = director_metrics.history_df  # Extract the actual DataFrame for aggregation

        # 1. Calculate Core Metrics
        metrics = _calculate_core_metrics(df)

        # 2. Calculate ROI Metrics
        roi_metrics = _calculate_roi_metrics(
            df, metrics["total_tests"], metrics["total_contracts"]
        )

        # 3. Calculate Time Savings Analysis
        time_savings_analysis = _calculate_time_savings_analysis(df)

        # 4. Calculate Cost Savings Analysis
        cost_savings_analysis = _calculate_cost_savings_analysis(df)

        # 5. Calculate Schedule Improvements
        schedule_improvements = _calculate_schedule_improvements()

        # 6. Calculate Reporting Breakdown
        reporting_breakdown = _calculate_reporting_breakdown()

        # 7. Calculate Quarterly Trends
        quarterly_data = _calculate_quarterly_data(df)

        # 8. Prepare Chart Data
        chart_data = _prepare_chart_data(quarterly_data)

        # 9. Render Template
        templates_dir = Config.TEMPLATES_DIR
        if not os.path.exists(templates_dir):
            logger.error(f"Error: Templates directory not found at {templates_dir}")
            return False

        env = Environment(loader=FileSystemLoader(templates_dir), autoescape=True)
        try:
            template = env.get_template("director-dashboard.html")
        except TemplateNotFound:
            logger.error("Error: director-dashboard.html template not found")
            return False

        effective_contract = contract_id or (
            df["contract_id"].iloc[0]
            if not df.empty and "contract_id" in df.columns
            else Config.DEFAULT_CONTRACT_ID
        )

        output = template.render(
            program_name=program_name,
            contract_id=effective_contract,
            total_findings=metrics["total_tests"],
            tracking_period=metrics["tracking_period"],
            hourly_rate=Config.HOURLY_RATE,
            efficiency_gain=metrics["efficiency_gain"],
            time_saved_per_test=roi_metrics["time_saved_per_test"],
            time_saved_per_contract=roi_metrics["time_saved_per_contract"],
            cost_saved_per_test=roi_metrics["cost_saved_per_test"],
            cost_saved_per_contract=roi_metrics["cost_saved_per_contract"],
            schedule_improvement=roi_metrics["schedule_improvement"],
            days_faster_per_test=roi_metrics["days_faster_per_test"],
            days_faster_per_contract=roi_metrics["days_faster_per_contract"],
            baseline_report_hours=f"{Config.MANUAL_HOURS_PER_REPORT}",
            current_report_hours=f"{Config.AI_HOURS_PER_REPORT}",
            report_time_reduction_pct=f"{metrics['report_time_reduction_pct']:.0f}",
            time_savings_analysis=time_savings_analysis,
            cost_savings_analysis=cost_savings_analysis,
            schedule_improvements=schedule_improvements,
            reporting_breakdown=reporting_breakdown,
            efficiency_tools=_get_efficiency_tools(),
            annual_savings=roi_metrics["annual_savings"],
            annual_hours_saved=roi_metrics["annual_hours_saved"],
            annual_days_faster=roi_metrics["annual_days_faster"],
            quarterly_data=quarterly_data,
            annual_savings_short=roi_metrics["annual_savings_short"],
            efficiency_trend_data=chart_data["efficiency_trend"],
            savings_trend_data=chart_data["savings_trend"],
            chart_y_max=chart_data["y_max"],
            chart_y1_max=chart_data["y1_max"],
        )

        # 7. Save Output to Config data directory
        output_path = os.path.join(Config.DATA_DIR, "director-dashboard.html")
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(output)

        return output
    except sqlite3.Error as e:
        logger.error(f"Database error in director dashboard: {e}")
        return f"<h1>Dashboard Error</h1><p>Database connection failed. Please check the logs.</p><pre>{html_escape.escape(str(e))}</pre>"
    except OSError as e:
        logger.error(f"File I/O error in director dashboard: {e}")
        return f"<h1>Dashboard Error</h1><p>File system error. Please check permissions.</p><pre>{html_escape.escape(str(e))}</pre>"
    except Exception as e:
        logger.error(f"Unexpected error generating director dashboard: {e}")
        logger.error(traceback.format_exc())
        return f"<h1>Error generating dashboard</h1><pre>{html_escape.escape(str(e))}</pre>"


def _calculate_core_metrics(df):
    """Calculates basic efficiency and tracking metrics from the dataframe.

    Efficiency calculations explained:
    - efficiency_gain: Compares actual saved_hours to expected manual baseline hours
      based on the SEVERITY distribution of processed findings. This ensures we're
      comparing apples to apples (severity-weighted expected hours vs actual saved).
    - report_time_reduction_pct: Fixed efficiency of AI report generation (98%)

    Args:
        df (pd.DataFrame): The DataFrame containing reporting metrics history.

    Returns:
        dict: A dictionary containing the calculated core metrics:
            - total_tests (int)
            - total_contracts (int)
            - tracking_period (str)
            - efficiency_gain (int)
            - report_time_reduction_pct (float)
            - total_saved_hours (float)
            - expected_manual_hours (float)

    Raises:
        KeyError: If required expected columns are completely missing and unhandled.
    """
    metrics = {
        "total_tests": 0,
        "total_contracts": 1,
        "tracking_period": "No Data",
        "efficiency_gain": 0,
        "report_time_reduction_pct": 0,
        "total_saved_hours": 0,
        "expected_manual_hours": 0,
    }

    if not df.empty:
        # Calculate basic counts based on the number of records
        metrics["total_tests"] = len(df)
        metrics["total_contracts"] = (
            df["contract_id"].nunique() if "contract_id" in df.columns else 1
        )

        if "date" in df.columns:
            try:
                min_date = pd.to_datetime(df["date"], errors="coerce").min()
                max_date = pd.to_datetime(df["date"], errors="coerce").max()
                if pd.notna(min_date) and pd.notna(max_date):
                    metrics["tracking_period"] = (
                        f"{min_date.strftime('%b %Y')} - {max_date.strftime('%b %Y')}"
                    )
            except Exception:
                metrics["tracking_period"] = "Date Error"

        # Calculate actual saved hours from database
        total_saved = df["saved_hours"].sum() if "saved_hours" in df.columns else 0
        metrics["total_saved_hours"] = total_saved

        # Calculate expected manual baseline based on severity distribution
        # This ensures efficiency compares like-for-like (what we saved vs what we
        # would have spent)
        from modules.reporting import analytics

        expected_manual = analytics.calculate_expected_manual_hours(
            df, metrics["total_tests"]
        )
        metrics["expected_manual_hours"] = expected_manual

        # Efficiency Gain: actual saved hours as percentage of expected manual baseline
        # This shows "we saved X% of the time we would have spent manually"
        metrics["efficiency_gain"] = int(
            analytics.calculate_efficiency(total_saved, expected_manual)
        )

    # Report Generation Time Reduction (fixed - AI vs manual report writing)
    # This is separate from overall efficiency - it's specifically about
    # report generation
    baseline = Config.MANUAL_HOURS_PER_REPORT
    current = Config.AI_HOURS_PER_REPORT
    metrics["report_time_reduction_pct"] = ((baseline - current) / baseline) * 100

    return metrics


def _calculate_roi_metrics(df, total_tests, total_contracts):
    """Calculates ROI and schedule improvement metrics.

    Args:
        df (pd.DataFrame): DataFrame containing history data with 'saved_hours' and 'cost_saved'.
        total_tests (int): The total number of tests conducted.
        total_contracts (int): The total number of contracts.

    Returns:
        dict: A dictionary containing various ROI and schedule metrics (e.g.,
            time/cost saved per test/contract, projected annual savings).

    Raises:
        ValueError: If numeric conversions fail or total_tests is invalid.
    """
    roi = {
        "time_saved_per_test": 0,
        "time_saved_per_contract": 0,
        "cost_saved_per_test": 0,
        "cost_saved_per_contract": 0,
        "schedule_improvement": 0,
        "days_faster_per_test": 0,
        "days_faster_per_contract": 0,
        "annual_savings": "0",
        "annual_hours_saved": "0",
        "annual_days_faster": "0",
        "annual_savings_short": "0",
    }

    if df.empty:
        return roi

    total_saved_hours = df["saved_hours"].sum()
    total_cost_saved = df["cost_saved"].sum()

    roi["time_saved_per_test"] = (
        int(total_saved_hours / total_tests) if total_tests else 0
    )
    roi["time_saved_per_contract"] = (
        int(total_saved_hours / total_contracts) if total_contracts else 0
    )
    roi["cost_saved_per_test"] = (
        f"{int(total_cost_saved / total_tests):,}" if total_tests else "0"
    )
    roi["cost_saved_per_contract"] = (
        f"{int(total_cost_saved / total_contracts):,}" if total_contracts else "0"
    )

    # Schedule Improvement
    manual_days = (total_tests * Config.MANUAL_HOURS_PER_REPORT) / Config.WORKDAY_HOURS
    saved_days = total_saved_hours / Config.WORKDAY_HOURS
    if manual_days > 0:
        roi["schedule_improvement"] = int((saved_days / manual_days) * 100)

    roi["days_faster_per_test"] = (
        round(saved_days / total_tests, 1) if total_tests else 0
    )
    roi["days_faster_per_contract"] = (
        round(saved_days / total_contracts, 1) if total_contracts else 0
    )

    # Annual Projections
    annual_tests = Config.ANNUAL_TESTS_ESTIMATE
    avg_cost_saved = total_cost_saved / total_tests if total_tests else 0
    avg_hours_saved = total_saved_hours / total_tests if total_tests else 0

    projected_savings = annual_tests * avg_cost_saved
    projected_hours = annual_tests * avg_hours_saved
    projected_days = projected_hours / Config.WORKDAY_HOURS

    roi["annual_savings"] = f"{int(projected_savings):,}"
    roi["annual_hours_saved"] = f"{int(projected_hours):,}"
    roi["annual_days_faster"] = f"{int(projected_days)}"
    roi["annual_savings_short"] = f"{int(projected_savings / 1000)}K"

    return roi


def _calculate_time_savings_analysis(df):
    """Calculates time savings breakdown matching template expectations.

    Args:
        df (pd.DataFrame): DataFrame containing the report data (currently unused
            directly in this function as baselines are from Config, but kept for signature consistency).

    Returns:
        list[dict]: A list of dictionaries representing the time savings analysis,
            each containing: metric, baseline, current, delta, pct_change, is_total.

    Raises:
        Exception: If configuration values are not properly loaded or missing.
    """
    analysis = []

    # Per-test metrics (using Config baselines)
    baseline_report = Config.BASELINE_REPORT_WRITING
    baseline_remediation = Config.BASELINE_REMEDIATION_DEV
    baseline_compliance = Config.BASELINE_COMPLIANCE_MAPPING
    baseline_review = Config.BASELINE_REVIEW_QA

    current_report = Config.CURRENT_REPORT_WRITING
    current_remediation = Config.CURRENT_REMEDIATION_DEV
    current_compliance = Config.CURRENT_COMPLIANCE_MAPPING
    current_review = Config.CURRENT_REVIEW_QA

    tests_per_contract = Config.TESTS_PER_CONTRACT

    # Report Writing
    delta_report = baseline_report - current_report
    pct_report = (delta_report / baseline_report) * 100 if baseline_report > 0 else 0
    analysis.append(
        {
            "metric": "Report Writing (per test)*",
            "baseline": f"{int(baseline_report)} hrs",
            "current": f"{int(current_report)} hrs",
            "delta": f"-{int(delta_report)} hrs",
            "pct_change": f"{pct_report:.1f}%",
            "is_total": False,
        }
    )

    # Remediation Dev
    delta_remediation = baseline_remediation - current_remediation
    pct_remediation = (
        (delta_remediation / baseline_remediation) * 100
        if baseline_remediation > 0
        else 0
    )
    analysis.append(
        {
            "metric": "Remediation Dev (per test)*",
            "baseline": f"{int(baseline_remediation)} hrs",
            "current": f"{int(current_remediation)} hrs",
            "delta": f"-{int(delta_remediation)} hrs",
            "pct_change": f"{pct_remediation:.1f}%",
            "is_total": False,
        }
    )

    # Compliance Mapping
    delta_compliance = baseline_compliance - current_compliance
    pct_compliance = (
        (delta_compliance / baseline_compliance) * 100 if baseline_compliance > 0 else 0
    )
    analysis.append(
        {
            "metric": "Compliance Mapping (per test)*",
            "baseline": f"{int(baseline_compliance)} hrs",
            "current": f"{int(current_compliance)} hrs",
            "delta": f"-{int(delta_compliance)} hrs",
            "pct_change": f"{pct_compliance:.1f}%",
            "is_total": False,
        }
    )

    # Review & QA
    delta_review = baseline_review - current_review
    pct_review = (delta_review / baseline_review) * 100 if baseline_review > 0 else 0
    analysis.append(
        {
            "metric": "Review & QA (per test)*",
            "baseline": f"{int(baseline_review)} hrs",
            "current": f"{int(current_review)} hrs",
            "delta": f"-{int(delta_review)} hrs",
            "pct_change": f"{pct_review:.1f}%",
            "is_total": False,
        }
    )

    # Total Per Test
    total_baseline = (
        baseline_report + baseline_remediation + baseline_compliance + baseline_review
    )
    total_current = (
        current_report + current_remediation + current_compliance + current_review
    )
    total_delta = total_baseline - total_current
    total_pct = (total_delta / total_baseline) * 100 if total_baseline > 0 else 0
    analysis.append(
        {
            "metric": "TOTAL PER TEST*",
            "baseline": f"{int(total_baseline)} hrs",
            "current": f"{int(total_current)} hrs",
            "delta": f"-{int(total_delta)} hrs",
            "pct_change": f"{total_pct:.1f}%",
            "is_total": True,
        }
    )

    # Total Per Contract
    contract_baseline = total_baseline * tests_per_contract
    contract_current = total_current * tests_per_contract
    contract_delta = contract_baseline - contract_current
    contract_pct = (
        (contract_delta / contract_baseline) * 100 if contract_baseline > 0 else 0
    )
    analysis.append(
        {
            "metric": f"TOTAL PER CONTRACT (avg {tests_per_contract} tests)*",
            "baseline": f"{int(contract_baseline)} hrs",
            "current": f"{int(contract_current)} hrs",
            "delta": f"-{int(contract_delta)} hrs",
            "pct_change": f"{contract_pct:.1f}%",
            "is_total": True,
        }
    )

    return analysis


def _calculate_cost_savings_analysis(df):
    """Calculates cost savings breakdown for Director Dashboard.

    Args:
        df (pd.DataFrame): DataFrame containing the report data (unused directly
            but kept for signature consistency).

    Returns:
        list[dict]: A list of dictionaries detailing the cost savings. Each dict
            contains: category, per_test, per_contract, annual, is_total.

    Raises:
        Exception: If configuration values for cost savings are invalid.
    """
    analysis = []
    hourly_rate = Config.HOURLY_RATE
    tests_per_contract = Config.TESTS_PER_CONTRACT
    annual_tests = Config.ANNUAL_TESTS_ESTIMATE

    # Report Writing savings
    report_hours_saved = Config.BASELINE_REPORT_WRITING - Config.CURRENT_REPORT_WRITING
    report_per_test = int(report_hours_saved * hourly_rate)
    report_per_contract = report_per_test * tests_per_contract
    report_annual = report_per_test * annual_tests
    analysis.append(
        {
            "category": "Report Writing*",
            "per_test": f"{report_per_test:,}",
            "per_contract": f"{report_per_contract:,}",
            "annual": f"{report_annual:,}",
            "is_total": False,
        }
    )

    # Remediation Development savings
    remediation_hours_saved = (
        Config.BASELINE_REMEDIATION_DEV - Config.CURRENT_REMEDIATION_DEV
    )
    remediation_per_test = int(remediation_hours_saved * hourly_rate)
    remediation_per_contract = remediation_per_test * tests_per_contract
    remediation_annual = remediation_per_test * annual_tests
    analysis.append(
        {
            "category": "Remediation Development*",
            "per_test": f"{remediation_per_test:,}",
            "per_contract": f"{remediation_per_contract:,}",
            "annual": f"{remediation_annual:,}",
            "is_total": False,
        }
    )

    # Compliance Mapping savings
    compliance_hours_saved = (
        Config.BASELINE_COMPLIANCE_MAPPING - Config.CURRENT_COMPLIANCE_MAPPING
    )
    compliance_per_test = int(compliance_hours_saved * hourly_rate)
    compliance_per_contract = compliance_per_test * tests_per_contract
    compliance_annual = compliance_per_test * annual_tests
    analysis.append(
        {
            "category": "Compliance Mapping*",
            "per_test": f"{compliance_per_test:,}",
            "per_contract": f"{compliance_per_contract:,}",
            "annual": f"{compliance_annual:,}",
            "is_total": False,
        }
    )

    # Review & QA savings
    review_hours_saved = Config.BASELINE_REVIEW_QA - Config.CURRENT_REVIEW_QA
    review_per_test = int(review_hours_saved * hourly_rate)
    review_per_contract = review_per_test * tests_per_contract
    review_annual = review_per_test * annual_tests
    analysis.append(
        {
            "category": "Review & QA*",
            "per_test": f"{review_per_test:,}",
            "per_contract": f"{review_per_contract:,}",
            "annual": f"{review_annual:,}",
            "is_total": False,
        }
    )

    # Total
    total_per_test = (
        report_per_test + remediation_per_test + compliance_per_test + review_per_test
    )
    total_per_contract = total_per_test * tests_per_contract
    total_annual = total_per_test * annual_tests
    analysis.append(
        {
            "category": "TOTAL SAVINGS*",
            "per_test": f"{total_per_test:,}",
            "per_contract": f"{total_per_contract:,}",
            "annual": f"{total_annual:,}",
            "is_total": True,
        }
    )

    return analysis


def _calculate_schedule_improvements():
    """Calculates schedule improvements for Director Dashboard.

    Returns:
        list[dict]: A list of dictionaries with schedule improvement data.
            Keys include: deliverable, baseline, current, delta, is_total.

    Raises:
        Exception: If configuration values for schedule improvements are invalid.
    """
    improvements = []

    # Draft Report
    draft_delta = Config.SCHEDULE_CURRENT_DRAFT - Config.SCHEDULE_BASELINE_DRAFT
    improvements.append(
        {
            "deliverable": "Draft Report*",
            "baseline": f"{Config.SCHEDULE_BASELINE_DRAFT} days",
            "current": f"{Config.SCHEDULE_CURRENT_DRAFT} days",
            "delta": f"{draft_delta}d",
            "is_total": False,
        }
    )

    # Final Report
    final_delta = Config.SCHEDULE_CURRENT_FINAL - Config.SCHEDULE_BASELINE_FINAL
    improvements.append(
        {
            "deliverable": "Final Report*",
            "baseline": f"{Config.SCHEDULE_BASELINE_FINAL} days",
            "current": f"{Config.SCHEDULE_CURRENT_FINAL} days",
            "delta": f"{final_delta}d",
            "is_total": False,
        }
    )

    # Remediation Guide
    remediation_delta = (
        Config.SCHEDULE_CURRENT_REMEDIATION - Config.SCHEDULE_BASELINE_REMEDIATION
    )
    improvements.append(
        {
            "deliverable": "Remediation Guide*",
            "baseline": f"{Config.SCHEDULE_BASELINE_REMEDIATION} days",
            "current": f"{Config.SCHEDULE_CURRENT_REMEDIATION} days",
            "delta": f"{remediation_delta}d",
            "is_total": False,
        }
    )

    # Contract Close
    close_delta = Config.SCHEDULE_CURRENT_CLOSE - Config.SCHEDULE_BASELINE_CLOSE
    improvements.append(
        {
            "deliverable": "Contract Close*",
            "baseline": f"{Config.SCHEDULE_BASELINE_CLOSE} days",
            "current": f"{Config.SCHEDULE_CURRENT_CLOSE} days",
            "delta": f"{close_delta}d",
            "is_total": False,
        }
    )

    # Average Compression
    total_baseline = (
        Config.SCHEDULE_BASELINE_DRAFT
        + Config.SCHEDULE_BASELINE_FINAL
        + Config.SCHEDULE_BASELINE_REMEDIATION
        + Config.SCHEDULE_BASELINE_CLOSE
    )
    total_current = (
        Config.SCHEDULE_CURRENT_DRAFT
        + Config.SCHEDULE_CURRENT_FINAL
        + Config.SCHEDULE_CURRENT_REMEDIATION
        + Config.SCHEDULE_CURRENT_CLOSE
    )
    compression_pct = (
        ((total_baseline - total_current) / total_baseline) * 100
        if total_baseline > 0
        else 0
    )

    improvements.append(
        {
            "deliverable": "Avg Compression*",
            "baseline": "",
            "current": "",
            "delta": f"{compression_pct:.1f}%",
            "is_total": True,
        }
    )

    return improvements


def _calculate_reporting_breakdown():
    """Calculates reporting time breakdown for Director Dashboard.

    Returns:
        list[dict]: A list of dictionaries containing time breakdown components.
            Keys include: component, before, after, pct_saved, is_total.

    Raises:
        Exception: If configuration values for reporting breakdown are invalid.
    """
    breakdown = []
    total_before = 0
    total_after = 0

    for component, times in Config.REPORT_BREAKDOWN.items():
        before = times["before"]
        after = times["after"]
        saved = before - after
        pct_saved = (saved / before) * 100 if before > 0 else 0

        breakdown.append(
            {
                "component": f"{component}*",
                "before": f"{before}h",
                "after": f"{after}h",
                "pct_saved": f"{pct_saved:.0f}%",
                "is_total": False,
            }
        )

        total_before += before
        total_after += after

    # Total row
    total_saved = total_before - total_after
    total_pct = (total_saved / total_before) * 100 if total_before > 0 else 0
    breakdown.append(
        {
            "component": "TOTAL*",
            "before": f"{total_before}h",
            "after": f"{total_after}h",
            "pct_saved": f"{total_pct:.1f}%",
            "is_total": True,
        }
    )

    return breakdown


def _prepare_chart_data(quarterly_data):
    """Prepares data for the trend chart.

    Args:
        quarterly_data (list[dict]): A list of quarterly metric dictionaries.

    Returns:
        dict: A dictionary containing chart trend data, with keys:
            'efficiency_trend', 'savings_trend', 'y_max', 'y1_max'.

    Raises:
        ValueError: If data cannot be processed correctly into float points.
    """
    data = {"efficiency_trend": [], "savings_trend": [], "y_max": 100, "y1_max": 100}

    if not quarterly_data:
        return data

    efficiency_values = []
    for q in quarterly_data:
        eff_str = str(q.get("efficiency", "0")).replace("*", "").strip("%")
        if eff_str == "Baseline":
            efficiency_values.append(0.0)
        else:
            try:
                efficiency_values.append(float(eff_str))
            except ValueError:
                efficiency_values.append(0.0)

    data["efficiency_trend"] = efficiency_values

    savings_values = []
    for q in quarterly_data:
        if "cumulative" in q:
            sav_str = (
                str(q["cumulative"])
                .replace("*", "")
                .replace("K", "")
                .replace("$", "")
                .replace(",", "")
            )
            if sav_str == "-" or sav_str == "Baseline":
                savings_values.append(0.0)
            else:
                try:
                    savings_values.append(float(sav_str))
                except ValueError:
                    savings_values.append(0.0)

    data["savings_trend"] = savings_values

    if data["efficiency_trend"]:
        data["y_max"] = int(max(data["efficiency_trend"]) * 1.2)
    if data["savings_trend"]:
        data["y1_max"] = int(max(data["savings_trend"]) * 1.2)

    return data


def _get_efficiency_tools():
    """Returns static list of efficiency tools.

    Returns:
        list[str]: A list of strings representing the efficiency tools used.

    Raises:
        Exception: If Config.EFFICIENCY_TOOLS is uninitialized.
    """
    return Config.EFFICIENCY_TOOLS


def _calculate_quarterly_data(df):
    """
    Calculates quarterly efficiency trends from report data.
    All values are calculated from actual database records, not hardcoded.

    Args:
        df (pd.DataFrame): DataFrame containing report data with 'date', 'saved_hours', and 'cost_saved'.

    Returns:
        list: List of dictionaries containing quarterly metrics (Quarter, Efficiency, Savings).

    Raises:
        ValueError: If dates cannot be parsed correctly.
    """
    if df.empty or "date" not in df.columns:
        # Return empty placeholder when no historical data exists
        return _generate_empty_quarterly_placeholder()

    df = df.copy()

    # Safely convert date strings to datetime objects, coercing invalid dates to NaT
    df["date_dt"] = pd.to_datetime(df["date"], errors="coerce")
    df = df.dropna(subset=["date_dt"])

    if df.empty:
        return _generate_empty_quarterly_placeholder()

    # Convert datetime to fiscal quarter periods (e.g., '2025Q1')
    df["quarter"] = df["date_dt"].dt.to_period("Q")

    quarterly_data = []
    # Group findings by the computed quarter
    grouped = df.groupby("quarter")

    cumulative_savings = 0
    quarterly_tests = []
    quarterly_savings = []
    quarterly_hours = []

    for name, group in sorted(grouped, key=lambda x: x[0]):
        count = len(group)
        saved_cost = group["cost_saved"].sum()
        saved_hours = (
            group["saved_hours"].sum() if "saved_hours" in group.columns else 0
        )
        cumulative_savings += saved_cost

        # Calculate efficiency based on actual saved hours vs expected baseline
        # Expected baseline: sum of SEVERITY_HOURS for each finding's severity
        from modules.reporting import analytics

        expected_manual = analytics.calculate_expected_manual_hours(group, count)

        # Efficiency: actual saved hours as percentage of expected manual
        efficiency = analytics.calculate_efficiency(saved_hours, expected_manual)

        # Average time per finding (actual AI processing time)
        avg_time_per_finding = (
            saved_hours / count if count > 0 else Config.AI_HOURS_PER_REPORT
        )

        quarterly_data.append(
            {
                "quarter": str(name),
                "tests": count,
                "avg_time": f"{avg_time_per_finding:.1f}h",
                "efficiency": f"{efficiency:.1f}%",
                "cost_saved": f"${saved_cost:,.0f}",
                "cumulative": f"${cumulative_savings:,.0f}",
                "projected": False,
            }
        )

        quarterly_tests.append(count)
        quarterly_savings.append(saved_cost)
        quarterly_hours.append(saved_hours)

    # Calculate projected quarter based on historical trends
    if quarterly_data and len(quarterly_tests) > 0:
        avg_tests = sum(quarterly_tests) / len(quarterly_tests)
        avg_savings = sum(quarterly_savings) / len(quarterly_savings)
        avg_hours = (
            sum(quarterly_hours) / len(quarterly_hours) if quarterly_hours else 0
        )

        # Apply growth rate if we have multiple quarters
        if len(quarterly_tests) >= 2:
            # Calculate quarter-over-quarter growth rate
            growth_rates = []
            for i in range(1, len(quarterly_tests)):
                if quarterly_tests[i - 1] > 0:
                    growth_rates.append(quarterly_tests[i] / quarterly_tests[i - 1])
            avg_growth = sum(growth_rates) / len(growth_rates) if growth_rates else 1.0

            # Project next quarter with growth (capped at 50% growth)
            projected_tests = int(
                min(quarterly_tests[-1] * min(avg_growth, 1.5), avg_tests * 1.5)
            )
            projected_savings = avg_savings * min(avg_growth, 1.3)
            projected_hours = avg_hours * min(avg_growth, 1.3)
        else:
            projected_tests = int(avg_tests * 1.1)  # 10% growth assumption
            projected_savings = avg_savings * 1.1
            projected_hours = avg_hours * 1.1

        # Calculate projected efficiency based on expected severity distribution
        # Assume similar severity distribution as historical average
        avg_sev_hours = sum(Config.SEVERITY_HOURS.values()) / len(Config.SEVERITY_HOURS)
        projected_expected = projected_tests * avg_sev_hours
        projected_efficiency = (
            (projected_hours / projected_expected * 100)
            if projected_expected > 0
            else 100.0
        )

        last_cum_val = float(
            quarterly_data[-1]["cumulative"].replace("$", "").replace(",", "")
        )
        avg_time_projected = (
            projected_hours / projected_tests
            if projected_tests > 0
            else Config.AI_HOURS_PER_REPORT
        )

        quarterly_data.append(
            {
                "quarter": "Next Q (Est)",
                "tests": str(max(projected_tests, 1)),
                "avg_time": f"{avg_time_projected:.1f}h",
                "efficiency": f"{projected_efficiency:.1f}%",
                "cost_saved": f"${projected_savings:,.0f}",
                "cumulative": f"${last_cum_val + projected_savings:,.0f}",
                "projected": True,
            }
        )

    return quarterly_data


def _generate_empty_quarterly_placeholder():
    """
    Generate placeholder quarterly data when no historical data exists.
    Shows "No Data" state instead of fake historical values.
    """
    from datetime import datetime

    current_quarter = f"Q{(datetime.now().month - 1) // 3 + 1} {datetime.now().year}"

    return [
        {
            "quarter": current_quarter,
            "tests": 0,
            "avg_time": "-",
            "efficiency": "No Data",
            "cost_saved": "$0",
            "cumulative": "$0",
            "projected": False,
        },
        {
            "quarter": "Next Q (Est)",
            "tests": str(Config.ANNUAL_TESTS_ESTIMATE // 4),
            "avg_time": f"{Config.AI_HOURS_PER_REPORT}h",
            "efficiency": "Est. 98%",
            "cost_saved": "TBD",
            "cumulative": "TBD",
            "projected": True,
        },
    ]


def _calculate_defense_effectiveness(scan_df, blocked_count):
    """Calculate defense effectiveness breakdown based on blocked findings.

    Args:
        scan_df (pd.DataFrame): DataFrame containing the scan findings.
        blocked_count (int): Total number of blocked findings.

    Returns:
        list[dict]: List of defense categories with their block counts and percentages.
            Keys include: 'name', 'count', 'pct'.
    """
    defenses = []
    max(blocked_count, 1)

    # Distribute blocked findings across defense categories based on finding types
    # In production, this would be parsed from actual security tool data
    edr_blocked = 0
    firewall_blocked = 0
    waf_blocked = 0
    other_blocked = 0

    if "Details" in scan_df.columns and "Status" in scan_df.columns:
        blocked_df = scan_df[scan_df["Status"] == "Blocked"]
        for _, row in blocked_df.iterrows():
            details = str(row.get("Details", "")).lower()
            finding = str(row.get("Finding", "")).lower()

            # Categorize by finding type
            is_categorized = False
            for category, keywords in Config.DEFENSE_BLOCK_KEYWORDS.items():
                if any(term in details or term in finding for term in keywords):
                    if category == "EDR":
                        edr_blocked += 1
                    elif category == "Firewall":
                        firewall_blocked += 1
                    elif category == "WAF":
                        waf_blocked += 1
                    is_categorized = True
                    break

            if not is_categorized:
                other_blocked += 1

    # If no details-based categorization, estimate distribution if enabled
    if (
        edr_blocked + firewall_blocked + waf_blocked + other_blocked == 0
        and blocked_count > 0
    ):
        if Config.ESTIMATE_DEFENSE_EFFECTIVENESS:
            edr_blocked = int(blocked_count * 0.38)
            firewall_blocked = int(blocked_count * 0.32)
            waf_blocked = int(blocked_count * 0.18)
            other_blocked = blocked_count - edr_blocked - firewall_blocked - waf_blocked
        else:
            other_blocked = blocked_count

    max_blocked = max(edr_blocked, firewall_blocked, waf_blocked, other_blocked, 1)

    defenses = [
        {
            "name": "EDR",
            "count": edr_blocked,
            "pct": int(edr_blocked / max_blocked * 100),
        },
        {
            "name": "Firewall",
            "count": firewall_blocked,
            "pct": int(firewall_blocked / max_blocked * 100),
        },
        {
            "name": "WAF",
            "count": waf_blocked,
            "pct": int(waf_blocked / max_blocked * 100),
        },
        {
            "name": "Other",
            "count": other_blocked,
            "pct": int(other_blocked / max_blocked * 100),
        },
    ]

    return defenses


def _calculate_attack_path(scan_df, exploited, blocked, total_findings):
    """Calculate attack path progression based on scan data and status.

    Args:
        scan_df (pd.DataFrame): DataFrame containing scan findings.
        exploited (int): The number of exploited findings.
        blocked (int): The number of blocked findings.
        total_findings (int): The overall number of findings.

    Returns:
        list[dict]: List of attack phases with their completion status. Keys
            typically include 'name', 'icon', 'emoji', 'status', 'status_text', 'status_class'.
    """
    # Base progression on exploited vs blocked vs total
    actioned = exploited + blocked
    progress_pct = (actioned / total_findings * 100) if total_findings > 0 else 0

    # Determine phase completion based on progress
    phases = [
        {
            "name": "Recon",
            "icon": "search",
            "emoji": "SEARCH",
            "status": "complete",
            "status_text": "Complete",
            "status_class": "complete",
        },
        {
            "name": "Initial Access",
            "icon": "door-open",
            "emoji": "DOOR",
            "status": "pending",
            "status_text": "Pending",
            "status_class": "pending",
        },
        {
            "name": "Execution",
            "icon": "terminal",
            "emoji": "ZAP",
            "status": "pending",
            "status_text": "Pending",
            "status_class": "pending",
        },
        {
            "name": "Priv Escalation",
            "icon": "arrow-up-circle",
            "emoji": "UP",
            "status": "pending",
            "status_text": "Pending",
            "status_class": "pending",
        },
        {
            "name": "Lateral Movement",
            "icon": "git-branch",
            "emoji": "BRANCH",
            "status": "pending",
            "status_text": "Pending",
            "status_class": "pending",
        },
        {
            "name": "Exfiltration",
            "icon": "target",
            "emoji": "TARGET",
            "status": "pending",
            "status_text": "Pending",
            "status_class": "pending",
        },
    ]

    # Mark phases based on progress
    if progress_pct >= 10:
        phases[1]["status"] = "complete"
        phases[1]["status_text"] = "Complete"
        phases[1]["status_class"] = "complete"
    if progress_pct >= 30:
        phases[2]["status"] = "complete"
        phases[2]["status_text"] = "Complete"
        phases[2]["status_class"] = "complete"
    if progress_pct >= 50:
        phases[3]["status"] = "active"
        phases[3]["status_text"] = "In Progress"
        phases[3]["status_class"] = "active"
    if progress_pct >= 70:
        phases[3]["status"] = "complete"
        phases[3]["status_text"] = "Complete"
        phases[3]["status_class"] = "complete"
        phases[4]["status"] = "partial"
        phases[4]["status_text"] = "Partial"
        phases[4]["status_class"] = "partial"
    if progress_pct >= 90:
        phases[4]["status"] = "complete"
        phases[4]["status_text"] = "Complete"
        phases[4]["status_class"] = "complete"

    # If blocked > exploited, mark exfiltration as blocked
    if blocked > exploited:
        phases[5]["status"] = "blocked"
        phases[5]["status_text"] = "Blocked"
        phases[5]["status_class"] = "blocked"
    elif exploited > 0 and progress_pct >= 80:
        phases[5]["status"] = "partial"
        phases[5]["status_text"] = "Partial"
        phases[5]["status_class"] = "partial"

    return phases


def _calculate_operational_impact(scan_df, crit_count, high_count):
    """Calculate operational impact summary based on findings.

    Args:
        scan_df (pd.DataFrame): DataFrame containing the scan findings.
        crit_count (int): Number of critical severity findings.
        high_count (int): Number of high severity findings.

    Returns:
        dict: A dictionary containing operational impact metrics:
            'systems_at_risk', 'data_exposure', 'recovery_time'.
    """
    # Systems at risk = unique hosts with Critical or High findings
    systems_at_risk = 0
    data_exposure = "LOW"
    recovery_time = "1-2 hours"

    if "Host" in scan_df.columns:
        high_risk_df = scan_df[
            scan_df["Severity"].isin([Config.SEVERITY_CRITICAL, Config.SEVERITY_HIGH])
        ]
        systems_at_risk = high_risk_df["Host"].nunique()

    # Data exposure based on severity
    if crit_count > 3:
        data_exposure = "PII, Financial DB, Credentials"
        recovery_time = "8-12 hours"
    elif crit_count > 0:
        data_exposure = "PII, Financial DB"
        recovery_time = "4-6 hours"
    elif high_count > 3:
        data_exposure = "Internal Data"
        recovery_time = "2-4 hours"
    elif high_count > 0:
        data_exposure = "Limited Data"
        recovery_time = "1-2 hours"
    else:
        data_exposure = "Minimal"
        recovery_time = "< 1 hour"

    return {
        "systems_at_risk": systems_at_risk,
        "data_exposure": data_exposure,
        "recovery_time": recovery_time,
    }


def _extract_compliance_references(scan_df, comp_engine):
    """Extract CWE and CAPEC references from scan findings using compliance engine.

    Args:
        scan_df (pd.DataFrame): DataFrame containing scan findings.
        comp_engine (ComplianceEngine): An instance of ComplianceEngine used to map
            findings to controls.

    Returns:
        tuple[list[dict], list[dict]]: A tuple containing two lists:
            - cwe_references: top 5 CWE matches (id, name, count)
            - capec_references: top 5 CAPEC matches (id, name, count)
    """
    cwe_counts = {}
    capec_counts = {}

    for _, row in scan_df.iterrows():
        finding_text = row.get("Finding", "")
        if not finding_text:
            continue

        # Get relevant controls from compliance engine
        relevant = comp_engine.get_relevant_controls(finding_text)

        # Count CWE references
        for cwe in relevant.get("cwe", []):
            cwe_id = cwe.get("id", "")
            cwe_name = cwe.get("name", "")
            if cwe_id:
                key = (cwe_id, cwe_name)
                cwe_counts[key] = cwe_counts.get(key, 0) + 1

        # Count CAPEC references
        for capec in relevant.get("capec", []):
            capec_id = capec.get("id", "")
            capec_name = capec.get("name", "")
            if capec_id:
                key = (capec_id, capec_name)
                capec_counts[key] = capec_counts.get(key, 0) + 1

    # Sort by count and take top 5
    cwe_sorted = sorted(cwe_counts.items(), key=lambda x: x[1], reverse=True)[:5]
    capec_sorted = sorted(capec_counts.items(), key=lambda x: x[1], reverse=True)[:5]

    cwe_references = [{"id": k[0], "name": k[1], "count": v} for k, v in cwe_sorted]
    capec_references = [{"id": k[0], "name": k[1], "count": v} for k, v in capec_sorted]

    return cwe_references, capec_references


def generate_pentest_dashboard(
    scan_df,
    events=None,
    program_name=Config.DEFAULT_PROGRAM_NAME,
    contract_id=Config.DEFAULT_CONTRACT_ID,
    compliance_engine=None,
):
    """Generates the Pentest Cycle Dashboard HTML with real scan data.

    Args:
        scan_df (pd.DataFrame): DataFrame containing vulnerability scan data.
        events (list, optional): List of event dictionaries. Defaults to None.
        program_name (str, optional): Name of the security program.
        contract_id (str, optional): Contract identifier.
        compliance_engine (ComplianceEngine, optional): Instance of ComplianceEngine.

    Returns:
        bool: True if generation is successful, False otherwise.
    """
    if events is None:
        events = []

    try:
        if scan_df.empty:
            return False

        # 1. Calculate Metrics
        total_findings = len(scan_df)

        # Severity Counts
        crit_count = len(scan_df[scan_df["Severity"] == Config.SEVERITY_CRITICAL])
        high_count = len(scan_df[scan_df["Severity"] == Config.SEVERITY_HIGH])
        med_count = len(scan_df[scan_df["Severity"] == Config.SEVERITY_MEDIUM])
        low_count = len(scan_df[scan_df["Severity"] == Config.SEVERITY_LOW])

        # Percentages for bars (scale to max 100 for visual)
        max_count = max(crit_count, high_count, med_count, low_count, 1)
        crit_pct = (crit_count / max_count * 100) if max_count > 0 else 0
        high_pct = (high_count / max_count * 100) if max_count > 0 else 0
        med_pct = (med_count / max_count * 100) if max_count > 0 else 0
        low_pct = (low_count / max_count * 100) if max_count > 0 else 0

        # Status Tracking Logic with Validation
        # IMPORTANT: Status column should contain one of: 'Exploited', 'Blocked', 'Remediated', 'Tested'
        # If Status column is missing or incomplete, we log a warning and provide
        # sensible defaults
        status_column_valid = False
        if "Status" in scan_df.columns:
            # Validate Status values
            valid_statuses = {"Exploited", "Blocked", "Remediated", "Tested"}
            actual_statuses = set(scan_df["Status"].dropna().unique())
            status_column_valid = len(actual_statuses) > 0 and actual_statuses.issubset(
                valid_statuses
            )

            if status_column_valid:
                exploited = len(scan_df[scan_df["Status"] == "Exploited"])
                blocked = len(scan_df[scan_df["Status"] == "Blocked"])
                remediated = len(scan_df[scan_df["Status"] == "Remediated"])
                tested = len(scan_df[scan_df["Status"] == "Tested"])
            else:
                # Status column exists but has invalid/unrecognized values
                logger.warning(
                    f"Status column contains unrecognized values: {actual_statuses - valid_statuses}"
                )
                # Try to count what we can
                exploited = len(scan_df[scan_df["Status"] == "Exploited"])
                blocked = len(scan_df[scan_df["Status"] == "Blocked"])
                remediated = len(scan_df[scan_df["Status"] == "Remediated"])
                tested = len(scan_df[scan_df["Status"] == "Tested"])
                # Mark remaining as "Pending" (not tested yet)
                accounted_for = exploited + blocked + remediated + tested
                pending = total_findings - accounted_for
                if pending > 0:
                    logger.info(
                        f"{pending} findings have no recognized status (will be shown as pending)"
                    )
        else:
            # No Status column - all findings are in "Pending" state (not yet actioned)
            logger.info(
                "No Status column in scan data - findings have not been actioned yet"
            )
            exploited = 0
            blocked = 0
            remediated = 0
            tested = 0  # Changed from total_findings - these are actually PENDING, not tested

        success_rate = (exploited / total_findings * 100) if total_findings > 0 else 0
        block_rate = (blocked / total_findings * 100) if total_findings > 0 else 0

        # Initialize Compliance Engine
        comp_engine = compliance_engine if compliance_engine else ComplianceEngine()

        # Calculate defense effectiveness breakdown based on blocked findings
        defense_effectiveness = _calculate_defense_effectiveness(scan_df, blocked)

        # Calculate attack path progression based on engagement progress
        attack_path = _calculate_attack_path(
            scan_df, exploited, blocked, total_findings
        )

        # Calculate operational impact based on findings
        operational_impact = _calculate_operational_impact(
            scan_df, crit_count, high_count
        )

        # Extract CWE and CAPEC references from findings
        cwe_references, capec_references = _extract_compliance_references(
            scan_df, comp_engine
        )

        # Prepare Vulnerability Table Data
        vulnerabilities = []
        for index, row in scan_df.head(15).iterrows():  # Top 15
            sev = row.get("Severity", Config.SEVERITY_LOW)
            sev_class = sev.lower()

            # Safe CVSS parsing with proper v4 calculation
            cvss_str = str(row.get("CVSS", "0.0"))
            cvss4_str = str(row.get("CVSS_v4", ""))
            try:
                float(cvss_str) if cvss_str not in ["N/A", "TBD", ""] else 0.0
                # Use pre-calculated v4 if available, otherwise estimate from severity
                if cvss4_str and cvss4_str not in ["N/A", "TBD", "", "None", "nan"]:
                    cvss4_val = float(cvss4_str)
                else:
                    # Use CVSSv4Calculator to estimate from severity-based metrics
                    from modules.parsers import estimate_cvss_from_severity

                    cvss_data = estimate_cvss_from_severity(sev)
                    cvss4_val = cvss_data["v40_score"]
            except (ValueError, ImportError):
                cvss4_val = 0.0

            # Real Status with Pending fallback
            # Changed default from 'Tested' to 'Pending'
            status = row.get("Status", "Pending")

            status_map = {
                "Exploited": {"class": "exploited", "icon": "●"},
                "Blocked": {"class": "blocked", "icon": "○"},
                "Tested": {"class": "partial", "icon": "◐"},
                "Remediated": {"class": "blocked", "icon": "✓"},
                "Pending": {"class": "pending", "icon": "○"},  # New pending status
            }

            st = status_map.get(status, status_map["Pending"])
            status_text = status

            # Dynamic Control Mapping
            finding_text = row.get("Finding", "")
            relevant = comp_engine.get_relevant_controls(finding_text)
            # Get top 2 NIST controls
            nist_ids = [c["id"] for c in relevant["nist"][:2]]
            controls_str = ", ".join(nist_ids) if nist_ids else "N/A"

            vulnerabilities.append(
                {
                    "severity": sev,
                    "severity_class": sev_class,
                    "cve_id": (
                        (
                            re.search(r"CVE-\d{4}-\d{4,7}", row.get("Finding", ""))
                            or re.search(r"^\S+", row.get("Finding", "Unknown"))
                        ).group(0)
                        if re.search(r"CVE-\d{4}-\d{4,7}", row.get("Finding", ""))
                        or re.search(r"^\S+", row.get("Finding", "Unknown"))
                        else "Unknown"
                    ),
                    "cvss": cvss_str,
                    "cvss4": f"{cvss4_val:.1f}",
                    "status": status_text,
                    "status_class": st["class"],
                    "status_icon": st["icon"],
                    "controls": controls_str,
                }
            )

        # --- DYNAMIC MITRE MAPPING ---
        # Extract MITRE techniques from scan details using the tactic map
        mitre_mapping = []
        seen_techniques = set()
        technique_status_counts = {}  # Track status per technique for aggregation

        # 1. Parse T-codes from Details and Finding fields
        for index, row in scan_df.iterrows():
            details = str(row.get("Details", ""))
            finding = str(row.get("Finding", ""))
            status = row.get("Status", "Tested")

            # Extract all T-codes from the combined text
            raw_matches = re.findall(r"T\d{4}(?:\.\d{3})?", details + " " + finding)

            for t_code in raw_matches:
                # Track status for this technique
                if t_code not in technique_status_counts:
                    technique_status_counts[t_code] = {
                        "Exploited": 0,
                        "Blocked": 0,
                        "Tested": 0,
                        "Remediated": 0,
                    }
                technique_status_counts[t_code][status] = (
                    technique_status_counts[t_code].get(status, 0) + 1
                )

        # 2. Build MITRE mapping with proper tactic names from our map
        for t_code, status_counts in technique_status_counts.items():
            if t_code in seen_techniques:
                continue
            seen_techniques.add(t_code)

            # Look up tactic and name from our mapping
            if t_code in Config.MITRE_TACTIC_MAP:
                tactic, tech_name = Config.MITRE_TACTIC_MAP[t_code]
            else:
                # Try to get from ComplianceEngine
                tactic = "Unknown"
                tech_name = "Unknown Technique"
                for t in comp_engine.mitre_techniques:
                    if t["id"] == t_code:
                        tech_name = t["name"]
                        break

            # Determine overall status based on most common outcome
            if status_counts.get("Exploited", 0) > 0:
                status_class = "exploited"
                status_text = "● Success"
            elif status_counts.get("Blocked", 0) > status_counts.get("Tested", 0):
                status_class = "blocked"
                status_text = "○ Blocked"
            elif status_counts.get("Remediated", 0) > 0:
                status_class = "blocked"
                status_text = "✓ Remediated"
            else:
                status_class = "partial"
                status_text = "◐ Partial"

            mitre_mapping.append(
                {
                    "tactic": tactic,
                    "technique_id": t_code,
                    "technique_name": tech_name,
                    "status_class": status_class,
                    "status_text": status_text,
                }
            )

        # 3. Fallback: Use Compliance Engine for findings without explicit T-codes
        if len(mitre_mapping) < 5:
            for index, row in scan_df.head(10).iterrows():
                finding_text = row.get("Finding", "")
                status = row.get("Status", "Tested")
                relevant = comp_engine.get_relevant_controls(finding_text)

                for t in relevant["mitre"][:1]:
                    t_code = t["id"]
                    if t_code not in seen_techniques:
                        seen_techniques.add(t_code)

                        # Look up tactic from our mapping
                        if t_code in Config.MITRE_TACTIC_MAP:
                            tactic, _ = Config.MITRE_TACTIC_MAP[t_code]
                        else:
                            tactic = "Unknown"

                        status_map = {
                            "Exploited": {"class": "exploited", "text": "● Success"},
                            "Blocked": {"class": "blocked", "text": "○ Blocked"},
                            "Tested": {"class": "partial", "text": "◐ Partial"},
                            "Remediated": {"class": "blocked", "text": "✓ Remediated"},
                        }
                        st = status_map.get(status, status_map["Tested"])

                        mitre_mapping.append(
                            {
                                "tactic": tactic,
                                "technique_id": t_code,
                                "technique_name": t["name"],
                                "status_class": st["class"],
                                "status_text": st["text"],
                            }
                        )

        # Sort by tactic to group related techniques
        tactic_order = [
            "Initial Access",
            "Execution",
            "Persistence",
            "Priv Escalation",
            "Defense Evasion",
            "Credential Access",
            "Discovery",
            "Lateral Movement",
            "Collection",
            "Exfiltration",
            "Unknown",
        ]
        mitre_mapping.sort(
            key=lambda x: (
                tactic_order.index(x["tactic"]) if x["tactic"] in tactic_order else 99,
                x["technique_id"],
            )
        )

        # 2. Render Template
        templates_dir = Config.TEMPLATES_DIR
        if not os.path.exists(templates_dir):
            logger.error(f"Error: Templates directory not found at {templates_dir}")
            return False

        env = Environment(loader=FileSystemLoader(templates_dir), autoescape=True)
        try:
            template = env.get_template("pentest-cycle-dashboard.html")
        except TemplateNotFound:
            logger.error("Error: pentest-cycle-dashboard.html template not found")
            return False

        # Calculate dynamic engagement progress based on findings status
        # Progress = % of findings that have been actioned (Exploited, Blocked, Remediated, or Tested)
        # "Pending" findings (no status) are NOT counted as progress
        if "Status" in scan_df.columns and status_column_valid:
            actioned = len(
                scan_df[
                    scan_df["Status"].isin(
                        ["Exploited", "Blocked", "Remediated", "Tested"]
                    )
                ]
            )
            engagement_progress = (
                int((actioned / total_findings * 100)) if total_findings > 0 else 0
            )
        else:
            # No valid Status column means no actions have been taken yet
            engagement_progress = 0

        # Engagement duration is estimated based on findings count (approx 3 hours
        # per finding for full cycle)
        engagement_duration = max(1, total_findings * 3)  # Hours

        output = template.render(
            program_name=program_name,
            contract_id=contract_id,
            engagement_progress=engagement_progress,
            findings_tested=total_findings,
            exploited_count=exploited,
            blocked_count=blocked,
            engagement_duration=engagement_duration,
            success_rate=f"{success_rate:.1f}",
            block_rate=f"{block_rate:.1f}",
            critical_count=crit_count,
            high_count=high_count,
            medium_count=med_count,
            low_count=low_count,
            critical_percent=crit_pct,
            high_percent=high_pct,
            medium_percent=med_pct,
            low_percent=low_pct,
            vulnerabilities=vulnerabilities,
            events=events[:20],  # Pass last 20 events
            mitre_mapping=mitre_mapping,
            defense_effectiveness=defense_effectiveness,
            attack_path=attack_path,
            operational_impact=operational_impact,
            cwe_references=cwe_references,
            capec_references=capec_references,
        )

        # 3. Save Output to Config data directory
        output_path = os.path.join(Config.DATA_DIR, "pentest-cycle-dashboard.html")
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(output)

        return True
    except Exception as e:
        logger.error(f"Error generating Pentest Dashboard: {e}")
        return False


def generate_warroom_dashboard(
    scan_df,
    events,
    program_name=Config.DEFAULT_PROGRAM_NAME,
    contract_id=Config.DEFAULT_CONTRACT_ID,
):
    """Generates the War Room Dashboard HTML with real-time threat data.

    Third aesthetic example designed for executive/stakeholder review during an active engagement.

    Args:
        scan_df (pd.DataFrame): DataFrame containing vulnerability findings.
        events (list): List of recent event dictionaries.
        program_name (str, optional): Security program name.
        contract_id (str, optional): Contract identifier.

    Returns:
        bool: True if the dashboard is generated successfully, False otherwise.
    """
    try:
        if scan_df.empty:
            return False

        # 1. Calculate Metrics
        total_findings = len(scan_df)

        # Severity Counts
        crit_count = len(scan_df[scan_df["Severity"] == Config.SEVERITY_CRITICAL])
        high_count = len(scan_df[scan_df["Severity"] == Config.SEVERITY_HIGH])
        med_count = len(scan_df[scan_df["Severity"] == Config.SEVERITY_MEDIUM])
        low_count = len(scan_df[scan_df["Severity"] == Config.SEVERITY_LOW])

        # Percentages for bars
        crit_pct = (crit_count / total_findings * 100) if total_findings > 0 else 0
        high_pct = (high_count / total_findings * 100) if total_findings > 0 else 0
        med_pct = (med_count / total_findings * 100) if total_findings > 0 else 0
        low_pct = (low_count / total_findings * 100) if total_findings > 0 else 0

        # Status counts with validation (consistent with Pentest Dashboard)
        if "Status" in scan_df.columns:
            valid_statuses = {"Exploited", "Blocked", "Remediated", "Tested"}
            actual_statuses = set(scan_df["Status"].dropna().unique())
            status_column_valid = len(actual_statuses) > 0 and actual_statuses.issubset(
                valid_statuses
            )

            if status_column_valid:
                _ = len(scan_df[scan_df["Status"] == "Exploited"])
                blocked = len(scan_df[scan_df["Status"] == "Blocked"])
            else:
                # Try to count what we can
                _ = len(scan_df[scan_df["Status"] == "Exploited"])
                blocked = len(scan_df[scan_df["Status"] == "Blocked"])
        else:
            # No Status column - findings are in pending state
            blocked = 0

        block_rate = (blocked / total_findings * 100) if total_findings > 0 else 0

        # Engagement duration (dynamic)
        engagement_duration = max(1, total_findings * 3)

        # Systems at risk (unique hosts with Critical/High findings)
        high_risk_df = scan_df[
            scan_df["Severity"].isin([Config.SEVERITY_CRITICAL, Config.SEVERITY_HIGH])
        ]
        systems_at_risk = (
            high_risk_df["Host"].nunique() if "Host" in high_risk_df.columns else 0
        )

        # Data exposure estimate
        if crit_count > 0:
            data_exposure = "HIGH"
        elif high_count > 0:
            data_exposure = "MEDIUM"
        else:
            data_exposure = "LOW"

        # Prepare Vulnerabilities for table (Critical and High only for War Room focus)
        vulnerabilities = []
        for index, row in (
            scan_df[
                scan_df["Severity"].isin(
                    [Config.SEVERITY_CRITICAL, Config.SEVERITY_HIGH]
                )
            ]
            .head(10)
            .iterrows()
        ):
            sev = row.get("Severity", Config.SEVERITY_HIGH)
            sev_class = sev.lower()

            cvss_str = str(row.get("CVSS", "0.0"))

            # Changed default from 'Tested' to 'Pending'
            status = row.get("Status", "Pending")
            status_map = {
                "Exploited": {"class": "exploited", "icon": "[!]"},
                "Blocked": {"class": "blocked", "icon": "[X]"},
                "Tested": {"class": "tested", "icon": "[?]"},
                "Remediated": {"class": "blocked", "icon": "[OK]"},
                "Pending": {"class": "pending", "icon": "[-]"},  # New pending status
            }
            st = status_map.get(status, status_map["Pending"])

            vulnerabilities.append(
                {
                    "severity": sev,
                    "severity_class": sev_class,
                    "cve_id": row.get("Finding", "Unknown")[:40],
                    "cvss": cvss_str,
                    "status": status,
                    "status_class": st["class"],
                    "status_icon": st["icon"],
                    "host": row.get("Host", "Unknown"),
                }
            )

        # 2. Render Template
        templates_dir = Config.TEMPLATES_DIR
        if not os.path.exists(templates_dir):
            logger.error(f"Error: Templates directory not found at {templates_dir}")
            return False

        env = Environment(loader=FileSystemLoader(templates_dir), autoescape=True)
        try:
            template = env.get_template("warroom-dashboard.html")
        except TemplateNotFound:
            logger.error("Error: warroom-dashboard.html template not found")
            return False

        output = template.render(
            program_name=program_name,
            contract_id=contract_id,
            critical_count=crit_count,
            high_count=high_count,
            medium_count=med_count,
            low_count=low_count,
            total_findings=total_findings,
            blocked_count=blocked,
            block_rate=f"{block_rate:.1f}",
            critical_percent=crit_pct,
            high_percent=high_pct,
            medium_percent=med_pct,
            low_percent=low_pct,
            events=events[:20],  # Last 20 events
            vulnerabilities=vulnerabilities,
            systems_at_risk=systems_at_risk,
            data_exposure=data_exposure,
            engagement_duration=engagement_duration,
        )

        # 3. Save Output to Config data directory
        output_path = os.path.join(Config.DATA_DIR, "warroom-dashboard.html")
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(output)

        return True
    except Exception as e:
        logger.error(f"Error generating War Room Dashboard: {e}")
        return False
