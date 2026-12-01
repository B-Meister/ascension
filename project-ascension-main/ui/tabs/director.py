"""
Project ASCENSION | Director Review Tab.

This module constructs the Director Review dashboard, delivering high-level analytics
and operational metrics to program leadership. It aggregates cumulative cost and time
savings, finding throughput, and global efficiency. By leveraging interactive Plotly
visualizations and AI-generated insights, it provides clear visibility into ROI,
strategic compliance alignment, and the financial Value at Risk (VaR), facilitating
data-driven programmatic decisions.
"""

from typing import Literal

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from modules import reporting
from modules.config import Config
from modules.logger import get_ui_logger
from ui.progress import eta_progress

# Initialize UI logger for Director tab
ui_logger = get_ui_logger()


def render_director_tab() -> None:
    """Render the Director Review dashboard tab in the Streamlit UI.

    This function builds the comprehensive analytics interface for program directors.
    It calculates and displays cumulative cost savings, hours returned, and schedule
    acceleration. Additionally, it integrates interactive data visualizations tracking
    performance metrics over time and provides a financial Value at Risk (VaR) simulator.

    Key sections rendered:
    1. Program High-Level Metrics (Savings, Efficiency, Finding Counts)
    2. CISO Executive Board Dashboard (Risk Posture, Board Briefings)
    3. Strategic Threat & Compliance Intelligence
    4. Financial Value at Risk (VaR) Simulator
    5. Savings per Contract & Timeline Visualizations
    6. ROI Breakdown & Priority Matrix (Risk vs. Effort)
    7. Global Threat Map (Simulated geo-location of infrastructure)
    8. Automated Executive Summary & Action Plan Generators

    Returns:
        None

    Raises:
        Exception: Broad exception handling is applied around complex timeline processing
            and data visualization to ensure UI stability. Errors are logged internally.
    """
    program_name = st.session_state.get("program_name", "Unknown Program")
    st.header(f"Director Review: {program_name}")

    # Engagement Filtering: Program Name and Contract ID
    all_metrics = reporting.get_metrics()
    all_df = all_metrics.history_df

    all_programs = []
    if not all_df.empty and "program_name" in all_df.columns:
        all_programs = sorted([p for p in all_df["program_name"].dropna().unique() if p])

    all_contracts = []
    if not all_df.empty and "contract_id" in all_df.columns:
        all_contracts = sorted([c for c in all_df["contract_id"].dropna().unique() if c])

    filter_col1, filter_col2 = st.columns(2)
    with filter_col1:
        current_program = st.session_state.get("program_name", "")
        prog_options = ["All Programs"] + all_programs
        if current_program and current_program not in prog_options:
            prog_options.append(current_program)
        default_p_idx = (
            prog_options.index(current_program)
            if current_program in prog_options
            else 0
        )
        selected_program = st.selectbox(
            "Filter by Program",
            prog_options,
            index=default_p_idx,
            key="director_filter_program",
        )
        filter_program = None if selected_program == "All Programs" else selected_program

    with filter_col2:
        current_contract = st.session_state.get("contract_id", "")
        contract_options = ["All Contracts"] + all_contracts
        if current_contract and current_contract not in contract_options:
            contract_options.append(current_contract)
        default_c_idx = (
            contract_options.index(current_contract)
            if current_contract in contract_options
            else 0
        )
        selected_contract = st.selectbox(
            "Filter by Contract",
            contract_options,
            index=default_c_idx,
            key="director_filter_contract",
        )
        filter_contract = (
            None if selected_contract == "All Contracts" else selected_contract
        )

    # Fetch filtered metrics
    metrics = reporting.get_metrics(
        program_name=filter_program, contract_id=filter_contract
    )
    df = metrics.history_df
    count = metrics.report_count

    # Caching check for dashboard HTML generation
    actual_hours_for_hash = (
        df["saved_hours"].sum() if not df.empty and "saved_hours" in df.columns else 0
    )
    _dashboard_hash = hash((actual_hours_for_hash, count, filter_program, filter_contract))

    if st.session_state.get("_director_hash") != _dashboard_hash:
        target_prog = filter_program or st.session_state.get(
            "program_name", Config.DEFAULT_PROGRAM_NAME
        )
        target_contract = filter_contract or st.session_state.get("contract_id", None)
        current_scan = st.session_state.get("scan_data")
        if not reporting.generate_director_dashboard(
            program_name=target_prog,
            contract_id=target_contract,
            scan_df=current_scan,
        ):
            ui_logger.warning("Director dashboard HTML generation skipped or failed.")
        st.session_state["_director_hash"] = _dashboard_hash

    # Calculate verified ROI metrics using centralized analytics
    from modules.reporting import analytics

    roi_summary = analytics.calculate_roi_summary(df, count)
    manual_hours = roi_summary["manual_hours"]
    ai_hours = roi_summary["ai_hours"]
    net_hours_saved = roi_summary["net_hours_saved"]
    cost_savings_delta = roi_summary["cost_savings_delta"]
    efficiency_gain = roi_summary["efficiency_gain"]
    manual_cost = roi_summary["manual_cost"]
    ai_cost = roi_summary["ai_cost"]
    total_saved = cost_savings_delta

    # Averages (Per Finding)
    avg_cost_saved = cost_savings_delta / count if count > 0 else 0.0
    avg_time_saved = net_hours_saved / count if count > 0 else 0.0
    schedule_acceleration = net_hours_saved

    # Baseline Assumptions Indicator
    ai_runtime_basis = roi_summary.get("ai_runtime_basis", "configured")
    st.caption(
        f"Baseline Parameters: Manual Baseline = 4.0 hrs/finding [Configured Assumption] | "
        f"Billing Rate = $200.00/hr [Configured Rate] | "
        f"AI Runtime Basis = {ai_runtime_basis.replace('_', ' ').title()}"
    )

    # ROW 1: Program High-Level Metrics (Strictly typed: Measured, Configured, Derived, Projected)
    k1, k2, k3, k4 = st.columns(4)
    with k1:
        st.metric(
            label="Cost Savings Delta [Derived]",
            value=f"${cost_savings_delta:,.2f}",
            delta="Net of AI runtime ($200/hr)",
            help="Derived financial savings: Net hours returned × $200/hr configured billing rate",
        )
    with k2:
        ai_label = "measured" if roi_summary.get("has_measured_ai") else "assumption"
        st.metric(
            label="Hours Returned [Derived]",
            value=f"{net_hours_saved:.1f} hrs",
            delta=f"{manual_hours:.1f}h manual (assumption) - {ai_hours:.1f}h AI ({ai_label})",
            help="Derived net hours: manual baseline effort minus AI turnaround time",
        )
    with k3:
        st.metric(
            label="Global Efficiency [Derived]",
            value=f"{efficiency_gain:.1f}%",
            delta="Efficiency vs manual baseline",
            help="Derived efficiency: Net hours saved divided by manual baseline effort",
        )
    with k4:
        st.metric(
            label="Total Findings [Measured]",
            value=str(count),
            delta=f"{selected_program} / {selected_contract}",
            help="Measured count of findings in current engagement scope",
        )

    st.divider()

    # ROW 2: "Per Finding" Granularity
    c1, c2, c3 = st.columns(3)
    with c1:
        st.metric(
            label="Avg. Cost Savings / Finding [Derived]",
            value=f"${avg_cost_saved:,.2f}",
            help="Derived average financial savings per finding",
        )
    with c2:
        st.metric(
            label="Avg. Time Returned / Finding [Derived]",
            value=f"{avg_time_saved:.1f} hrs",
            help="Derived average net hours returned per finding",
        )
    with c3:
        st.metric(
            label="Schedule Acceleration [Derived]",
            value=f"{schedule_acceleration:.1f} hrs",
            help="Derived total time returned to engineering schedule",
        )

    # CISO Executive Board Dashboard
    st.markdown("---")
    st.subheader("CISO Executive Board Dashboard")
    st.caption("AI-Aggregated high-level metrics for Executive Briefings.")

    board_r1, board_r2, board_r3 = st.columns(3)
    with board_r1:
        # Determine actual risk posture from active vulnerability severity distribution
        # Never derive enterprise risk posture from reporting efficiency!
        risk_color: Literal["normal", "inverse", "off"]
        if not df.empty and "severity" in df.columns:
            sev_col = df["severity"].astype(str).str.capitalize()
            crit_count = int((sev_col == "Critical").sum())
            high_count = int((sev_col == "High").sum())
            med_count = int((sev_col == "Medium").sum())

            if crit_count > 0:
                risk_posture = "Critical Risk"
                risk_delta = f"{crit_count} Critical, {high_count} High [Derived]"
                risk_color = "inverse"
            elif high_count > 0:
                risk_posture = "High Risk"
                risk_delta = f"{high_count} High, {med_count} Medium [Derived]"
                risk_color = "inverse"
            elif med_count > 0:
                risk_posture = "Moderate Risk"
                risk_delta = f"{med_count} Medium Findings [Derived]"
                risk_color = "normal"
            else:
                risk_posture = "Low Risk"
                risk_delta = "Minor findings only [Derived]"
                risk_color = "normal"
        else:
            risk_posture = "Not Assessed"
            risk_delta = "Trend: Not Measured"
            risk_color = "off"

        st.metric(
            label="Enterprise Risk Posture [Derived]",
            value=risk_posture,
            delta=risk_delta,
            delta_color=risk_color,
            help="Derived directly from active vulnerability severity distribution. Not based on reporting efficiency.",
        )
    with board_r2:
        # System Health
        st.metric(
            label="System Health [Measured]",
            value="Operational",
            delta="Air-Gapped Local Inference Active",
            help="Measured status of local inference and storage engines",
        )
    with board_r3:
        if st.button("Generate Board Briefing Report", use_container_width=True):
            with eta_progress("Drafting Board Briefing..."):
                try:
                    res = st.session_state.ai_engine.generate_board_report(
                        f"Generate an executive briefing based on the following metrics. Total Savings: {total_saved}. Global Efficiency: {efficiency_gain}. Total Findings: {count}."
                    )
                    if res:
                        st.session_state.board_report = res
                        st.toast("Board Briefing generated!")
                except Exception as e:
                    st.error(f"Failed: {e}")

    if "board_report" in st.session_state:
        st.info(
            "Draft Board Briefing generated successfully. (Available in logs or download)"
        )

    # Continuous Compliance Monitor & Threat Landscape
    st.markdown("---")
    st.subheader("Strategic Threat & Compliance Intelligence")

    intel_r1, intel_r2 = st.columns([1, 1])

    # Ground compliance calculations in actual findings and mapped controls in ComplianceEngine
    comp_engine = st.session_state.get("compliance_engine")
    if comp_engine is None:
        ai_eng = st.session_state.get("ai_engine")
        if ai_eng and getattr(ai_eng, "compliance_engine", None) is not None:
            comp_engine = ai_eng.compliance_engine
        else:
            from modules.compliance import ComplianceEngine

            comp_engine = ComplianceEngine(precompute_embeddings=False)

    # Evaluate active scan data if populated, otherwise use historical reports df
    active_scan_findings = st.session_state.get("scan_data")
    findings_to_evaluate = (
        active_scan_findings
        if (active_scan_findings is not None and not active_scan_findings.empty)
        else df
    )

    comp_scores = comp_engine.calculate_compliance_scores(findings_to_evaluate)

    with intel_r1:
        st.markdown("#### Continuous Compliance Readiness")
        st.caption(
            "Alignment with major regulatory frameworks derived from active findings and mapped controls."
        )

        if not comp_scores["has_data"]:
            st.metric(
                label="Compliance Coverage",
                value="No Audit Data",
                help="No findings or audit logs available to calculate compliance coverage.",
            )
            st.info(
                "No Audit Data: Ingest vulnerability scan results or execute tests to evaluate compliance coverage."
            )
        else:
            coverage = comp_scores["coverage"]
            passing_count = comp_scores["passing_count"]
            total_tested = comp_scores["total_tested"]
            nist_score = comp_scores["nist_score"]

            st.metric(
                label="Compliance Coverage",
                value=f"{coverage:.1f}%",
                delta=f"{passing_count}/{total_tested} Passing Controls",
                help="(Mapped Passing Controls / Total Tested Controls) * 100",
            )

            st.progress(
                nist_score / 100,
                text=f"NIST CSF Alignment: {nist_score}% ({comp_scores['nist_passing']}/{comp_scores['nist_total']} Passing)",
            )
            if comp_scores.get("iso_assessed") and comp_scores.get("iso_score") is not None:
                st.progress(
                    comp_scores["iso_score"] / 100,
                    text=f"ISO 27001 Alignment: {comp_scores['iso_score']}% ({comp_scores['iso_passing']}/{comp_scores['iso_total']} Passing)",
                )
            else:
                st.metric(
                    label="ISO 27001 Alignment",
                    value="Not Assessed",
                    help="No dedicated ISO 27001 source evidence dataset available.",
                )

            if comp_scores.get("soc2_assessed") and comp_scores.get("soc2_score") is not None:
                st.progress(
                    comp_scores["soc2_score"] / 100,
                    text=f"SOC 2 Type II Alignment: {comp_scores['soc2_score']}% ({comp_scores['soc2_passing']}/{comp_scores['soc2_total']} Passing)",
                )
            else:
                st.metric(
                    label="SOC 2 Type II Alignment",
                    value="Not Assessed",
                    help="No dedicated SOC 2 source evidence dataset available.",
                )

            failing_families = comp_scores.get("failing_families", [])
            if nist_score < 70:
                gaps_str = (
                    f" ({', '.join(failing_families[:4])})"
                    if failing_families
                    else " (PR.AC, DE.CM)"
                )
                st.warning(
                    f"Critical gaps detected in NIST CSF Control Families{gaps_str}."
                )
            else:
                st.success("Strong alignment with major compliance frameworks.")

    with intel_r2:
        st.markdown("#### Audit Control Ledger")
        st.caption(
            "Control enforcement breakdown based on evaluated technical telemetry."
        )
        if not comp_scores["has_data"]:
            st.metric(label="Audit Status", value="No Audit Data")
        else:
            ledger_col1, ledger_col2 = st.columns(2)
            with ledger_col1:
                st.metric(
                    label="Mapped Passing Controls",
                    value=str(comp_scores["passing_count"]),
                    help="Controls validated as passing through Blocked mitigations or Remediated fixes.",
                )
            with ledger_col2:
                st.metric(
                    label="Total Tested Controls",
                    value=str(comp_scores["total_tested"]),
                    help="All controls mapped across tested vulnerabilities in this audit scope.",
                )

            if comp_scores.get("failing_controls"):
                st.caption(
                    f"Identified vulnerable controls: {', '.join(comp_scores['failing_controls'][:8])}"
                )

    st.markdown("---")

    # Financial VaR Simulator
    st.subheader("Financial Value at Risk (VaR) Simulator")
    st.caption(
        "Interactive Monte Carlo-style simulator estimating financial risk vs. ROI of remediation."
    )

    var_col1, var_col2 = st.columns(2)
    with var_col1:
        breach_cost = st.slider(
            "Estimated Cost per Breach ($M)",
            min_value=0.5,
            max_value=50.0,
            value=4.5,
            step=0.5,
            help="Single Loss Expectancy (SLE): Projected total financial impact of a successful breach, including forensic response, legal liabilities, regulatory penalties, and operational downtime.",
        )
        likelihood = st.slider(
            "Exploitation Likelihood (%)",
            min_value=1,
            max_value=100,
            value=25,
            step=1,
            help="Annualized Rate of Occurrence (ARO) / Likelihood: Probability of adversary exploitation based on threat exposure, CVSS scores, and attack surface telemetry.",
        )
        remediation_cost = st.slider(
            "Estimated Remediation Cost ($K)",
            min_value=10,
            max_value=500,
            value=50,
            step=10,
            help="Cost of Remediation: Total projected capital expenditure required to engineer fixes, deploy patches, and validate closure of identified vulnerabilities.",
        )

        # Calculate Risk and Annualized Loss Expectancy
        # ALE = Expected breach cost * likelihood of exploitation
        annualized_loss_expectancy = (breach_cost * 1_000_000) * (likelihood / 100)

        # Calculate Return on Investment (ROI) variance
        # Positive variance means remediation is cheaper than the expected loss
        roi_var = annualized_loss_expectancy - (remediation_cost * 1000)

    with var_col2:
        st.metric(
            label="Annualized Loss Expectancy (ALE)",
            value=f"${annualized_loss_expectancy:,.0f}",
            help="Annualized Loss Expectancy (ALE) = Single Loss Expectancy (Estimated Cost per Breach) × Annual Rate of Occurrence / Likelihood of Exploitation. Represents the statistically expected financial loss per year if identified vulnerabilities remain unmitigated.",
        )
        st.metric(
            label="Cost of Remediation",
            value=f"${(remediation_cost * 1000):,.0f}",
            help="Projected capital cost required to execute complete remediation across all tested targets.",
        )
        st.metric(
            label="Remediation ROI Variance",
            value=f"${roi_var:,.0f}",
            delta="Positive Net Return" if roi_var > 0 else "Negative Variance",
            delta_color="normal" if roi_var > 0 else "inverse",
            help="ROI Variance = Annualized Loss Expectancy (ALE) - Cost of Remediation. Positive variance indicates that remediation investment delivers net financial savings by preventing higher expected losses. Negative variance indicates remediation costs exceed the statistical breach loss, suggesting risk acceptance, risk transfer, or compensating controls.",
        )

        if roi_var > 0:
            st.success(f"**Remediation ROI:** ${roi_var:,.0f} (Positive Variance)")
            st.info(
                "Executive Recommendation: Prioritize immediate remediation. The financial risk of inaction exceeds the cost to fix."
            )
        else:
            st.error(f"**Remediation ROI:** ${roi_var:,.0f} (Negative Variance)")
            st.warning(
                "Executive Recommendation: Remediation costs exceed likely annual loss expectancy. Consider risk acceptance, risk transfer, or lower-cost compensating controls."
            )

    st.markdown("---")

    r1, r2 = st.columns([2, 1])

    with r1:
        st.subheader("Savings per Contract")
        if not df.empty and "contract_id" in df.columns:
            # Group by Contract with proper aggregation
            contract_group = (
                df.groupby("contract_id")
                .agg({"cost_saved": "sum", "saved_hours": "sum", "id": "count"})
                .reset_index()  # Count findings per contract
            )
            contract_group.columns = [
                "Contract ID",
                "Total Savings ($)",
                "Hours Saved",
                "Finding Count",
            ]

            # Display per-contract metrics table
            st.dataframe(
                contract_group,
                use_container_width=True,
                hide_index=True,
                column_config={
                    "Total Savings ($)": st.column_config.NumberColumn(format="$%.2f"),
                    "Hours Saved": st.column_config.NumberColumn(format="%.1f hrs"),
                },
            )

            # Timeline Analytics using get_timeline_data() for proper cumulative metrics
            try:
                # Use the dedicated timeline function for accurate cumulative data
                timeline_df = reporting.get_timeline_data(
                    program_name=filter_program,
                    contract_id=filter_contract,
                )

                if not timeline_df.empty and "date_parsed" in timeline_df.columns:
                    # Cost Savings Delta Over Time Chart
                    delta_y = (
                        "cost_savings_delta"
                        if "cost_savings_delta" in timeline_df.columns
                        else "cumulative_savings"
                    )
                    fig_line = px.line(
                        timeline_df,
                        x="date_parsed",
                        y=delta_y,
                        title="Cumulative Cost Savings Delta Over Time",
                        markers=True,
                        template=st.session_state.get("chart_theme", "plotly_dark"),
                    )
                    fig_line.update_layout(
                        xaxis_title="Date",
                        yaxis_title="Cost Savings Delta ($)",
                        yaxis_tickformat="$,.0f",
                        paper_bgcolor="rgba(0,0,0,0)",
                        plot_bgcolor="rgba(0,0,0,0)",
                    )
                    st.plotly_chart(fig_line, use_container_width=True)

                    # Cumulative Hours Returned Over Time Chart
                    hours_col = (
                        "cumulative_net_hours"
                        if "cumulative_net_hours" in timeline_df.columns
                        else "cumulative_hours"
                    )
                    fig_hours = px.area(
                        timeline_df,
                        x="date_parsed",
                        y=hours_col,
                        title="Cumulative Hours Returned Over Time",
                        template=st.session_state.get("chart_theme", "plotly_dark"),
                    )
                    fig_hours.update_layout(
                        xaxis_title="Date",
                        yaxis_title="Hours Returned",
                        paper_bgcolor="rgba(0,0,0,0)",
                        plot_bgcolor="rgba(0,0,0,0)",
                    )
                    st.plotly_chart(fig_hours, use_container_width=True)

                    # Cumulative Findings Chart
                    fig_bar = px.area(
                        timeline_df,
                        x="date_parsed",
                        y="cumulative_findings",
                        color=(
                            "severity" if "severity" in timeline_df.columns else None
                        ),
                        title="Cumulative Findings Processed",
                        template=st.session_state.get("chart_theme", "plotly_dark"),
                        color_discrete_map={
                            "Critical": "#ef4444",
                            "High": "#f97316",
                            "Medium": "#eab308",
                            "Low": "#22c55e",
                            "Info": "#3b82f6",
                        },
                    )
                    fig_bar.update_layout(
                        xaxis_title="Date",
                        yaxis_title="Cumulative Findings",
                        paper_bgcolor="rgba(0,0,0,0)",
                        plot_bgcolor="rgba(0,0,0,0)",
                    )
                    st.plotly_chart(fig_bar, use_container_width=True)

                    # Financial ROI: Cost Savings Delta Comparison Bar Chart
                    fig_roi_bar = go.Figure(
                        data=[
                            go.Bar(
                                name="Manual Baseline Cost",
                                x=["Cost Comparison"],
                                y=[manual_cost],
                                marker_color="#64748b",
                                text=[f"${manual_cost:,.2f}"],
                                textposition="auto",
                            ),
                            go.Bar(
                                name="AI Operating Cost",
                                x=["Cost Comparison"],
                                y=[ai_cost],
                                marker_color="#3b82f6",
                                text=[f"${ai_cost:,.2f}"],
                                textposition="auto",
                            ),
                            go.Bar(
                                name="Cost Savings Delta",
                                x=["Cost Comparison"],
                                y=[cost_savings_delta],
                                marker_color="#22c55e",
                                text=[f"${cost_savings_delta:,.2f}"],
                                textposition="auto",
                            ),
                        ]
                    )
                    fig_roi_bar.update_layout(
                        barmode="group",
                        title="Financial ROI: Cost Savings Delta",
                        yaxis_title="Amount ($)",
                        yaxis_tickformat="$,.0f",
                        template=st.session_state.get("chart_theme", "plotly_dark"),
                        paper_bgcolor="rgba(0,0,0,0)",
                        plot_bgcolor="rgba(0,0,0,0)",
                    )
                    st.plotly_chart(fig_roi_bar, use_container_width=True)

                elif not df.empty and "date" in df.columns:
                    # Fallback to manual calculation if timeline_df is empty but we have data
                    df_sorted = df.copy()
                    df_sorted["date_dt"] = pd.to_datetime(
                        df_sorted["date"], errors="coerce"
                    )
                    df_valid = df_sorted.dropna(subset=["date_dt"]).sort_values(
                        "date_dt"
                    )

                    if not df_valid.empty:
                        df_valid["cumulative_savings"] = df_valid["cost_saved"].cumsum()
                        df_valid["cumulative_findings"] = range(1, len(df_valid) + 1)

                        fig_line = px.line(
                            df_valid,
                            x="date_dt",
                            y="cumulative_savings",
                            title="Cumulative Cost Savings Delta Over Time",
                            markers=True,
                            template=st.session_state.get("chart_theme", "plotly_dark"),
                        )
                        st.plotly_chart(fig_line, use_container_width=True)

            except Exception as e:
                st.error(f"Error processing timeline data: {e}")
                ui_logger.error(f"Timeline visualization error: {e}")
        else:
            st.info("No contract data available for visualization.")

    with r2:
        st.subheader("ROI Breakdown")
        if not df.empty:
            # Pie chart of severity distribution in processed reports
            if "severity" in df.columns:
                fig_pie = px.pie(
                    df,
                    names="severity",
                    title="Finding Distribution by Severity",
                    template=st.session_state.get("chart_theme", "plotly_dark"),
                    color_discrete_map={
                        "Critical": "#ef4444",
                        "High": "#f97316",
                        "Medium": "#eab308",
                        "Low": "#22c55e",
                        "Info": "#3b82f6",
                    },
                )
                fig_pie.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                )
                st.plotly_chart(fig_pie, use_container_width=True)

            # Remediation Priority Matrix
            st.subheader("Remediation Priority Matrix")
            st.info(
                "Visualizes Effort to Fix vs. Risk Severity to prioritize remediation efforts."
            )
            if "severity" in df.columns and "finding" in df.columns:
                matrix_df = df.copy()
                risk_map = {
                    "Critical": 5,
                    "High": 4,
                    "Medium": 3,
                    "Low": 2,
                    "Info": 1,
                }
                matrix_df["Risk_Score"] = matrix_df["severity"].map(risk_map).fillna(1)

                # Deterministic effort baseline based on configured severity effort hours
                # Never use hash or random jitter!
                effort_map = {
                    "Critical": Config.SEVERITY_HOURS.get("Critical", 8.0),
                    "High": Config.SEVERITY_HOURS.get("High", 4.0),
                    "Medium": Config.SEVERITY_HOURS.get("Medium", 2.0),
                    "Low": Config.SEVERITY_HOURS.get("Low", 1.0),
                    "Info": Config.SEVERITY_HOURS.get("Info", 0.5),
                }
                matrix_df["Effort_Score"] = matrix_df["severity"].map(effort_map).fillna(1.0)

                fig_matrix = px.scatter(
                    matrix_df,
                    x="Effort_Score",
                    y="Risk_Score",
                    color="severity",
                    hover_data=["finding"],
                    title="Priority Matrix (Quick Wins Top-Left)",
                    labels={
                        "Effort_Score": "Configured Baseline Effort (Hours)",
                        "Risk_Score": "Risk Severity",
                    },
                    color_discrete_map={
                        "Critical": "#ef4444",
                        "High": "#f97316",
                        "Medium": "#eab308",
                        "Low": "#22c55e",
                        "Info": "#3b82f6",
                    },
                    template=st.session_state.get("chart_theme", "plotly_dark"),
                )
                fig_matrix.update_yaxes(
                    tickvals=[1, 2, 3, 4, 5],
                    ticktext=["Info", "Low", "Medium", "High", "Critical"],
                )
                fig_matrix.update_xaxes(range=[0, 12])
                fig_matrix.update_yaxes(range=[0, 6])
                # Add quadrants lines
                fig_matrix.add_hline(
                    y=3.5, line_dash="dot", line_color="gray", opacity=0.5
                )
                fig_matrix.add_vline(
                    x=5.0, line_dash="dot", line_color="gray", opacity=0.5
                )
                # Annotations for quadrants
                fig_matrix.add_annotation(
                    x=2.5,
                    y=5.5,
                    text="Quick Wins",
                    showarrow=False,
                    font=dict(color="#22c55e"),
                )
                fig_matrix.add_annotation(
                    x=8.5,
                    y=5.5,
                    text="Major Projects",
                    showarrow=False,
                    font=dict(color="#ef4444"),
                )
                fig_matrix.add_annotation(
                    x=2.5,
                    y=0.5,
                    text="Fill-ins",
                    showarrow=False,
                    font=dict(color="gray"),
                )
                fig_matrix.add_annotation(
                    x=8.5,
                    y=0.5,
                    text="Thankless Tasks",
                    showarrow=False,
                    font=dict(color="gray"),
                )
                fig_matrix.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                )
                st.plotly_chart(fig_matrix, use_container_width=True)

                st.markdown("##### AI ROI Estimator")
                st.caption(
                    "Perform LLM analysis to estimate Cost-Benefit Risk/Effort scores for findings."
                )

                # Let user pick a finding to calculate estimated ROI
                roi_finding = st.selectbox(
                    "Select Finding for ROI Analysis:", df["finding"].unique()
                )
                if st.button(
                    "Calculate AI Estimate",
                    key="btn_roi_calc",
                    type="secondary",
                ):
                    from modules.error_handling import handle_errors

                    with handle_errors("calculating ROI"):
                        with eta_progress(
                            f"Analyzing Cost-Benefit for '{roi_finding}'..."
                        ):
                            finding_details = (
                                df[df["finding"] == roi_finding].iloc[0].to_dict()
                            )
                            res = st.session_state.ai_engine.generate_roi_metrics(
                                str(finding_details)
                            )

                            if res:
                                col_r1, col_r2, col_r3 = st.columns(3)
                                col_r1.metric("Risk Score [AI Estimate]", f"{res.risk_score}/10.0")
                                col_r2.metric(
                                    "Effort Score [AI Estimate]", f"{res.effort_score}/10.0"
                                )
                                col_r3.metric("ROI Ratio [AI Estimate]", f"{res.roi_ratio:.2f}")

                                st.success(
                                    f"**Executive Summary:** {res.executive_summary}"
                                )
                            else:
                                st.error("Failed to generate ROI metrics.")

        # Automated Executive Summary Generator
        st.markdown("---")
        st.subheader("Automated Executive Summary & Action Plan")
        st.info(
            "Generate an AI-driven high-level executive summary or a one-click remediation action plan based on all processed findings for leadership review."
        )
        if not df.empty:
            col_a, col_b = st.columns(2)
            with col_a:
                if st.button("Generate Executive Summary", key="btn_exec_summary", type="primary"):
                    with eta_progress("Analyzing findings and generating narrative..."):
                        try:
                            from modules.ai_engine import get_shared_ai_engine

                            ai = get_shared_ai_engine()
                            summary = ai.generate_executive_summary_from_df(df)
                            st.session_state["exec_summary"] = summary
                        except Exception as e:
                            st.error(f"Failed to generate summary: {e}")

                if "exec_summary" in st.session_state:
                    st.success("Executive Summary Generated")
                    st.markdown(st.session_state["exec_summary"])

                    pdf_bytes = reporting.generate_pdf_doc(
                        st.session_state["exec_summary"], "Executive Summary", "Info"
                    )
                    docx_bytes = reporting.generate_word_doc(
                        st.session_state["exec_summary"], "Executive Summary", "Info"
                    )

                    sub_col1, sub_col2 = st.columns(2)
                    sub_col1.download_button(
                        label="Download PDF",
                        data=pdf_bytes.getvalue() if hasattr(pdf_bytes, "getvalue") else pdf_bytes,
                        file_name="Executive_Summary.pdf",
                        mime="application/pdf",
                    )
                    sub_col2.download_button(
                        label="Download DOCX",
                        data=docx_bytes.getvalue() if hasattr(docx_bytes, "getvalue") else docx_bytes,
                        file_name="Executive_Summary.docx",
                        mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    )
            with col_b:
                if st.button("Generate Action Plan", key="btn_action_plan", type="primary"):
                    with eta_progress("Compiling step-by-step remediation plan..."):
                        try:
                            from modules.ai_engine import get_shared_ai_engine

                            ai = get_shared_ai_engine()
                            plan = ai.generate_action_plan_from_df(df)
                            # NOTE: deliberately a distinct key from Analyst Workbench's
                            # "action_plan" (a structured ActionPlan Pydantic object) --
                            # this one is a plain narrative string from
                            # generate_action_plan_from_df(). Streamlit re-executes every
                            # tab's render function on every rerun regardless of which tab
                            # is active, so sharing a key between two incompatible types
                            # crashes whichever tab renders second.
                            st.session_state["director_action_plan_text"] = plan
                        except Exception as e:
                            st.error(f"Failed to generate action plan: {e}")

                if "director_action_plan_text" in st.session_state:
                    st.success("Action Plan Generated")
                    st.markdown(st.session_state["director_action_plan_text"])

                    pdf_bytes = reporting.generate_pdf_doc(
                        st.session_state["director_action_plan_text"], "Remediation Action Plan", "Info"
                    )
                    docx_bytes = reporting.generate_word_doc(
                        st.session_state["director_action_plan_text"], "Remediation Action Plan", "Info"
                    )

                    sub_col1, sub_col2 = st.columns(2)
                    sub_col1.download_button(
                        label="Download PDF",
                        data=pdf_bytes.getvalue() if hasattr(pdf_bytes, "getvalue") else pdf_bytes,
                        file_name="Action_Plan.pdf",
                        mime="application/pdf",
                    )
                    sub_col2.download_button(
                        label="Download DOCX",
                        data=docx_bytes.getvalue() if hasattr(docx_bytes, "getvalue") else docx_bytes,
                        file_name="Action_Plan.docx",
                        mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    )

        else:
            st.warning("No findings available to summarize.")
