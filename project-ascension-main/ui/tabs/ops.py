"""
Project ASCENSION | Live Operations (Swarm) Dashboard Tab.

This module encapsulates the core operational interface for analysts. It acts as the
nerve center for the entire platform, consolidating data ingestion, automated
remediation (Swarm Mode), and remediation-status tracking into a single unified view.

Key subsystem integrations include:
1. Universal Parser Engine: Automatically identifies, parses, and normalizes scan file
   outputs from supported security tools (Nmap, Nessus, Burp Suite, ZAP).
2. Swarm Mode (Automated Remediation): An orchestration layer that batches multiple
   high-severity vulnerabilities and dispatches them to the AI Engine for parallel,
   context-aware remediation report generation.
3. Scan Data Matrix: A highly interactive, editable DataFrame that serves as the single
   source of truth for the engagement's current state, allowing analysts to manually
   toggle finding statuses (Tested, Exploited, Blocked, Remediated).
4. Mission Impact Analytics: Provides real-time telemetry, visual gauges of defensive
   efficacy, and data export to JSON/CSV.

Note: Live/"Live Fire" exploit execution and its auto-healing loop
(`_archive/modules/exploit_runner.py`) is intentionally excluded from the active
application and is not wired into this tab — see `Purpose.md` section "Implementation
Notes" for the security/liability/scope rationale.
"""

import html
import time
from typing import Any, Dict, Tuple, Union

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from modules import bridge, parsers, reporting
from modules.config import Config
from modules.error_handling import handle_errors
from modules.logger import get_ui_logger

# Initialize UI logger for Live Ops tab
ui_logger = get_ui_logger()

# Palette constants (master theme) used by the Plotly gauges and feed status chips.
_C_CRIT = "#e5484d"
_C_HIGH = "#f0883e"
_C_MED = "#4d9be6"
_C_LOW = "#3fb68b"
_C_MUTE = "#8a919c"
_C_TEXT = "#e7e9ee"
_MONO = "'JetBrains Mono','Cascadia Mono','Cascadia Code',Consolas,monospace"

_FEED_STATUS_COLORS = {
    "BLOCKED": _C_LOW,
    "REMEDIATED": _C_LOW,
    "BYPASSED": _C_CRIT,
    "ALERT": _C_HIGH,
    "DETECTED": _C_MED,
}


def _section(title: str, meta: str = "") -> None:
    """Render a hairline-underlined section header (title left, mono meta right)."""
    meta_html = f"<span>{meta}</span>" if meta else ""
    st.markdown(
        f'<div class="pp-h" style="margin-top:.35rem"><b>{html.escape(title)}</b>{meta_html}</div>',
        unsafe_allow_html=True,
    )


def _label(text: str) -> None:
    """Render a small uppercase tracked sub-label."""
    st.markdown(
        '<div style="font-size:.64rem;font-weight:700;letter-spacing:.12em;text-transform:uppercase;'
        f'color:var(--mute);margin:.7rem 0 .4rem">{html.escape(text)}</div>',
        unsafe_allow_html=True,
    )


def _stat_strip(items) -> None:
    """Render a dense KPI strip. items: list of (label, value, note)."""
    cells = "".join(
        f"<div><small>{html.escape(str(lbl))}</small><b>{html.escape(str(val))}</b>"
        + (f"<i>{html.escape(str(note))}</i>" if note else "")
        + "</div>"
        for lbl, val, note in items
    )
    st.markdown(
        f'<div class="pp-stats" style="grid-template-columns:repeat({len(items)},1fr);margin-bottom:.4rem">{cells}</div>',
        unsafe_allow_html=True,
    )


def _feed_table_html(rows) -> str:
    """Build a compact hairline HTML table for the real-time activity feed."""
    body = []
    for r in rows:
        status = str(r["Status"])
        color = _FEED_STATUS_COLORS.get(status, _C_MUTE)
        raw_ts = str(r["Time"])
        short_ts = f"{raw_ts[5:10]} {raw_ts[11:19]}" if len(raw_ts) >= 19 and raw_ts[10] == "T" else raw_ts
        body.append(
            "<tr>"
            f'<td title="{html.escape(raw_ts)}" style="font-family:{_MONO};font-size:.7rem;color:var(--mute);white-space:nowrap">{html.escape(short_ts)}</td>'
            f'<td style="color:var(--text)">{html.escape(str(r["Event"]))}</td>'
            f'<td><span style="display:inline-block;border:1px solid {color};color:{color};border-radius:2px;'
            f'padding:.05rem .4rem;font-size:.62rem;font-weight:700;letter-spacing:.08em;font-family:{_MONO}">'
            f"{html.escape(status)}</span></td>"
            f'<td style="color:var(--mute);font-size:.74rem">{html.escape(str(r["Source"]))}</td>'
            "</tr>"
        )
    return (
        '<div style="max-height:340px;overflow-y:auto;border:1px solid var(--line);background:var(--inset)">'
        '<table class="pp-tbl"><thead><tr><th>Time</th><th>Event</th><th>Status</th><th>Source</th></tr></thead>'
        f'<tbody>{"".join(body)}</tbody></table></div>'
    )


def render_ops_tab() -> None:
    """Render the primary Live Operations (Swarm) dashboard within the Streamlit interface.

    This function is the architectural cornerstone of the operational UI. It provisions
    and coordinates five critical interaction zones:

    1. Vulnerability & Log Ingestion Hub: A drag-and-drop intake zone that intercepts
       files, performs initial validation against configurable size constraints, and
       routes them to the Universal Parser Engine. Valid data is injected into the
       global timeline and scan_data state.
    2. Swarm Mode Matrix: An automated orchestration layer where analysts can select
       batches of high-risk vulnerabilities and dispatch them asynchronously to the AI
       engine to dynamically author extensive remediation playbooks.
    3. Mutable Scan Data Grid: A real-time, interactive table enabling analysts to
       pivot on findings and manually assert state changes (e.g., migrating a finding
       from 'Tested' to 'Exploited').
    4. Telemetry & Export Suite: A visual metrics component rendering attack efficacy
       pie charts and offering instant data export to JSON/CSV.

    Note: Live exploit execution ("Live Fire" mode, `_archive/modules/exploit_runner.py`)
    is intentionally excluded from the active application and is not wired into this tab.

    Returns:
        None

    Raises:
        Exception: Integrates global exception handling via `handle_errors` contexts
            to trap parsing failures, API timeouts, or exploit execution crashes,
            ensuring the UI remains stable and actionable.
    """
    # 3:2 split: the right column holds the gauge, metrics and activity-feed table, which need the width.
    col1, col2 = st.columns([3, 2])

    with col1:
        _section(
            "Ingestion",
            "NMAP / NESSUS / BURP / ZAP / MORE",
        )
        st.caption("Drop scanner outputs here to parse them and add them to the Swarm Matrix.")
        f = st.file_uploader(
            "Select Scanner Logs",
            type=["xml", "json", "jsonl", "txt", "log", "csv", "pot"],
            accept_multiple_files=True,
            help="Supported: Nmap, Nessus, Burp Suite, ZAP, Nuclei, OpenVAS, Metasploit, Cobalt Strike, Clio, and more.",
            label_visibility="collapsed"
        )

        if f:
            # Normalize to a list to handle both single and multiple file uploads
            files = f if isinstance(f, list) else [f]
            file_sig = tuple((uf.name, uf.size) for uf in files)

            # Prevent re-parsing on script reruns to preserve user status modifications
            if st.session_state.get("_last_uploaded_files_sig") != file_sig:
                all_dfs = []
                for uploaded_file in files:
                    if uploaded_file.size > Config.MAX_SCAN_FILE_SIZE:
                        st.error(
                            f"File '{uploaded_file.name}' too large ({uploaded_file.size / (1024 * 1024):.1f} MB). Maximum: {Config.MAX_SCAN_FILE_SIZE / (1024 * 1024):.0f}MB."
                        )
                        continue

                    try:
                        content = uploaded_file.getvalue().decode("utf-8")
                    except UnicodeDecodeError:
                        content = uploaded_file.getvalue().decode("iso-8859-1")

                    with handle_errors(f"parsing {uploaded_file.name}"):
                        with st.spinner(f"Parsing {uploaded_file.name}..."):
                            df_parsed, source_tool, warnings, clio_data = parsers.route_and_parse(
                                uploaded_file.name, content
                            )
                            for w in warnings:
                                st.warning(w)

                            if not df_parsed.empty:
                                all_dfs.append(df_parsed)
                                st.toast(
                                    f"Parsed {len(df_parsed)} findings from {uploaded_file.name} ({source_tool})"
                                )

                if all_dfs:
                    combined_df = pd.concat(all_dfs, ignore_index=True)
                    if "Status" not in combined_df.columns:
                        combined_df["Status"] = "Tested"

                    # Assign stable finding IDs
                    if "Finding_ID" not in combined_df.columns:
                        combined_df["Finding_ID"] = [f"FND-{i+1:04d}" for i in range(len(combined_df))]

                    # Retain user status edits if findings are re-uploaded
                    if (
                        not st.session_state.scan_data.empty
                        and "Status" in st.session_state.scan_data.columns
                    ):
                        # Keyed by either the stable Finding_ID (preferred) or a
                        # (Host, Finding) composite fallback key for older scans
                        # that predate Finding_ID assignment.
                        status_map: Dict[Union[str, Tuple[Any, Any]], Any] = {}
                        for _, r in st.session_state.scan_data.iterrows():
                            if "Finding_ID" in r and pd.notna(r["Finding_ID"]):
                                status_map[str(r["Finding_ID"])] = r["Status"]
                            status_map[(r["Host"], r["Finding"])] = r["Status"]

                        def _resolve_status(row):
                            fid = str(row.get("Finding_ID", ""))
                            if fid in status_map:
                                return status_map[fid]
                            return status_map.get((row["Host"], row["Finding"]), row.get("Status", "Tested"))

                        combined_df["Status"] = combined_df.apply(_resolve_status, axis=1)

                    st.session_state.scan_data = combined_df
                    st.session_state["_last_uploaded_files_sig"] = file_sig

                    from ui.app import auto_save_session

                    auto_save_session()

                    comp_engine = st.session_state.get("compliance_engine")
                    if reporting.generate_pentest_dashboard(
                        combined_df,
                        [],
                        st.session_state.program_name,
                        st.session_state.contract_id,
                        compliance_engine=comp_engine,
                    ):
                        st.toast("Pentest Dashboard Updated!")

                    reporting.generate_director_dashboard(
                        program_name=st.session_state.program_name,
                        contract_id=st.session_state.contract_id,
                        scan_df=combined_df,
                    )

                    reporting.generate_warroom_dashboard(
                        combined_df,
                        st.session_state.get("_live_feed_cache", []),
                        program_name=st.session_state.program_name,
                        contract_id=st.session_state.contract_id,
                    )

                    st.success(
                        f"Successfully loaded {len(combined_df)} findings from {len(files)} file(s)."
                    )
                elif files:
                    st.session_state["_last_uploaded_files_sig"] = file_sig
                    st.warning(
                        "No findings were extracted from the uploaded file(s). Check format compatibility."
                    )

        # Reset / Clear buttons for scan intake
        btn_c1, btn_c2 = st.columns(2)
        with btn_c1:
            if st.button("Re-parse Uploads", key="btn_reset_upload_sig"):
                st.session_state["_last_uploaded_files_sig"] = None
                st.toast("Upload cache cleared. Files will re-parse on next submission.")
        with btn_c2:
            if not st.session_state.scan_data.empty:
                if st.button("Clear Ingested Findings", key="btn_clear_findings_data"):
                    st.session_state.scan_data = pd.DataFrame()
                    st.session_state["_last_uploaded_files_sig"] = None
                    st.rerun()

        # --- SWARM MODE UI ---
        if not st.session_state.scan_data.empty:
            df = st.session_state.scan_data
            # Filter for High/Critical to save time
            high_risk = df[df["Severity"].isin(["High", "Critical"])]
            _section("Swarm Mode", f"BATCH PROCESSING &middot; {len(high_risk)} HIGH RISK")

            # Stable finding ID options
            options = []
            fid_map = {}
            for idx, row in high_risk.iterrows():
                fid = str(row.get("Finding_ID", f"FND-{idx+1:04d}"))
                label = f"[{fid}] {row['Host']} | {row['Finding']}"
                options.append(label)
                fid_map[label] = fid

            selected_swarm = st.multiselect(
                f"Select Targets for Auto-Remediation ({len(options)} High Risk Detected)",
                options,
                default=options[:3] if len(options) > 0 else [],
                help="Select multiple findings to generate reports in parallel using Swarm mode",
            )

            if st.button(
                f"Engage Swarm ({len(selected_swarm)} Targets)",
                key="btn_engage_swarm",
                type="primary",
            ):
                if not selected_swarm:
                    st.warning("No targets selected.")
                else:
                    progress_bar = st.progress(
                        0, text="Initializing Swarm batch processing..."
                    )
                    status_placeholder = st.empty()
                    success_count = 0
                    fail_count = 0

                    for i, target_str in enumerate(selected_swarm):
                        pct = (i + 1) / len(selected_swarm)
                        target_fid = fid_map.get(target_str)
                        target_label = target_str[:40]
                        progress_bar.progress(
                            pct,
                            text=f"Processing {i + 1}/{len(selected_swarm)}: {target_label}...",
                        )

                        with status_placeholder.status(
                            f"Processing Target ({i + 1}/{len(selected_swarm)}): {target_str}",
                            expanded=True,
                        ) as status_box:
                            matched_rows = df[df["Finding_ID"] == target_fid] if target_fid and "Finding_ID" in df.columns else pd.DataFrame()
                            if matched_rows.empty:
                                # Fallback lookup by matching display string parts
                                try:
                                    raw = target_str.split("] ", 1)[-1]
                                    h, f_name = raw.split(" | ", 1)
                                    matched_rows = df[(df["Host"] == h) & (df["Finding"] == f_name)]
                                except Exception:
                                    matched_rows = pd.DataFrame()

                            if matched_rows.empty:
                                ui_logger.error(
                                    f"Finding not found: {target_str}"
                                )
                                status_box.write(
                                    "Error: Finding no longer exists in data."
                                )
                                status_box.update(state="error")
                                fail_count += 1
                                continue

                            row = matched_rows.iloc[0]
                            host = str(row["Host"])
                            finding_name = str(row["Finding"])

                            try:
                                status_box.write(
                                    "Analyzing finding details and proof..."
                                )
                                context = f"Host: {row['Host']}\nService: {row['Service']}\nProof:\n{row['Details']}"

                                status_box.write(
                                    "Generating remediation report..."
                                )
                                raw_report = st.session_state.ai_engine.generate_report(
                                    finding_name,
                                    row["Severity"],
                                    context,
                                    temperature=st.session_state.get(
                                        "ai_temp", 0.3
                                    ),
                                )

                                if not raw_report or not raw_report.strip():
                                    raise ValueError(
                                        "AI Engine returned empty report content."
                                    )

                                # Clearly label AI-generated output as draft requiring analyst validation
                                report = f"# [DRAFT - REQUIRES ANALYST VALIDATION]\n\n{raw_report}"

                                status_box.write("Saving report to Vault...")
                                saved = reporting.save_report(
                                    st.session_state.program_name,
                                    st.session_state.contract_id,
                                    finding_name,
                                    row["Severity"],
                                    report,
                                )

                                if not saved:
                                    raise RuntimeError(
                                        "Database transaction failed to save report."
                                    )

                                # Update finding status in scan data to Remediated
                                if target_fid and "Finding_ID" in st.session_state.scan_data.columns:
                                    mask = st.session_state.scan_data["Finding_ID"] == target_fid
                                else:
                                    mask = (
                                        st.session_state.scan_data["Host"] == host
                                    ) & (
                                        st.session_state.scan_data["Finding"]
                                        == finding_name
                                    )
                                st.session_state.scan_data.loc[
                                    mask, "Status"
                                ] = "Remediated"

                                # Log activity to live feed
                                is_demo = st.session_state.get("demo_mode", False)
                                bridge.add_event(
                                    event_type=f"Actions on Objectives: Swarm Remediated {finding_name[:40]}",
                                    detail=f"Host: {host} | Sev: {row['Severity']}",
                                    status="REMEDIATED",
                                    source="[DEMO] Swarm Mode" if is_demo else "Swarm Mode",
                                )

                                status_box.update(
                                    label=f"Completed: {finding_name}",
                                    state="complete",
                                    expanded=False,
                                )
                                success_count += 1

                            except Exception as item_err:
                                ui_logger.error(
                                    f"Swarm error for {target_str}: {item_err}"
                                )
                                status_box.write(f"Error: {item_err}")
                                status_box.update(
                                    label=f"Failed: {finding_name}",
                                    state="error",
                                    expanded=True,
                                )
                                fail_count += 1

                    progress_bar.progress(
                        1.0,
                        text=f"Swarm Complete: {success_count} succeeded, {fail_count} failed.",
                    )
                    from ui.app import auto_save_session

                    auto_save_session()

                    if fail_count == 0:
                        st.success(
                            f"Swarm Complete: All {success_count} reports generated and saved to Vault."
                        )
                    else:
                        st.warning(
                            f"Swarm Finished: {success_count} succeeded, {fail_count} failed."
                        )

                    st.rerun()

            # REQ: Show CVSS mapped to controls
            _sev_counts = df["Severity"].astype(str).value_counts()
            _sev_pills = "".join(
                f'<span class="pp-pill {cls}">{_sev_counts.get(name, 0)} {abbr}</span>'
                for name, cls, abbr in (
                    ("Critical", "c", "CRIT"),
                    ("High", "h", "HIGH"),
                    ("Medium", "m", "MED"),
                    ("Low", "l", "LOW"),
                )
                if _sev_counts.get(name, 0)
            )
            st.markdown('<div style="height:.6rem"></div>', unsafe_allow_html=True)
            _section("Scan Data Matrix", f"{len(df)} FINDINGS &nbsp; {_sev_pills}")

            # Use data_editor to allow status updates
            edited_df = st.data_editor(
                st.session_state.scan_data,
                column_config={
                    "Status": st.column_config.SelectboxColumn(
                        "Status",
                        help="Current remediation status",
                        width="small",
                        options=[
                            "Tested",
                            "Exploited",
                            "Blocked",
                            "Remediated",
                        ],
                        required=True,
                    ),
                    "Severity": st.column_config.TextColumn(
                        "Severity", width="small"
                    ),
                    "CVSS": st.column_config.TextColumn(
                        "CVSS Score", help="Base Score (v3/v4)", width="small"
                    ),
                    "Finding": st.column_config.TextColumn(
                        "Vulnerability / CVE", width="medium"
                    ),
                    "Host": st.column_config.TextColumn(
                        "Target Host", width="medium"
                    ),
                    "Details": st.column_config.TextColumn(
                        "Technical Evidence", width="large"
                    ),
                },
                use_container_width=True,
                hide_index=True,
                height=int(min(560, 31 * (len(st.session_state.scan_data) + 1) + 3)),
                key="scan_data_editor",
            )

            # Update session state if changed
            if not edited_df.equals(st.session_state.scan_data):
                st.session_state.scan_data = edited_df.copy()
                from ui.app import auto_save_session

                auto_save_session()

                # Regenerate dashboards with new status
                comp_engine = st.session_state.get("compliance_engine")
                if reporting.generate_pentest_dashboard(
                    edited_df,
                    [],
                    st.session_state.program_name,
                    st.session_state.contract_id,
                    compliance_engine=comp_engine,
                ):
                    st.toast("Pentest Dashboard Updated!")

                # Reuse cached live feed
                if (
                    "_live_feed_cache" not in st.session_state
                    or time.time() - st.session_state.get("_feed_cache_time", 0) > 2
                ):
                    st.session_state["_live_feed_cache"] = bridge.read_live_feed()
                    st.session_state["_feed_cache_time"] = time.time()
                events = st.session_state["_live_feed_cache"]
                if reporting.generate_warroom_dashboard(
                    edited_df,
                    events,
                    st.session_state.program_name,
                    st.session_state.contract_id,
                ):
                    st.toast("War Room Dashboard Updated!")

                if reporting.generate_director_dashboard(
                    program_name=st.session_state.program_name,
                    contract_id=st.session_state.contract_id,
                    scan_df=edited_df,
                ):
                    st.toast("Director Dashboard Updated!")
                st.rerun()

    with col2:
        _section("Mission Impact", "REAL-TIME TELEMETRY")
        is_demo = st.session_state.get("demo_mode", False)
        if is_demo:
            st.caption("DEMO MODE ACTIVE: Displaying simulated engagement telemetry.")

        # Telemetry Feed Controls
        feed_ctrl1, feed_ctrl2 = st.columns([1, 1])
        with feed_ctrl1:
            if st.button("Refresh Feed", key="btn_refresh_live_feed"):
                st.session_state["_live_feed_cache"] = bridge.read_live_feed()
                st.session_state["_feed_cache_time"] = time.time()
                st.toast("Live feed refreshed.")
        with feed_ctrl2:
            auto_refresh = st.checkbox(
                "Auto-refresh", value=st.session_state.get("auto_refresh", True), key="chk_auto_refresh_feed"
            )

        now = time.time()
        if (
            "_live_feed_cache" not in st.session_state
            or (auto_refresh and now - st.session_state.get("_feed_cache_time", 0) > 3)
        ):
            st.session_state["_live_feed_cache"] = bridge.read_live_feed()
            st.session_state["_feed_cache_time"] = now

        logs = st.session_state.get("_live_feed_cache", [])

        # Auto-seed demo events ONLY when Demo Mode is explicitly active
        if is_demo and not logs:
            bridge.add_events_batch([
                {
                    "event_type": "Initial Access: Remote Exploitation",
                    "detail": "Target: 192.168.1.50 (Port 445 SMB)",
                    "status": "BYPASSED",
                    "source": "[DEMO] Metasploit",
                },
                {
                    "event_type": "Defense Evasion: Process Injection",
                    "detail": "Target: 192.168.1.50 (lsass.exe)",
                    "status": "BLOCKED",
                    "source": "[DEMO] Host EDR",
                },
                {
                    "event_type": "Defense Evasion: AMSI Bypass",
                    "detail": "PowerShell memory patch",
                    "status": "BYPASSED",
                    "source": "[DEMO] Cobalt Strike",
                },
                {
                    "event_type": "Actions on Objectives: Credential Harvesting",
                    "detail": "Target: 192.168.1.50 (NTLM Hashes)",
                    "status": "ALERT",
                    "source": "[DEMO] Mimikatz",
                },
                {
                    "event_type": "Actions on Objectives: Lateral Movement",
                    "detail": "Target: 192.168.1.100 (WMI Execution)",
                    "status": "BLOCKED",
                    "source": "[DEMO] Network Firewall",
                },
            ])
            st.session_state["_live_feed_cache"] = bridge.read_live_feed()
            logs = st.session_state["_live_feed_cache"]

        # Defense Effectiveness: Blocked vs. Bypassed Telemetry Metrics
        df_logs = pd.DataFrame(logs) if logs else pd.DataFrame()
        blocked_count = 0
        bypassed_count = 0

        if not df_logs.empty and "status" in df_logs.columns:
            status_series = df_logs["status"].astype(str).str.upper()
            blocked_count = int((status_series == "BLOCKED").sum())
            bypassed_count = int((status_series == "BYPASSED").sum())

        total_mitigations = blocked_count + bypassed_count
        defense_rate = (
            (blocked_count / total_mitigations * 100.0)
            if total_mitigations > 0
            else 0.0
        )

        _label("Defense Effectiveness")
        _stat_strip(
            [
                ("Mitigations Blocked", blocked_count, ""),
                ("Mitigations Bypassed", bypassed_count, ""),
                ("Blocked Rate", f"{defense_rate:.1f}%", ""),
            ]
        )

        # Plotly Gauge: Defense Effectiveness (Blocked vs Bypassed)
        # The title is a normal label above the chart (a Plotly title is clipped in this narrow
        # column); the gauge has a transparent background so it sits on the page.
        _label("Defense Efficacy (Blocked Rate)")
        fig_defense_gauge = go.Figure(
            go.Indicator(
                mode="gauge+number",
                value=defense_rate,
                number={"suffix": "%", "font": {"size": 30, "family": _MONO, "color": _C_TEXT}},
                gauge={
                    "axis": {
                        "range": [0, 100],
                        "tickvals": [0, 50, 100],
                        "tickfont": {"size": 11, "color": _C_MUTE},
                        "tickcolor": "#2a3038",
                    },
                    "bar": {
                        "color": _C_LOW if defense_rate >= 50 else _C_CRIT,
                        "thickness": 0.6,
                    },
                    "bgcolor": "rgba(0, 0, 0, 0)",
                    "bordercolor": "#2a3038",
                    "borderwidth": 1,
                    "steps": [
                        {"range": [0, 50], "color": "rgba(229, 72, 77, 0.2)"},
                        {"range": [50, 100], "color": "rgba(63, 182, 139, 0.2)"},
                    ],
                    "threshold": {
                        "line": {"color": _C_MUTE, "width": 2},
                        "thickness": 0.8,
                        "value": 50.0,
                    },
                },
                domain={"x": [0, 1], "y": [0, 1]},
            )
        )
        fig_defense_gauge.update_layout(
            template=st.session_state.get("chart_theme", "plotly_dark"),
            height=210,
            margin=dict(l=30, r=30, t=10, b=24),
            paper_bgcolor="rgba(0, 0, 0, 0)",
            plot_bgcolor="rgba(0, 0, 0, 0)",
        )
        st.plotly_chart(fig_defense_gauge, use_container_width=True)

        # REQ: Findings Tested vs Exploited
        st.markdown('<div style="height:.4rem"></div>', unsafe_allow_html=True)
        _section("Findings Status", "TESTED VS EXPLOITED")
        if not st.session_state.scan_data.empty:
            df_scan = st.session_state.scan_data
            total_findings = len(df_scan)

            if "Status" in df_scan.columns:
                status_scan_col = df_scan["Status"].astype(str)
                exploited_count = int((status_scan_col == "Exploited").sum())
                f_blocked_count = int((status_scan_col == "Blocked").sum())
                remediated_count = int((status_scan_col == "Remediated").sum())
            else:
                exploited_count = 0
                f_blocked_count = 0
                remediated_count = 0

            exploit_pct = (
                (exploited_count / total_findings * 100.0)
                if total_findings > 0
                else 0.0
            )
            f_blocked_pct = (
                (f_blocked_count / total_findings * 100.0)
                if total_findings > 0
                else 0.0
            )
            remediated_pct = (
                (remediated_count / total_findings * 100.0)
                if total_findings > 0
                else 0.0
            )

            _stat_strip(
                [
                    ("Total Tested", total_findings, ""),
                    ("Exploited", exploited_count, f"{exploit_pct:.1f}%"),
                    ("Blocked", f_blocked_count, f"{f_blocked_pct:.1f}%"),
                    ("Remediated", remediated_count, f"{remediated_pct:.1f}%"),
                ]
            )

            # Gauge showing exploitation success rate
            _label("Exploited vs Blocked Findings")
            fig_gauge = go.Figure(
                go.Indicator(
                    mode="gauge+number+delta",
                    value=exploited_count,
                    number={"font": {"size": 28, "family": _MONO, "color": _C_TEXT}},
                    delta={
                        "reference": f_blocked_count,
                        "relative": False,
                        "position": "bottom",
                        "increasing": {"color": _C_CRIT},
                        "decreasing": {"color": _C_LOW},
                        "font": {"size": 12},
                    },
                    gauge={
                        "axis": {
                            "range": [0, max(1, total_findings)],
                            "tickfont": {"size": 11, "color": _C_MUTE},
                            "tickcolor": "#2a3038",
                        },
                        "bar": {"color": _C_CRIT, "thickness": 0.6},
                        "bgcolor": "rgba(0, 0, 0, 0)",
                        "bordercolor": "#2a3038",
                    "borderwidth": 1,
                        "steps": [
                            {
                                "range": [0, f_blocked_count],
                                "color": "rgba(63, 182, 139, 0.3)",
                            },
                            {
                                "range": [
                                    f_blocked_count,
                                    max(1, f_blocked_count + exploited_count),
                                ],
                                "color": "rgba(229, 72, 77, 0.3)",
                            },
                        ],
                        "threshold": {
                            "line": {"color": _C_MUTE, "width": 2},
                            "thickness": 0.75,
                            "value": max(1, total_findings) / 2.0,
                        },
                    },
                    domain={"x": [0, 1], "y": [0, 1]},
                )
            )
            fig_gauge.update_layout(
                template=st.session_state.get("chart_theme", "plotly_dark"),
                height=230,
                margin=dict(l=30, r=30, t=10, b=10),
                paper_bgcolor="rgba(0, 0, 0, 0)",
                plot_bgcolor="rgba(0, 0, 0, 0)",
            )
            st.plotly_chart(fig_gauge, use_container_width=True)
        else:
            _stat_strip(
                [
                    ("Total Tested", 0, ""),
                    ("Exploited", 0, "0.0%"),
                    ("Blocked", 0, "0.0%"),
                    ("Remediated", 0, "0.0%"),
                ]
            )
            st.markdown(
                '<div class="pp-empty">No scan findings loaded. Ingest scanner logs to populate the status summary.</div>',
                unsafe_allow_html=True,
            )

        # Real-time Activity Feed Display (Initial Access, Defense Evasion, Objectives)
        st.markdown('<div style="height:.4rem"></div>', unsafe_allow_html=True)
        _section("Real-Time Activity Feed", f"{min(len(logs), 10)} OF {len(logs)} EVENTS" if logs else "")
        if logs:
            feed_display_items = []
            for item in logs[:10]:
                ts = item.get("timestamp", "")
                ev = item.get("event", "Unknown Event")
                st_val = str(item.get("status", "DETECTED")).upper()
                src = item.get("source", "System")
                if is_demo and not src.startswith("[DEMO]"):
                    src = f"[DEMO] {src}"
                feed_display_items.append({
                    "Time": ts,
                    "Event": ev,
                    "Status": st_val,
                    "Source": src,
                })
            st.markdown(_feed_table_html(feed_display_items), unsafe_allow_html=True)
        else:
            st.markdown(
                '<div class="pp-empty">No real-time events logged.</div>',
                unsafe_allow_html=True,
            )

    # Findings Data Export Buttons (Native CSV & JSON). Rendered in the left column, under the
    # Scan Data Matrix, so both columns end at a similar height.
    with col1:
        st.markdown('<div style="height:.6rem"></div>', unsafe_allow_html=True)
        _section("Findings Data Export", "CSV / JSON")
        dl_c1, dl_c2 = st.columns(2)

        export_df = (
            st.session_state.scan_data
            if not st.session_state.scan_data.empty
            else pd.DataFrame(
                columns=[
                    "Host",
                    "Port",
                    "Service",
                    "Finding",
                    "Severity",
                    "CVSS",
                    "CVSS_v4",
                    "Details",
                    "Status",
                ]
            )
        )
        csv_data = export_df.to_csv(index=False)
        json_data = export_df.to_json(orient="records", indent=2)

        with dl_c1:
            st.download_button(
                "Download Findings CSV",
                data=csv_data,
                file_name="ascension_findings.csv",
                mime="text/csv",
                use_container_width=True,
                key="btn_dl_findings_csv",
            )
        with dl_c2:
            st.download_button(
                "Download Findings JSON",
                data=json_data,
                file_name="ascension_findings.json",
                mime="application/json",
                use_container_width=True,
                key="btn_dl_findings_json",
            )
