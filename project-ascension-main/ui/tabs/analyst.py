"""
Project ASCENSION | Analyst Remediation Workbench Tab.

This module renders the interface for security analysts to manually refine,
evaluate, and generate customized remediation reports for individual vulnerabilities.
It integrates the CVSS calculator, AI prompt refinements, compliance framework
mappings, export options (PDF, DOCX, HTML), and RAG knowledge base queries.
"""

import html as _html

import streamlit as st

from modules import cvss_calculator, reporting
from modules.config import Config
from modules.error_handling import handle_errors
from modules.logger import get_ui_logger
from ui.progress import eta_progress

ui_logger = get_ui_logger()

# Presentation helpers (master theme: hairlines, 2px corners, amber for state only).
_CSS = """<style>
.an-lbl{font-size:.64rem;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--mute);margin:1rem 0 .3rem;}
.an-lbl:first-child{margin-top:.1rem;}
.an-sub{font-size:.76rem;color:var(--mute);margin:-.25rem 0 .7rem;line-height:1.45;}
.an-meta{display:flex;flex-wrap:wrap;align-items:center;gap:.35rem .5rem;font-size:.72rem;color:var(--mute);margin:0 0 .4rem;}
.an-meta span{background:var(--inset);border:1px solid var(--line);border-radius:2px;padding:.12rem .5rem;white-space:nowrap;}
.an-meta b{color:var(--text);font-weight:600;font-family:ui-monospace,"Cascadia Mono",Consolas,monospace;font-size:.72rem;margin-left:.3rem;}
.an-meta .an-raw{background:transparent;border:0;padding:0;}
.an-empty{border:1px dashed var(--line2);background:var(--inset);border-radius:2px;color:var(--mute);font-size:.82rem;padding:1.2rem 1rem;text-align:center;}
.an-dread{display:flex;align-items:baseline;gap:.7rem;font-size:.78rem;color:var(--mute);padding:.15rem 0;line-height:1.4;}
.an-dread b{font-family:ui-monospace,"Cascadia Mono",Consolas,monospace;font-size:1.05rem;color:#fff;font-weight:650;}
table.pp-tbl.an-t{border:1px solid var(--line);margin:.1rem 0 .4rem;}
table.pp-tbl.an-t td{vertical-align:top;font-size:.8rem;line-height:1.5;}
table.pp-tbl.an-t td:first-child{width:28%;color:var(--mute);font-size:.64rem;font-weight:700;text-transform:uppercase;letter-spacing:.1em;padding-top:.7rem;}
table.pp-tbl.an-t ol,table.pp-tbl.an-t ul{margin:0;padding-left:1.1rem;}
table.pp-tbl.an-t li{margin:.1rem 0;}
</style>"""

_SEV_PILL = {"critical": "c", "high": "h", "medium": "m", "low": "l"}


class _Raw(str):
    """Marks a table cell value as trusted markup (already escaped by the caller)."""


def _esc(value) -> str:
    return _html.escape(str(value if value is not None else "-"))


def _head(title: str, meta: str = "") -> None:
    """Panel title row (matches the dashboard card heads)."""
    st.markdown(
        f'<div class="pp-h"><b>{_esc(title)}</b><span>{_esc(meta)}</span></div>',
        unsafe_allow_html=True,
    )


def _label(text: str) -> None:
    """Small uppercase tracked section label."""
    st.markdown(f'<div class="an-lbl">{_esc(text)}</div>', unsafe_allow_html=True)


def _sub(text: str) -> None:
    """Muted helper line under a label or head."""
    st.markdown(f'<div class="an-sub">{_esc(text)}</div>', unsafe_allow_html=True)


def _table(rows) -> None:
    """Render (label, value) rows as a hairline key/value table. Values are escaped unless _Raw."""
    body = []
    for lab, val in rows:
        cell = val if isinstance(val, _Raw) else _esc(val).replace("\n", "<br>")
        body.append(f"<tr><td>{_esc(lab)}</td><td>{cell}</td></tr>")
    st.markdown(
        f'<table class="pp-tbl an-t"><tbody>{"".join(body)}</tbody></table>',
        unsafe_allow_html=True,
    )


def get_safe_filename(name: str, ext: str) -> str:
    """Sanitize finding names for deliverable file downloads."""
    cleaned = "".join(c for c in name.replace(" ", "_") if c.isalnum() or c in ("-", "_")).strip("._")
    if not cleaned:
        cleaned = "ascension_report"
    return f"{cleaned}.{ext}"


def dispatch_report(finding: str, severity: str, report_content: str) -> None:
    """Reports the export-only state for a saved report.

    External sync targets (Ghostwriter, VECTR, RedEye) are defined in
    ``Config`` but their client implementations currently live in
    ``_archive/modules/`` and are not wired into the active build. This
    function intentionally does not attempt to import them; it exists as a
    single, documented extension point. When one of those clients is
    restored to ``modules/``, dispatch it from here guarded by its own
    ``Config.<INTEGRATION>_ENABLED`` flag.
    """
    ui_logger.debug(
        f"dispatch_report called for '{finding}' ({severity}); "
        "no external integration client is active in this build."
    )
    st.info("Export only / external integration not configured for this build.")


def render_analyst_tab() -> None:
    """Render the Analyst Remediation Workbench tab.

    This function constructs the primary interface for single-finding analysis,
    allowing security analysts to manually refine and evaluate specific vulnerabilities.

    Features included in this workbench:
    - Target selection from ingested scan datasets.
    - Integrated CVSS v3.1 and DREAD score calculators.
    - Compliance and framework mapping suggestions (e.g., NIST, MITRE, STRIDE).
    - AI-assisted report generation with real-time streaming feedback.
    - Iterative report refinement using natural language prompts.
    - Export capabilities for DOCX, PDF, and HTML formats.
    - Automated generation of proof-of-concept (PoC) scripts and ITSM tickets.

    Returns:
        None

    Raises:
        Exception: Handles exceptions during finding selection, report generation, and
            streaming, logging them and displaying safe error messages to the user.
    """
    st.markdown(_CSS, unsafe_allow_html=True)

    with st.expander("Executive Summary & Aggregation"):
        # Aggregates the entire scan dataframe to generate a high-level narrative
        # summary
        if st.button("Generate Executive Summary"):
            if not st.session_state.scan_data.empty:
                with eta_progress("Generating narrative..."):
                    summary = (
                        st.session_state.ai_engine.generate_executive_summary_from_df(
                            st.session_state.scan_data
                        )
                    )
                    st.markdown(summary)
            else:
                st.warning("No scan data available.")

    c_left, c_right = st.columns([1, 1])

    # Layout slots are created up front so the panels can be laid out in reading order
    # (inputs on the left, outputs on the right) independently of the order the code runs in.
    with c_left:
        box_find = st.container(border=True)
        box_gen = st.container(border=True)
        box_score = st.container(border=True)
        box_an = st.container(border=True)
    with c_right:
        box_report = st.container(border=True)
        box_refine = st.container(border=True)
        box_export = st.container(border=True)
        box_assist = st.container(border=True)
        box_integ = st.container(border=True)
        box_tools = st.container(border=True)

    with c_left:
        with box_find:
            _head("Finding", "Load from scan or enter manually")
            scan = st.session_state.scan_data
            options = ["-- Manual --"]
            fid_map = {}
            if not scan.empty and "Host" in scan.columns and "Finding" in scan.columns:
                for idx, r in scan.iterrows():
                    fid = str(r.get("Finding_ID", f"FND-{idx+1:04d}"))
                    lbl = f"[{fid}] {r['Host']} | {r['Finding']}"
                    options.append(lbl)
                    fid_map[lbl] = fid

            sel = st.selectbox(
                "Load Finding",
                options,
                help="Select a finding from the uploaded scan to populate fields",
            )

            if sel != "-- Manual --":
                try:
                    target_fid = fid_map.get(sel)
                    if target_fid and "Finding_ID" in scan.columns:
                        filtered_scan = scan[scan["Finding_ID"] == target_fid]
                    else:
                        raw = sel.split("] ", 1)[-1] if "] " in sel else sel
                        h, f_name = raw.split(" | ", 1) if " | " in raw else ("", raw)
                        filtered_scan = scan[(scan["Host"] == h) & (scan["Finding"] == f_name)]

                    # Bounds Checking
                    if not filtered_scan.empty:
                        row = filtered_scan.iloc[0]
                        if st.session_state.get("last_loaded_sel") != sel:
                            st.session_state.current_finding = str(row["Finding"])
                            raw_sev = str(row.get("Severity", "Medium")).capitalize()
                            st.session_state.current_sev = (
                                raw_sev if raw_sev in ["Low", "Medium", "High", "Critical"] else "Medium"
                            )
                            host_val = str(row.get("Host", ""))
                            port_val = str(row.get("Port", ""))
                            svc_val = str(row.get("Service", ""))
                            details_val = str(row.get("Details", ""))
                            cvss_val = str(row.get("CVSS", ""))
                            cvss_v4_val = str(row.get("CVSS_v4", ""))

                            st.session_state.current_host = host_val
                            st.session_state.current_port = port_val
                            st.session_state.current_service = svc_val
                            st.session_state.current_cvss = cvss_val
                            st.session_state.current_cvss_v4 = cvss_v4_val

                            notes_lines = [f"Host: {host_val}"]
                            if port_val and port_val != "nan":
                                notes_lines.append(f"Port: {port_val}")
                            if svc_val and svc_val != "nan":
                                notes_lines.append(f"Service: {svc_val}")
                            notes_lines.append(f"Proof:\n{details_val}")
                            st.session_state.current_notes = "\n".join(notes_lines)

                            # Auto-extract and calculate CVSS vector if present
                            import re
                            vec_match = re.search(r"CVSS:(?:3\.1|4\.0)/[A-Z0-9:/]+", details_val)
                            if vec_match:
                                candidate_vec = vec_match.group(0)
                                calc_match = cvss_calculator.calculate_cvss(vector_string=candidate_vec)
                                if calc_match.get("score", 0.0) > 0:
                                    st.session_state.cvss_vector = calc_match["vector"]
                                    st.session_state.cvss_score = calc_match["score"]
                                    if calc_match.get("severity") in ["Low", "Medium", "High", "Critical"]:
                                        st.session_state.current_sev = calc_match["severity"]
                            elif cvss_val and cvss_val not in ("0.0", "nan", ""):
                                try:
                                    st.session_state.cvss_score = float(cvss_val)
                                except ValueError:
                                    pass

                            st.session_state.last_loaded_sel = sel
                    else:
                        st.error("Selected finding not found in scan data.")
                except Exception as e:
                    ui_logger.error(f"Error selecting finding: {e}")
                    st.error("Error loading finding details.")

            finding = st.text_input(
                "Finding",
                value=st.session_state.current_finding,
                help="Name of the vulnerability or finding",
            )
            sev = st.select_slider(
                "Severity",
                options=["Low", "Medium", "High", "Critical"],
                value=st.session_state.current_sev,
                help="Severity level of the finding",
            )

            if st.session_state.get("current_host"):
                st.markdown(
                    '<div class="an-meta">'
                    f'<span>HOST<b>{_esc(st.session_state.get("current_host"))}</b></span>'
                    f'<span>PORT<b>{_esc(st.session_state.get("current_port") or "N/A")}</b></span>'
                    f'<span>SERVICE<b>{_esc(st.session_state.get("current_service") or "N/A")}</b></span>'
                    '</div>',
                    unsafe_allow_html=True,
                )

        with box_score:
            _head("Scoring", "CVSS v3.1 / v4.0 estimate and DREAD")
            # CVSS Calculator Integration
            # Dynamically evaluates CVSS v3.1 and v4.0 metrics and updates vectors and scores
            _label("CVSS Calculator")
            col_cvss1, col_cvss2 = st.columns([3, 2], vertical_alignment="bottom")
            with col_cvss1:
                cvss_input = st.text_input(
                    "CVSS Vector String",
                    value=st.session_state.cvss_vector,
                    placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    help="Enter full CVSS vector string or use the interactive builder below.",
                    key="cvss_input_vector",
                )
            with col_cvss2:
                if st.button("Calculate", key="btn_calc_cvss"):
                    is_valid, version, error = cvss_calculator.validate_cvss_vector(
                        cvss_input
                    )
                    if not is_valid:
                        st.error(f"Invalid CVSS Vector: {error}")
                    else:
                        res = cvss_calculator.calculate_cvss(vector_string=cvss_input)
                        st.session_state.cvss_score = res["score"]
                        st.session_state.cvss_vector = res["vector"]
                        st.session_state.current_sev = res["severity"]
                        st.rerun()

            # Dynamic calculation for display
            calc_disp = cvss_calculator.calculate_cvss(vector_string=st.session_state.cvss_vector)
            v3_score = calc_disp.get("score", st.session_state.cvss_score)
            v3_sev = calc_disp.get("severity", st.session_state.current_sev)
            v4_info = calc_disp.get("v4_estimate", {})
            v4_score = v4_info.get("score", 0.0)
            v4_sev = v4_info.get("severity", "Unknown")

            # Native metric cards for executive visibility
            col_m1, col_m2, col_m3 = st.columns(3)
            with col_m1:
                st.metric("CVSS v3.1 Base", f"{v3_score:.1f}", v3_sev, delta_color="off", delta_arrow="off")
            with col_m2:
                st.metric("CVSS v4.0 Estimate", f"{v4_score:.1f}", v4_sev, delta_color="off", delta_arrow="off")
            with col_m3:
                st.metric(
                    "Assigned Severity",
                    st.session_state.current_sev,
                    "Report severity",
                    delta_color="off",
                    delta_arrow="off",
                )

            # Interactive Vector Builder
            with st.expander("Interactive Metric Vector Builder", expanded=False):
                curr_metrics = cvss_calculator.CVSSv31Calculator.parse_vector(
                    st.session_state.cvss_vector
                )
                col_b1, col_b2 = st.columns(2)
                with col_b1:
                    av_map = {"Network (N)": "N", "Adjacent (A)": "A", "Local (L)": "L", "Physical (P)": "P"}
                    av_cur = curr_metrics.get("AV", "N")
                    av_idx = list(av_map.values()).index(av_cur) if av_cur in av_map.values() else 0
                    sel_av = st.selectbox("Attack Vector (AV)", list(av_map.keys()), index=av_idx, key="vb_av")

                    ac_map = {"Low (L)": "L", "High (H)": "H"}
                    ac_cur = curr_metrics.get("AC", "L")
                    ac_idx = list(ac_map.values()).index(ac_cur) if ac_cur in ac_map.values() else 0
                    sel_ac = st.selectbox("Attack Complexity (AC)", list(ac_map.keys()), index=ac_idx, key="vb_ac")

                    pr_map = {"None (N)": "N", "Low (L)": "L", "High (H)": "H"}
                    pr_cur = curr_metrics.get("PR", "N")
                    pr_idx = list(pr_map.values()).index(pr_cur) if pr_cur in pr_map.values() else 0
                    sel_pr = st.selectbox("Privileges Required (PR)", list(pr_map.keys()), index=pr_idx, key="vb_pr")

                    ui_map = {"None (N)": "N", "Required (R)": "R"}
                    ui_cur = curr_metrics.get("UI", "N")
                    ui_idx = list(ui_map.values()).index(ui_cur) if ui_cur in ui_map.values() else 0
                    sel_ui = st.selectbox("User Interaction (UI)", list(ui_map.keys()), index=ui_idx, key="vb_ui")

                with col_b2:
                    s_map = {"Unchanged (U)": "U", "Changed (C)": "C"}
                    s_cur = curr_metrics.get("S", "U")
                    s_idx = list(s_map.values()).index(s_cur) if s_cur in s_map.values() else 0
                    sel_s = st.selectbox("Scope (S)", list(s_map.keys()), index=s_idx, key="vb_s")

                    c_map = {"None (N)": "N", "Low (L)": "L", "High (H)": "H"}
                    c_cur = curr_metrics.get("C", "H")
                    c_idx = list(c_map.values()).index(c_cur) if c_cur in c_map.values() else 2
                    sel_c = st.selectbox("Confidentiality (C)", list(c_map.keys()), index=c_idx, key="vb_c")

                    i_map = {"None (N)": "N", "Low (L)": "L", "High (H)": "H"}
                    i_cur = curr_metrics.get("I", "H")
                    i_idx = list(i_map.values()).index(i_cur) if i_cur in i_map.values() else 2
                    sel_i = st.selectbox("Integrity (I)", list(i_map.keys()), index=i_idx, key="vb_i")

                    a_map = {"None (N)": "N", "Low (L)": "L", "High (H)": "H"}
                    a_cur = curr_metrics.get("A", "H")
                    a_idx = list(a_map.values()).index(a_cur) if a_cur in a_map.values() else 2
                    sel_a = st.selectbox("Availability (A)", list(a_map.keys()), index=a_idx, key="vb_a")

                built_vec = (
                    f"CVSS:3.1/AV:{av_map[sel_av]}/AC:{ac_map[sel_ac]}/PR:{pr_map[sel_pr]}/"
                    f"UI:{ui_map[sel_ui]}/S:{s_map[sel_s]}/C:{c_map[sel_c]}/I:{i_map[sel_i]}/A:{a_map[sel_a]}"
                )
                if built_vec != st.session_state.cvss_vector:
                    b_res = cvss_calculator.calculate_cvss(vector_string=built_vec)
                    st.session_state.cvss_vector = b_res["vector"]
                    st.session_state.cvss_score = b_res["score"]
                    if b_res.get("severity") in ["Low", "Medium", "High", "Critical"]:
                        st.session_state.current_sev = b_res["severity"]
                    st.rerun()

            # DREAD Score Integration
            _label("DREAD Score")
            col_dread1, col_dread2 = st.columns([1, 1], vertical_alignment="center")
            with col_dread1:
                if "dread_score" not in st.session_state:
                    st.session_state.dread_score = 0.0
                    st.session_state.dread_details = "Not Calculated"
                st.markdown(
                    f'<div class="an-dread"><b>{_esc(st.session_state.dread_score)}</b>'
                    f'<span>{_esc(st.session_state.dread_details)}</span></div>',
                    unsafe_allow_html=True,
                )
            with col_dread2:
                if st.button("Calculate DREAD"):
                    with eta_progress("Calculating DREAD using AI..."):
                        res = st.session_state.ai_engine.calculate_dread_structured(
                            st.session_state.current_notes
                        )
                        if res:
                            st.session_state.dread_score = res.total_score
                            st.session_state.dread_details = f"D:{res.damage} R:{res.reproducibility} E:{res.exploitability} A:{res.affected_users} D:{res.discoverability} - {res.rationale}"
                            st.rerun()
                        else:
                            st.error("Failed to calculate DREAD")

        with box_an:
            _head("Analysis", "Compliance mappings and structured AI analysis")
            # Compliance Suggestions
            with st.expander("Compliance & Framework Mappings", expanded=False):
                if finding:
                    comp_data = (
                        st.session_state.ai_engine.compliance_engine.get_relevant_controls(
                            finding
                        )
                    )

                    def _ctl_rows(items, key):
                        lines = [
                            f"<b>{_esc(i.get('id'))}</b>&nbsp; {_esc(i.get(key))}"
                            for i in items or []
                        ]
                        return _Raw("<br>".join(lines) if lines else "No relevant controls")

                    _table(
                        [
                            ("NIST 800-53", _ctl_rows(comp_data.get("nist"), "title")),
                            ("MITRE ATT&CK", _ctl_rows(comp_data.get("mitre"), "name")),
                            ("CAPEC", _ctl_rows(comp_data.get("capec"), "name")),
                            ("CWE", _ctl_rows(comp_data.get("cwe"), "name")),
                        ]
                    )
                else:
                    st.info("Enter a finding to see suggestions.")

            _label("Structured Analysis")
            col_apt, col_plan = st.columns(2)
            with col_apt:
                if st.button("Generate APT Profile", use_container_width=True):
                    with eta_progress("Profiling Threat Actor..."):
                        res = st.session_state.ai_engine.generate_apt_profile(
                            st.session_state.current_notes
                        )
                        if res:
                            st.session_state.apt_profile = res
                        else:
                            st.error("Failed to generate APT Profile")

            with col_plan:
                if st.button("Generate Action Plan", use_container_width=True):
                    with eta_progress("Creating Structured Action Plan..."):
                        res = st.session_state.ai_engine.generate_action_plan(
                            st.session_state.current_notes
                        )
                        if res:
                            st.session_state.action_plan = res
                        else:
                            st.error("Failed to generate Action Plan")

            col_kill, col_itsm = st.columns(2)
            with col_kill:
                if st.button("Map to Kill Chain", use_container_width=True):
                    with eta_progress("Mapping to Cyber Kill Chain..."):
                        res = st.session_state.ai_engine.generate_kill_chain(
                            st.session_state.current_notes
                        )
                        if res:
                            st.session_state.kill_chain = res
                        else:
                            st.error("Failed to generate Kill Chain mapping")

            with col_itsm:
                if st.button("Generate ITSM Ticket", use_container_width=True):
                    with eta_progress("Generating Jira/ServiceNow Payload..."):
                        res = st.session_state.ai_engine.generate_itsm_ticket(
                            st.session_state.current_notes
                        )
                        if res:
                            st.session_state.itsm_ticket = res
                            st.toast("ITSM Ticket Payload Generated")
                        else:
                            st.error("Failed to generate ITSM Ticket")

            col_board, col_stride = st.columns(2)
            with col_board:
                if st.button("Generate Executive Board Report", use_container_width=True):
                    with eta_progress(
                        "Translating technical risk into C-Suite business language..."
                    ):
                        res = st.session_state.ai_engine.generate_board_report(
                            st.session_state.current_notes
                        )
                        if res:
                            st.session_state.board_report = res
                        else:
                            st.error("Failed to generate Board Report")

            with col_stride:
                if st.button("Generate STRIDE Threat Model", use_container_width=True):
                    with eta_progress("Mapping to Microsoft STRIDE Framework..."):
                        res = st.session_state.ai_engine.generate_stride_model(
                            st.session_state.current_notes
                        )
                        if res:
                            st.session_state.stride_model = res
                        else:
                            st.error("Failed to generate STRIDE Model")

            if st.button("Map to MITRE D3FEND Countermeasures", use_container_width=True):
                with eta_progress("Mapping to MITRE D3FEND Matrix..."):
                    res = st.session_state.ai_engine.generate_d3fend_mapping(
                        st.session_state.current_notes
                    )
                    if res:
                        st.session_state.d3fend_model = res
                    else:
                        st.error("Failed to generate D3FEND Model")

            if "apt_profile" in st.session_state:
                with st.expander("APT Profile Assessment", expanded=True):
                    apt = st.session_state.apt_profile
                    _table(
                        [
                            ("Primary actor", apt.primary_actor.name),
                            ("Confidence", apt.primary_actor.confidence),
                            ("Motivation", apt.primary_actor.motivation),
                            ("Assessment", apt.overall_assessment),
                        ]
                    )

            if "stride_model" in st.session_state:
                with st.expander("STRIDE Threat Model", expanded=True):
                    stride = st.session_state.stride_model
                    _table(
                        [
                            ("Overall", stride.overall_assessment),
                            ("Spoofing", stride.spoofing),
                            ("Tampering", stride.tampering),
                            ("Repudiation", stride.repudiation),
                            ("Info disclosure", stride.information_disclosure),
                            ("Denial of service", stride.denial_of_service),
                            ("Elevation of priv.", stride.elevation_of_privilege),
                        ]
                    )

            if "d3fend_model" in st.session_state:
                with st.expander("MITRE D3FEND Countermeasures", expanded=True):
                    d3 = st.session_state.d3fend_model
                    _table(
                        [
                            ("Recommendation", d3.overall_recommendation),
                            ("Detect", d3.detect),
                            ("Isolate", d3.isolate),
                            ("Deceive", d3.deceive),
                            ("Evict", d3.evict),
                        ]
                    )

            if "board_report" in st.session_state:
                with st.expander("Executive Board Report", expanded=True):
                    br = st.session_state.board_report
                    _table(
                        [
                            ("Summary", br.executive_summary),
                            ("Financial risk (FAIR)", br.financial_risk_estimate),
                            ("Regulatory impact", br.regulatory_impact),
                            ("Business impact", br.business_impact),
                            ("Recommendation", br.strategic_recommendation),
                        ]
                    )

            if "action_plan" in st.session_state:
                with st.expander("Structured Action Plan", expanded=True):
                    plan = st.session_state.action_plan
                    steps = _Raw(
                        "<ol>" + "".join(f"<li>{_esc(x)}</li>" for x in plan.remediation_steps or []) + "</ol>"
                    )
                    _table(
                        [
                            ("Summary", plan.executive_summary),
                            ("Remediation steps", steps),
                            ("Resources", plan.resource_estimates),
                        ]
                    )

            if "kill_chain" in st.session_state:
                with st.expander("Cyber Kill Chain Map", expanded=True):
                    kc = st.session_state.kill_chain
                    _table(
                        [
                            ("Primary phase", kc.overall_phase),
                            ("Reconnaissance", kc.reconnaissance),
                            ("Weaponization", kc.weaponization),
                            ("Delivery", kc.delivery),
                            ("Exploitation", kc.exploitation),
                            ("Installation", kc.installation),
                            ("Command and control", kc.command_and_control),
                            ("Actions on objectives", kc.actions_on_objectives),
                        ]
                    )

            if "itsm_ticket" in st.session_state:
                with st.expander("Mock ITSM Ticket (Jira/ServiceNow)", expanded=True):
                    tick = st.session_state.itsm_ticket
                    _table(
                        [
                            ("Title", tick.title),
                            ("Priority", tick.priority),
                            ("Assignment group", tick.assignment_group),
                            ("SLA", tick.due_date_sla),
                        ]
                    )
                    _label("Description")
                    st.markdown(tick.description)
                    _label("Remediation Instructions")
                    st.markdown(tick.remediation_instructions)

                    if st.button("Dispatch to Service Desk", type="primary"):
                        if getattr(Config, "ITSM_ENABLED", False):
                            st.info("ITSM adapter connection in progress...")
                        else:
                            st.info("Export only / integration not configured. Copy the JSON payload above for manual service desk ticket import.")

        with box_integ:
            _head("Integrations", "Ticketing and remediation payloads")
            _label("Auto-Ticketing")
            col_jira, col_git = st.columns(2)
            with col_jira:
                if st.button("Generate Jira Ticket", use_container_width=True):
                    with eta_progress("Generating Jira Ticket..."):
                        from modules.schemas import JiraTicket

                        res = st.session_state.ai_engine.generate_structured_data(
                            JiraTicket, st.session_state.current_notes
                        )
                        if res:
                            st.session_state.jira_ticket = res
                        else:
                            st.error("Failed to generate Jira Ticket")
            with col_git:
                if st.button("Generate GitHub Issue", use_container_width=True):
                    with eta_progress("Generating GitHub Issue..."):
                        from modules.schemas import GitHubIssue

                        res = st.session_state.ai_engine.generate_structured_data(
                            GitHubIssue, st.session_state.current_notes
                        )
                        if res:
                            st.session_state.github_issue = res
                        else:
                            st.error("Failed to generate GitHub Issue")

            _label("Remediation")
            col_playbook, col_script = st.columns(2)
            with col_playbook:
                if st.button("Generate IR Playbook", use_container_width=True):
                    with eta_progress("Generating IR Playbook..."):
                        from modules.schemas import IncidentResponsePlaybook

                        res = st.session_state.ai_engine.generate_structured_data(
                            IncidentResponsePlaybook,
                            st.session_state.current_notes,
                        )
                        if res:
                            st.session_state.ir_playbook = res
                        else:
                            st.error("Failed to generate IR Playbook")
            with col_script:
                if st.button("Generate Fix Script", use_container_width=True):
                    with eta_progress("Generating Auto-Fix Script..."):
                        from modules.schemas import AutomatedRemediationScript

                        res = st.session_state.ai_engine.generate_structured_data(
                            AutomatedRemediationScript,
                            st.session_state.current_notes,
                        )
                        if res:
                            st.session_state.fix_script = res
                        else:
                            st.error("Failed to generate Fix Script")

            if "ir_playbook" in st.session_state:
                with st.expander("Incident Response Playbook Preview", expanded=True):
                    pb = st.session_state.ir_playbook
                    _label("Containment Steps")
                    st.markdown(pb.containment_steps)
                    _label("Eradication Scripts")
                    st.markdown(pb.eradication_scripts)
                    _label("Recovery Procedures")
                    st.markdown(pb.recovery_procedures)
                    _label("Post-Incident Review")
                    st.markdown(pb.post_incident_review)

            if "fix_script" in st.session_state:
                with st.expander("Automated Remediation Script", expanded=True):
                    fs = st.session_state.fix_script
                    _table(
                        [
                            ("Target OS", fs.target_os),
                            ("Prerequisites", ", ".join(fs.prerequisites)),
                        ]
                    )
                    _label("Script Code")
                    st.code(
                        fs.script_code,
                        language=(
                            fs.script_language.lower() if fs.script_language else "bash"
                        ),
                    )
                    _label("Rollback Instructions")
                    st.markdown(fs.rollback_instructions)
            if "jira_ticket" in st.session_state:
                with st.expander("Jira Ticket Preview", expanded=True):
                    st.json(st.session_state.jira_ticket.model_dump())
            if "github_issue" in st.session_state:
                with st.expander("GitHub Issue Preview", expanded=True):
                    st.json(st.session_state.github_issue.model_dump())

        with box_gen:
            _head("Report Generation", "Context sent to the model")
            notes = st.text_area(
                "Context", value=st.session_state.current_notes, height=150
            )

            # Model status and estimation indicator
            model_online = hasattr(st.session_state.get("ai_engine"), "generate_report")
            status_text = "Online (Local)" if model_online else "Unavailable / Offline"
            st.markdown(
                '<div class="an-meta">'
                f'<span>MODEL<b>{_esc(Config.MODEL_NAME)}</b></span>'
                f'<span>STATUS<b>{_esc(status_text)}</b></span>'
                '<span>EST. LATENCY<b>5-15s</b></span>'
                '<span class="an-raw">Air-gapped, zero cloud cost</span>'
                '</div>',
                unsafe_allow_html=True,
            )

            has_finding = bool(finding and str(finding).strip())
            if not has_finding:
                st.caption("Please specify or select a finding above to enable report generation.")

            if st.button("Generate Single Report", key="btn_gen_single", type="primary", disabled=not has_finding):
                with st.status("Generating report...", expanded=True) as status:
                    with handle_errors("report generation", show_technical=False):
                        st.write("Retrieving relevant context from knowledge base...")
                        from modules.semantic_cache import SemanticCache

                        # Initialize the semantic cache to check for previously generated reports
                        # that are semantically similar to the current finding.
                        cache = SemanticCache()
                        routed_response = cache.route(finding, sev)

                        if routed_response:
                            st.write(
                                "Active Semantic Routing Hit! Bypassing inference engine..."
                            )
                            st.session_state.current_report = (
                                routed_response
                                if routed_response.startswith("# [DRAFT")
                                else f"# [DRAFT - REQUIRES ANALYST VALIDATION]\n\n{routed_response}"
                            )
                            st.session_state.report_generated = True
                            st.session_state.report_review_status = "Draft (Requires Analyst Validation)"
                            status.update(
                                label="Report Generated via Cache!",
                                state="complete",
                                expanded=False,
                            )
                            st.rerun()

                        report_placeholder = st.empty()
                        full_response = ""
                        stream_failed = False
                        stream_error_msg = ""

                        st.write("Analyzing finding and mapping to frameworks...")

                        # Get timeline context for this finding if available
                        timeline_ctx = None
                        tl_engine = st.session_state.get("timeline_engine")
                        if tl_engine:
                            timeline_ctx = tl_engine.get_timeline_for_finding(finding)

                        st.write("Generating remediation guidance...")
                        malformed_chunk_count = 0
                        try:
                            stream = st.session_state.ai_engine.generate_report(
                                finding,
                                sev,
                                notes,
                                cvss_vector=st.session_state.cvss_vector,
                                cvss_score=st.session_state.cvss_score,
                                temperature=st.session_state.get("ai_temp", 0.3),
                                stream=True,
                                timeline_context=timeline_ctx,
                            )

                            for chunk in stream:
                                # Handle error strings from the stream
                                if isinstance(chunk, str) and chunk.startswith("Error:"):
                                    stream_failed = True
                                    stream_error_msg = chunk
                                    break
                                try:
                                    content = (chunk.get("message") or {}).get(
                                        "content", ""
                                    ) if isinstance(chunk, dict) else (str(chunk) if isinstance(chunk, str) else "")
                                    if content.startswith("Error:"):
                                        stream_failed = True
                                        stream_error_msg = content
                                        break
                                    if content:
                                        full_response += content
                                        report_placeholder.markdown(full_response + "▌")
                                except (KeyError, TypeError, AttributeError) as e:
                                    malformed_chunk_count += 1
                                    ui_logger.debug(
                                        f"Malformed streaming chunk: {type(e).__name__}: {e}"
                                    )
                                    continue
                        except Exception as e:
                            ui_logger.error(
                                f"Streaming error during report generation: {e}"
                            )
                            stream_failed = True
                            stream_error_msg = str(e)

                        # Log summary if there were malformed chunks
                        if malformed_chunk_count > 0:
                            ui_logger.warning(
                                f"Report generation had {malformed_chunk_count} malformed chunks"
                            )

                        # Error handling: a failed stream must show an error state, NOT become report content
                        if stream_failed or not full_response.strip():
                            report_placeholder.empty()
                            st.error(f"Report generation failed: {stream_error_msg or 'Empty output received from model'}")
                            status.update(label="Report generation failed!", state="error", expanded=True)
                        else:
                            draft_report = (
                                full_response
                                if full_response.startswith("# [DRAFT")
                                else f"# [DRAFT - REQUIRES ANALYST VALIDATION]\n\n{full_response}"
                            )
                            report_placeholder.markdown(draft_report)
                            st.session_state.current_report = draft_report
                            st.session_state.report_generated = True
                            st.session_state.report_review_status = "Draft (Requires Analyst Validation)"

                            from ui.app import auto_save_session

                            auto_save_session()

                            status.update(
                                label="Report generated successfully (Draft)!",
                                state="complete",
                                expanded=False,
                            )

    with c_right:
        with box_report:
            _head(
                "Report",
                st.session_state.get("report_review_status", "Draft")
                if st.session_state.current_report
                else "No draft yet",
            )
            # Display current report with Executive Preview and Live Text Editor
            if st.session_state.current_report:
                tab_preview, tab_editor = st.tabs(["Executive Preview", "Markdown Editor"])
                with tab_preview:
                    pill_class = _SEV_PILL.get(str(sev).lower(), "m")
                    host_disp = st.session_state.get("current_host", "Target Host")
                    port_disp = st.session_state.get("current_port", "")
                    target_str = f"{host_disp}:{port_disp}" if port_disp else host_disp
                    st.markdown(
                        '<div class="an-meta">'
                        f'<span class="an-raw"><span class="pp-pill {pill_class}" style="margin:0">{_esc(str(sev).upper())}</span></span>'
                        f'<span>TARGET<b>{_esc(target_str)}</b></span>'
                        f'<span>CVSS v3.1<b>{st.session_state.cvss_score:.1f}</b></span>'
                        '</div>',
                        unsafe_allow_html=True,
                    )
                    from modules.utils import sanitize_html

                    sanitized_report = sanitize_html(st.session_state.current_report)
                    with st.container(height=560, border=False):
                        st.markdown(sanitized_report, unsafe_allow_html=True)

                with tab_editor:
                    st.caption("Directly modify narrative sections, remediation commands, or technical details.")
                    edited_report = st.text_area(
                        "Report Markdown Editor",
                        value=st.session_state.current_report,
                        height=420,
                        key="analyst_report_editor_textarea",
                        help="Changes made here immediately apply to all DOCX, PDF, and HTML deliverables.",
                    )
                    if edited_report != st.session_state.current_report:
                        st.session_state.current_report = edited_report
            else:
                st.markdown(
                    '<div class="an-empty">No report generated yet. Select a finding on the left and '
                    'click Generate Single Report.</div>',
                    unsafe_allow_html=True,
                )

        with box_refine:
            _head("Refine", "Natural language revisions")
            # REQ: Interactive Refinement Feedback Loop
            _sub("Provide natural language instructions to adapt remediation guidance or technical depth.")

            # Quick refinement prompt suggestion chips
            # 2x2 grid: four chips in one row are too narrow for their labels in this column.
            chip_col1, chip_col2 = st.columns(2)
            chip_col3, chip_col4 = st.columns(2)
            with chip_col1:
                if st.button("PowerShell-Specific", use_container_width=True, key="chip_ps"):
                    st.session_state.refine_text = "Make remediation PowerShell-specific with automated script commands."
            with chip_col2:
                if st.button("Bash Hardening", use_container_width=True, key="chip_bash"):
                    st.session_state.refine_text = "Provide Linux systemd and Bash hardening commands."
            with chip_col3:
                if st.button("Ansible Automation", use_container_width=True, key="chip_ansible"):
                    st.session_state.refine_text = "Include an automated Ansible playbook for enterprise rollout."
            with chip_col4:
                if st.button("Executive Summary", use_container_width=True, key="chip_exec"):
                    st.session_state.refine_text = "Expand Executive Summary for board presentation with FAIR financial risk."

            feedback = st.text_input(
                "Refinement Prompt",
                value=st.session_state.get("refine_text", ""),
                placeholder="e.g. Make remediation PowerShell-specific with step-by-step commands",
                help="Type natural language instructions to adjust the report.",
                key="analyst_refine_input",
            )

            refine_placeholder = st.empty()

            has_report = bool(st.session_state.get("current_report") and st.session_state.current_report.strip())

            if st.button("Refine Report", key="btn_refine_report", type="primary", disabled=not has_report):
                if not has_report:
                    st.warning("Please generate a report first before requesting refinements.")
                elif not feedback.strip():
                    st.warning("Please enter refinement instructions (e.g., 'make remediation PowerShell-specific').")
                else:
                    with handle_errors("report refinement", show_technical=False):
                        refine_placeholder = st.empty()
                        full_response = ""
                        refine_failed = False
                        refine_err_msg = ""
                        try:
                            stream = st.session_state.ai_engine.refine_report(
                                st.session_state.current_report, feedback, stream=True
                            )

                            malformed_chunk_count = 0
                            for chunk in stream:
                                if isinstance(chunk, str) and chunk.startswith("Error:"):
                                    refine_failed = True
                                    refine_err_msg = chunk
                                    break
                                try:
                                    content = (chunk.get("message") or {}).get("content", "") if isinstance(chunk, dict) else (str(chunk) if isinstance(chunk, str) else "")
                                    if content.startswith("Error:"):
                                        refine_failed = True
                                        refine_err_msg = content
                                        break
                                    if content:
                                        full_response += content
                                        refine_placeholder.markdown(full_response + "▌")
                                except (KeyError, TypeError, AttributeError) as e:
                                    malformed_chunk_count += 1
                                    ui_logger.debug(
                                        f"Malformed refinement chunk: {type(e).__name__}: {e}"
                                    )
                                    continue
                        except Exception as e:
                            ui_logger.error(f"Streaming error during report refinement: {e}")
                            refine_failed = True
                            refine_err_msg = str(e)

                        if refine_failed or not full_response.strip():
                            refine_placeholder.empty()
                            st.error(f"Report refinement failed: {refine_err_msg or 'Empty output received from model'}")
                        else:
                            draft_report = (
                                full_response
                                if full_response.startswith("# [DRAFT")
                                else f"# [DRAFT - REQUIRES ANALYST VALIDATION]\n\n{full_response}"
                            )
                            refine_placeholder.markdown(draft_report)
                            st.session_state.current_report = draft_report

                            from ui.app import auto_save_session

                            auto_save_session()
                            st.toast("Report refinement completed.")
                            st.rerun()

        with box_export:
            _head("Review and Export", "Governance, vault and deliverables")
            review_opts = [
                "AI Draft — Analyst Review Required",
                "Analyst Verified",
            ]
            curr_status = st.session_state.get("report_review_status", review_opts[0])
            status_idx = review_opts.index(curr_status) if curr_status in review_opts else 0
            selected_status = st.selectbox(
                "Report Review Status",
                review_opts,
                index=status_idx,
                key="analyst_review_status_select",
                help="Reports default to 'AI Draft — Analyst Review Required'. Designate as 'Analyst Verified' only after explicit analyst verification.",
            )
            st.session_state.report_review_status = selected_status

            if st.button("Save to Vault", key="btn_save_vault", type="secondary", disabled=not has_report):
                with handle_errors("saving report", show_technical=False):
                    reporting.save_report(
                        st.session_state.program_name,
                        st.session_state.contract_id,
                        finding,
                        sev,
                        st.session_state.current_report,
                        review_status=selected_status,
                        host=st.session_state.get("current_host", ""),
                        finding_id=st.session_state.get("current_finding_id", ""),
                    )

                    dispatch_report(finding, sev, st.session_state.current_report)

                    from ui.app import auto_save_session

                    auto_save_session()

                    st.toast(f"Saved to Vault as '{selected_status}'.")

            # Download Deliverable Options
            _label("Export Executive Deliverables")
            safe_fn = get_safe_filename(finding, "")[:-1] if get_safe_filename(finding, "") else "vulnerability_report"

            # Metadata dictionary for export generators
            meta_export = {
                "host": st.session_state.get("current_host", ""),
                "port": st.session_state.get("current_port", ""),
                "service": st.session_state.get("current_service", ""),
                "cvss": str(st.session_state.get("cvss_score", "")),
                "cvss_v4": str(st.session_state.get("current_cvss_v4", "")),
                "cvss_vector": st.session_state.get("cvss_vector", ""),
                "program_name": st.session_state.get("program_name", "ASCENSION"),
                "contract_id": st.session_state.get("contract_id", "CTR-ASC-2026"),
                "review_status": selected_status,
                "verification_status": selected_status,
            }

            dl_col1, dl_col2, dl_col3 = st.columns(3)
            with dl_col1:
                if st.button(
                    "Prepare .docx",
                    key="btn_prep_docx",
                    disabled=not has_report,
                    use_container_width=True,
                ):
                    with handle_errors("generating DOCX", show_technical=False):
                        with st.spinner("Compiling DOCX deliverable..."):
                            docx = reporting.generate_word_doc(
                                st.session_state.current_report,
                                finding,
                                sev,
                                program_name=st.session_state.program_name,
                                contract_id=st.session_state.contract_id,
                                metadata=meta_export,
                            )
                            st.session_state.prepared_docx_bytes = docx.getvalue()
                            st.toast("DOCX ready for download!")

                if has_report and st.session_state.get("prepared_docx_bytes"):
                    st.download_button(
                        "Download .docx",
                        st.session_state.prepared_docx_bytes,
                        f"{safe_fn}.docx",
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                        key="dl_btn_docx",
                        use_container_width=True,
                    )

            with dl_col2:
                if st.button(
                    "Prepare .pdf",
                    key="btn_prep_pdf",
                    disabled=not has_report,
                    use_container_width=True,
                ):
                    with handle_errors("generating PDF", show_technical=False):
                        with st.spinner("Compiling PDF deliverable..."):
                            pdf = reporting.generate_pdf_doc(
                                st.session_state.current_report,
                                finding,
                                sev,
                                program_name=st.session_state.program_name,
                                contract_id=st.session_state.contract_id,
                                metadata=meta_export,
                            )
                            st.session_state.prepared_pdf_bytes = pdf.getvalue()
                            st.toast("PDF ready for download!")

                if has_report and st.session_state.get("prepared_pdf_bytes"):
                    st.download_button(
                        "Download .pdf",
                        st.session_state.prepared_pdf_bytes,
                        f"{safe_fn}.pdf",
                        "application/pdf",
                        key="dl_btn_pdf",
                        use_container_width=True,
                    )

            with dl_col3:
                if st.button(
                    "Prepare .html",
                    key="btn_prep_html",
                    disabled=not has_report,
                    use_container_width=True,
                ):
                    with handle_errors("generating HTML", show_technical=False):
                        with st.spinner("Compiling HTML deliverable..."):
                            html = reporting.generate_html_doc(
                                st.session_state.current_report,
                                finding,
                                sev,
                                program_name=st.session_state.program_name,
                                contract_id=st.session_state.contract_id,
                                metadata=meta_export,
                            )
                            st.session_state.prepared_html_bytes = html.getvalue()
                            st.toast("HTML ready for download!")

                if has_report and st.session_state.get("prepared_html_bytes"):
                    st.download_button(
                        "Download .html",
                        st.session_state.prepared_html_bytes,
                        f"{safe_fn}.html",
                        "text/html",
                        key="dl_btn_html",
                        use_container_width=True,
                    )

        with box_assist:
            _head("Technical Analysis Assistant", "Advisory analysis, local model")
            _sub("Consult local models for deep advisory analysis (Code Analysis / Technical Context).")
            agent_role = st.selectbox(
                "Analysis Persona",
                [
                    "Security Analyst (hf.co/unsloth/gemma-4-E4B-it-qat-GGUF)",
                    "Code Reviewer (qwen2.5-coder)",
                ],
            )
            col_agent2, col_agent3 = st.columns([4, 1.4], vertical_alignment="bottom")
            with col_agent2:
                agent_task = st.text_input(
                    "Inquiry / Task",
                    placeholder="e.g. Analyze CVE technical mechanism or review code pattern",
                )
            with col_agent3:
                consult_clicked = st.button("Consult Assistant", type="secondary", use_container_width=True)

            if consult_clicked:
                if agent_task:
                    with handle_errors("Technical Analysis Consultation", show_technical=False):
                        with eta_progress(f"Consulting {agent_role.split('(')[0].strip()}..."):
                            model_to_use = (
                                Config.MODEL_NAME_LIGHT
                                if "llama" in agent_role.lower() or "gemma" in agent_role.lower()
                                else Config.MODEL_NAME_CODER
                            )
                            sys_prompt = (
                                "You are a defensive security analyst. Provide technical advisory analysis for defensive reporting. "
                                "Do not generate executable exploit payloads."
                                if "security" in agent_role.lower() or "analyst" in agent_role.lower()
                                else "You are an expert secure code reviewer. Provide safe, defensive analysis and remediation patterns."
                            )

                            stream = st.session_state.ai_engine.provider.generate(
                                prompt=f"Task: {agent_task}\n\nContext:\n{st.session_state.current_notes}",
                                system_prompt=sys_prompt,
                                model=model_to_use,
                                options={"temperature": 0.2},
                                stream=True,
                            )
                            agent_placeholder = st.container(height=380, border=True).empty()
                            full_agent_response = ""
                            for chunk in stream:
                                if "message" in chunk and "content" in chunk["message"]:
                                    content = chunk["message"]["content"]
                                    full_agent_response += content
                                    agent_placeholder.markdown(full_agent_response + "▌")
                            agent_placeholder.markdown(full_agent_response)
                else:
                    st.warning("Please enter a task description.")

        with box_tools:
            _head("Analyst Tools", "Validation, detection, policy, RCA, swarm, ZTA, fix")
            t_val, t_det, t_pol, t_rca, t_swarm, t_zta, t_fix = st.tabs(
                ["Validate", "Detect", "Policy", "RCA", "Swarm", "ZTA", "Fix"]
            )
            with t_val:
                _sub("Generate a script to test if the proposed remediation works.")

                remediation_input = st.text_input(
                    "Remediation Applied",
                    help="Describe the fix you want to validate",
                    value="Applied latest patches and disabled vulnerable service",
                )

                if st.button("Generate Validation Script"):
                    with handle_errors("generating validation script"):
                        with eta_progress("Generating Validation Code..."):
                            val_script_placeholder = st.empty()
                            full_val_script = ""

                            stream = st.session_state.ai_engine.generate_validation_script(
                                finding, remediation_input, stream=True
                            )

                            for chunk in stream:
                                if "message" in chunk and "content" in chunk["message"]:
                                    content = chunk["message"]["content"]
                                    full_val_script += content
                                    val_script_placeholder.code(
                                        full_val_script + "▌", language="python"
                                    )

                            full_val_script = st.session_state.ai_engine.sanitize_code_block(
                                full_val_script
                            )
                            val_script_placeholder.code(full_val_script, language="python")

                            st.session_state.current_validation = full_val_script

                if (
                    "current_validation" in st.session_state
                    and st.session_state.current_validation
                ):
                    st.download_button(
                        "Download Validation Script",
                        st.session_state.current_validation,
                        f"validate_{finding.replace(' ', '_')}.py",
                        "text/plain",
                    )
            with t_det:
                _sub(
                    "Generate a complete SIEM Rule Pack (Sigma, YARA, Splunk) simultaneously using structured outputs."
                )

                if st.button(
                    "Generate Complete Detection Pack",
                    key="analyst_gen_detpack",
                    use_container_width=True,
                    type="secondary",
                ):
                    with handle_errors("generating Detection Pack"):
                        with eta_progress(
                            "Generating Structured Detection Pack (Sigma, YARA, Splunk)..."
                        ):
                            res = st.session_state.ai_engine.generate_detection_pack(
                                st.session_state.current_notes
                            )
                            if res:
                                st.session_state.current_detection_pack = res
                                st.toast("Detection Pack generated successfully!")
                            else:
                                st.error("Failed to generate Detection Pack")

                if "current_detection_pack" in st.session_state:
                    pack = st.session_state.current_detection_pack
                    yara_tab, sigma_tab, splunk_tab = st.tabs(
                        ["YARA Rule", "Sigma Rule", "Splunk SPL"]
                    )

                    with yara_tab:
                        edited_yara = st.text_area(
                            "Edit YARA Rule",
                            pack.yara_rule,
                            height=250,
                            key="yara_rule_editor",
                        )
                        st.download_button(
                            "Download YARA Rule",
                            edited_yara,
                            file_name=f"detect_{finding.replace(' ', '_').lower()}.yar",
                            mime="text/plain",
                            key="yara_download_btn",
                        )

                    with sigma_tab:
                        edited_sigma = st.text_area(
                            "Edit Sigma Rule",
                            pack.sigma_rule,
                            height=250,
                            key="sigma_rule_editor",
                        )
                        st.download_button(
                            "Download Sigma Rule",
                            edited_sigma,
                            file_name=f"detect_{finding.replace(' ', '_').lower()}.yml",
                            mime="text/yaml",
                            key="sigma_download_btn",
                        )

                    with splunk_tab:
                        edited_splunk = st.text_area(
                            "Edit Splunk Query",
                            pack.splunk_query,
                            height=250,
                            key="splunk_rule_editor",
                        )
                        st.download_button(
                            "Download Splunk Query",
                            edited_splunk,
                            file_name=f"detect_{finding.replace(' ', '_').lower()}.txt",
                            mime="text/plain",
                            key="splunk_download_btn",
                        )
            with t_pol:
                _sub(
                    "Generate a 3-part Security Policy Pack (Executive, IT, Employee) using structured output."
                )

                if st.button(
                    "Generate Security Policy Pack",
                    key="analyst_gen_policypack",
                    use_container_width=True,
                    type="secondary",
                ):
                    with handle_errors("generating Policy Pack"):
                        with eta_progress("Drafting comprehensive Enterprise Security Policy..."):
                            res = st.session_state.ai_engine.generate_security_policy_pack(
                                st.session_state.current_notes
                            )
                            if res:
                                st.session_state.current_policy_pack = res
                                st.toast("Policy Pack generated successfully!")
                            else:
                                st.error("Failed to generate Policy Pack")

                if "current_policy_pack" in st.session_state:
                    policy = st.session_state.current_policy_pack
                    exec_tab, it_tab, emp_tab = st.tabs(
                        [
                            "Executive Policy",
                            "IT Implementation",
                            "Employee Guidelines",
                        ]
                    )

                    with exec_tab:
                        st.markdown(policy.executive_policy)
                        st.download_button(
                            "Download Executive Policy",
                            policy.executive_policy,
                            file_name=f"exec_policy_{finding.replace(' ', '_').lower()}.md",
                            mime="text/markdown",
                            key="exec_dl",
                        )
                    with it_tab:
                        st.markdown(policy.it_implementation_guideline)
                        st.download_button(
                            "Download IT Policy",
                            policy.it_implementation_guideline,
                            file_name=f"it_policy_{finding.replace(' ', '_').lower()}.md",
                            mime="text/markdown",
                            key="it_dl",
                        )
                    with emp_tab:
                        st.markdown(policy.employee_acceptable_use)
                        st.download_button(
                            "Download Employee Policy",
                            policy.employee_acceptable_use,
                            file_name=f"emp_policy_{finding.replace(' ', '_').lower()}.md",
                            mime="text/markdown",
                            key="emp_dl",
                        )
            with t_rca:
                _sub(
                    "Apply the '5 Whys' framework to determine the systemic failure behind this vulnerability."
                )

                if st.button(
                    "Generate RCA",
                    key="analyst_gen_rca",
                    use_container_width=True,
                    type="secondary",
                ):
                    with handle_errors("generating RCA"):
                        with eta_progress("Analyzing Root Causes..."):
                            res = st.session_state.ai_engine.generate_rca(
                                st.session_state.current_notes
                            )
                            if res:
                                st.session_state.current_rca = res
                                st.toast("RCA generated successfully!")
                            else:
                                st.error("Failed to generate RCA")

                if "current_rca" in st.session_state:
                    rca = st.session_state.current_rca
                    _table(
                        [
                            ("Why 1", rca.why_1),
                            ("Why 2", rca.why_2),
                            ("Why 3", rca.why_3),
                            ("Why 4", rca.why_4),
                            ("Why 5 (root cause)", _Raw(f"<b>{_esc(rca.why_5)}</b>")),
                        ]
                    )
                    _label("Systemic Fix Required")
                    st.markdown(rca.systemic_fix)
            with t_swarm:
                _sub(
                    "Deploys Red, Blue, and CTI agents to analyze the finding, then synthesizes a Unified Strategic Plan."
                )

                if st.button(
                    "Initialize Swarm Analysis",
                    key="analyst_gen_swarm",
                    use_container_width=True,
                    type="secondary",
                ):
                    with handle_errors("generating Swarm Synthesis"):
                        with eta_progress("Agents deliberating (this may take a minute)..."):
                            res = st.session_state.ai_engine.federated_synthesis(
                                st.session_state.current_notes
                            )
                            if res:
                                st.session_state.current_swarm_plan = res
                                st.toast("Swarm Synthesis Complete!")
                            else:
                                st.error("Failed to generate Swarm Synthesis.")

                if "current_swarm_plan" in st.session_state:
                    _label("Unified Strategic Operations Plan")
                    st.markdown(st.session_state.current_swarm_plan)
            with t_zta:
                _sub("Map this vulnerability against NIST 800-207 Zero Trust pillars.")

                if st.button(
                    "Generate ZTA Mapping",
                    key="analyst_gen_zta",
                    use_container_width=True,
                    type="secondary",
                ):
                    with handle_errors("generating ZTA Mapping"):
                        with eta_progress("Mapping to Zero Trust pillars..."):
                            res = st.session_state.ai_engine.generate_zta_mapping(
                                st.session_state.current_notes
                            )
                            if res:
                                st.session_state.current_zta = res
                                st.toast("ZTA Mapping Complete!")
                            else:
                                st.error("Failed to generate ZTA Mapping.")

                if "current_zta" in st.session_state:
                    zta = st.session_state.current_zta
                    _table(
                        [
                            ("Strategy", zta.zta_strategy),
                            ("Identity", zta.identity),
                            ("Device", zta.device),
                            ("Network", zta.network),
                            ("Application", zta.application),
                            ("Data", zta.data),
                        ]
                    )
            with t_fix:
                _sub(
                    "Generate a draft remediation script for analyst review and validation. Scripts must not be executed autonomously."
                )

                rem_lang = st.selectbox("Patch Language", ["Bash", "PowerShell", "Python"])
                if st.button(
                    "Generate Remediation Script Draft",
                    type="secondary",
                    use_container_width=True,
                    disabled=not bool(finding and finding.strip()),
                ):
                    with handle_errors("Remediation Script Drafting", show_technical=False):
                        with eta_progress("Drafting remediation script with Coder Model..."):
                            script_placeholder = st.empty()
                            full_script = ""

                            prompt = f"Write a {rem_lang} script to remediate the following finding: {finding}\n\nContext:\n{st.session_state.current_notes}\n\nEnsure it is safe, idempotent, and for defensive testing."

                            stream = st.session_state.ai_engine.provider.generate(
                                prompt=prompt,
                                system_prompt="You are an expert security engineer. Provide safe, defensive remediation code. Output as a markdown code block.",
                                model=Config.MODEL_NAME_CODER,
                                options={"temperature": 0.1},
                                stream=True,
                            )

                            for chunk in stream:
                                if "message" in chunk and "content" in chunk["message"]:
                                    content = chunk["message"]["content"]
                                    full_script += content
                                    script_placeholder.code(
                                        full_script + "▌", language=rem_lang.lower()
                                    )

                            full_script = st.session_state.ai_engine.sanitize_code_block(
                                full_script
                            )
                            labeled_script = (
                                f"# [DRAFT - REQUIRES ANALYST VALIDATION - DO NOT EXECUTE AUTONOMOUSLY]\n"
                                f"# Target: {st.session_state.get('current_host', 'Target')}\n"
                                f"# Finding: {finding}\n\n"
                                f"{full_script}"
                            )
                            script_placeholder.code(labeled_script, language=rem_lang.lower())
                            st.success("Remediation Script Draft Generated!")

        with st.expander("Defensive Verification PoC (Restricted Scope)", expanded=False):
            st.warning(
                "ACTIVE EXPLOITATION EXCLUDED: Per Purpose.md, automated or autonomous exploitation "
                "is intentionally excluded from the Project ASCENSION baseline. Generated scripts are non-executable "
                "draft Proofs-of-Concept provided solely for defensive validation and patch verification."
            )
            allow_poc = st.checkbox(
                "Enable Defensive PoC Review (Non-Executable Drafts Only)",
                value=False,
                key="chk_allow_poc_draft",
                help="Acknowledge intentional limitation per Purpose.md to review draft PoC specifications.",
            )

            if allow_poc:
                script_type = st.selectbox(
                    "Script Type", ["Python", "Bash", "Metasploit (Ruby)"]
                )

                if st.button("Generate Defensive PoC Draft"):
                    with handle_errors("generating exploit script", show_technical=False):
                        with eta_progress("Generating PoC Draft Code..."):
                            script_placeholder = st.empty()
                            full_script = ""

                            stream = st.session_state.ai_engine.generate_exploit_script(
                                finding,
                                st.session_state.current_notes,
                                script_type=script_type,
                                stream=True,
                            )

                            for chunk in stream:
                                if "message" in chunk and "content" in chunk["message"]:
                                    content = chunk["message"]["content"]
                                    full_script += content
                                    script_placeholder.code(
                                        full_script + "▌",
                                        language=script_type.lower().split()[0],
                                    )

                            full_script = st.session_state.ai_engine.sanitize_code_block(
                                full_script
                            )
                            labeled_script = (
                                f"# [DRAFT - DEFENSIVE VALIDATION ONLY - DO NOT EXECUTE AUTONOMOUSLY]\n"
                                f"# Target: {st.session_state.get('current_host', 'Target')}\n"
                                f"# Finding: {finding}\n\n"
                                f"{full_script}"
                            )
                            script_placeholder.code(
                                labeled_script, language=script_type.lower().split()[0]
                            )

                            st.session_state.current_exploit = labeled_script
                            st.session_state.current_exploit_type = script_type

                if "current_exploit" in st.session_state and st.session_state.current_exploit:
                    ext_map = {"Python": "py", "Bash": "sh", "Metasploit (Ruby)": "rb"}
                    saved_type = st.session_state.get("current_exploit_type", script_type)
                    ext = ext_map.get(saved_type, "txt")
                    safe_exploit_fn = get_safe_filename(f"poc_draft_{finding}", ext)

                    st.download_button(
                        "Download Draft PoC",
                        st.session_state.current_exploit,
                        safe_exploit_fn,
                        "text/plain",
                    )

                st.markdown("---")
                if st.button("Generate Metasploit Resource (.rc) Draft"):
                    with eta_progress("Drafting Metasploit resource script..."):
                        target_host = st.session_state.get("current_host") or "10.0.0.1"
                        rc_content = st.session_state.ai_engine.generate_metasploit_rc(
                            target_host, st.session_state.current_notes
                        )
                        if rc_content:
                            labeled_rc = (
                                f"# [DRAFT - METASPLOIT RESOURCE SPECIFICATION - ANALYST VALIDATION REQUIRED]\n"
                                f"# Target: {target_host}\n\n{rc_content}"
                            )
                            st.session_state.current_msf_rc = labeled_rc
                            st.success("MSF Resource Draft Generated!")
                        else:
                            st.error("Failed to generate MSF script.")

                if "current_msf_rc" in st.session_state and st.session_state.current_msf_rc:
                    st.code(st.session_state.current_msf_rc, language="bash")
                    safe_rc_fn = get_safe_filename(f"resource_draft_{finding}", "rc")
                    st.download_button(
                        "Download draft.rc",
                        st.session_state.current_msf_rc,
                        safe_rc_fn,
                        "text/plain",
                    )

    with st.container(border=True):
        _head("Knowledge Base Query", "Search ingested policy documents and compliance frameworks")
        kb_col1, kb_col2 = st.columns([3, 1])

        with kb_col1:
            kb_query = st.text_input(
                "Search Query",
                placeholder="e.g., 'password policy requirements' or 'PCI DSS encryption'",
                key="kb_query",
            )

        with kb_col2:
            num_results = st.number_input(
                "Results", min_value=1, max_value=20, value=6, key="kb_num_results"
            )

        if st.button("Search Knowledge Base", type="secondary", key="kb_search"):
            if not kb_query:
                st.warning("Please enter a search query")
            elif not st.session_state.get("ai_engine"):
                st.error("AI Engine not initialized")
            else:
                with eta_progress("Searching knowledge base..."):
                    results = st.session_state.ai_engine.search_knowledge_base(
                        kb_query, k=num_results
                    )

                if not results:
                    st.info(
                        "No relevant documents found. Try different keywords or ingest more documents."
                    )
                else:
                    st.success(f"Found {len(results)} relevant passages")

                    for i, result in enumerate(results, 1):
                        source = result.get("source", "Unknown source")
                        # Truncate source for title if too long
                        source_title = (source[:50] + "...") if len(source) > 50 else source

                        with st.expander(f"Result {i}: {source_title}"):
                            _table(
                                [
                                    ("Source", source),
                                    ("Relevance", f"{result.get('score', 'N/A'):.3f}"),
                                ]
                            )
                            st.markdown(result.get("content", "No content"))

                            # Option to use in report
                            if st.button("Use in Current Report", key=f"use_kb_{i}"):
                                current_notes = st.session_state.get("current_notes", "")
                                st.session_state.current_notes = (
                                    current_notes
                                    + f"\n\n[From KB - {source}]:\n{result.get('content', '')}"
                                )
                                st.success("Added to analyst notes")
                                st.rerun()
