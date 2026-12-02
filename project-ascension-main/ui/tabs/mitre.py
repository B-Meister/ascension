"""
Project ASCENSION | MITRE ATT&CK analysis page.

Maps the engagement's findings (current scan + saved reports) to ATT&CK techniques using the
official mitre-attack/attack-stix-data dataset (modules/mitre_attack.py), then analyses them:
matrix heat-map, technique explorer, likely threat groups, prioritised mitigations and exports
(ATT&CK Navigator layer, CSV, Markdown for the report notes). Works fully offline.
"""
import csv
import hashlib
import html
import io
import json
from collections import defaultdict
from typing import Dict, List

import pandas as pd
import streamlit as st

from modules import mitre_attack
from modules.logger import get_ui_logger
from ui.pentestpad import _history
from ui.progress import eta_progress

ui_logger = get_ui_logger()

_MATRIX_CSS = """
<style>
.mt-wrap { overflow-x:auto; padding-bottom:.5rem; }
.mt-grid { display:grid; grid-auto-flow:column; grid-auto-columns:minmax(138px,1fr); gap:.4rem; min-width:max-content; }
.mt-col { background:#121215; border:1px solid #222226; border-radius:10px; padding:.4rem; }
.mt-head { font-size:.72rem; font-weight:700; color:#fff; padding:.35rem .3rem .5rem; border-bottom:1px solid #222226; margin-bottom:.35rem; }
.mt-head small { display:block; color:#8b8b95; font-weight:500; margin-top:.1rem; }
.mt-cell { font-size:.68rem; color:#b9b9c1; background:#18181c; border:1px solid #202025; border-radius:6px; padding:.3rem .4rem; margin-bottom:.25rem; line-height:1.2; }
.mt-cell i { font-style:normal; color:#6f6f79; display:block; font-size:.6rem; }
.mt-cell.hit { background:#3a2a0d; border-color:#e9a23b; color:#ffd58a; }
.mt-cell.grp { box-shadow:inset 0 0 0 1px #4aa8ff; }
.mt-cell.hit.grp { background:#3a2a0d; }
.mt-cell b { float:right; background:#e9a23b; color:#1a1206; border-radius:8px; padding:0 .35rem; font-size:.62rem; }
.mt-chip { display:inline-block; background:#1d1d22; border:1px solid #2a2a30; border-radius:999px; padding:.1rem .6rem; margin:0 .3rem .3rem 0; font-size:.72rem; color:#cfcfd6; }
</style>
"""


# ----------------------------------------------------------------------------- findings
def _fkey(host: str, finding: str) -> str:
    return hashlib.md5(f"{host}|{finding}".encode("utf-8")).hexdigest()[:10]


def _collect_findings() -> List[Dict[str, str]]:
    """Distinct findings from the current scan and saved reports (host + finding identity)."""
    scan = st.session_state.get("scan_data")
    details: Dict[str, str] = {}
    if isinstance(scan, pd.DataFrame) and not scan.empty:
        for _, r in scan.iterrows():
            details[_fkey(str(r.get("Host", "") or ""), str(r.get("Finding", "") or ""))] = str(r.get("Details", "") or "")
    out, seen = [], set()
    df = _history()
    if not df.empty and "finding" in df.columns:
        for _, r in df.iterrows():
            host = str(r.get("host", "") or "")
            name = str(r.get("finding", "") or "").strip()
            if not name:
                continue
            k = _fkey(host, name)
            if k in seen:
                continue
            seen.add(k)
            out.append({"key": k, "finding": name, "host": host, "severity": str(r.get("severity", "") or ""),
                        "text": f"{name}. {details.get(k, '')}".strip()})
    return out


def _mappings() -> Dict[str, List[str]]:
    return st.session_state.setdefault("mitre_mappings", {})


def _selected_ids() -> List[str]:
    return sorted({t for ids in _mappings().values() for t in ids})


def _technique_counts() -> Dict[str, int]:
    counts: Dict[str, int] = defaultdict(int)
    for ids in _mappings().values():
        for t in ids:
            counts[t] += 1
    return dict(counts)


def _set_map(key: str, ids: List[str]) -> None:
    """Store a finding's mapping AND its selector's widget state. Streamlit keeps a widget's own
    state once it exists and ignores a new `default`, so without this a stale (empty) selector
    would overwrite results produced by Auto-map / AI mapping on the next rerun."""
    _mappings()[key] = ids
    st.session_state[f"mitre_sel_{key}"] = ids


def _auto_map(data, findings) -> int:
    n = 0
    for f in findings:
        ids = [r["id"] for r in data.map_finding(f["text"], limit=3) if r["score"] >= 0.5]
        if ids:
            _set_map(f["key"], ids)
            n += 1
    return n


def _ai_map(data, findings, cap: int = 15) -> int:
    """Ask the model for techniques, keeping only IDs that exist in the real ATT&CK dataset."""
    from modules.schemas import Mitre_Extraction

    engine = st.session_state.get("ai_engine")
    if engine is None or not hasattr(engine, "generate_structured_data"):
        return 0
    n = 0
    for f in findings[:cap]:
        res = engine.generate_structured_data(
            Mitre_Extraction,
            f"Map this penetration-test finding to MITRE ATT&CK enterprise techniques (use IDs like T1190 or T1059.001):\n{f['text']}",
            "You are a threat-intelligence analyst. Return only techniques that this finding directly enables.",
        )
        if not res:
            continue
        ids = data.validate(t.t_code for t in res.techniques)
        if ids:
            _set_map(f["key"], sorted(set(_mappings().get(f["key"], [])) | set(ids)))
            n += 1
    return n


# ----------------------------------------------------------------------------- report text
def _summary_markdown(data, findings) -> str:
    ids = _selected_ids()
    if not ids:
        return ""
    by_key = {f["key"]: f for f in findings}
    lines = [f"## MITRE ATT&CK Analysis (Enterprise ATT&CK v{data.meta['version']})", ""]
    lines.append("### Findings mapped to techniques")
    for k, tids in _mappings().items():
        if k in by_key and tids:
            f = by_key[k]
            lines.append(f"- **{f['finding']}** ({f['severity'] or 'n/a'}, {f['host'] or 'n/a'}): " + "; ".join(data.label(t) for t in tids))
    lines += ["", "### Tactic coverage"]
    for row in data.coverage(ids):
        if row["mapped"]:
            lines.append(f"- {row['tactic']}: {row['mapped']} technique(s) - " + ", ".join(row["techniques"]))
    mits = data.top_mitigations(ids, 8)
    if mits:
        lines += ["", "### Priority mitigations"]
        lines += [f"- {m['id']} {m['name']} (addresses {len(m['covers'])} mapped technique(s))" for m in mits]
    grps = data.rank_groups(ids, 5)
    if grps:
        lines += ["", "### Threat groups using these techniques"]
        lines += [f"- {g['name']}: {g['overlap']} of its {g['group_total']} techniques overlap" for g in grps]
    return "\n".join(lines)


def _csv(data, findings) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["finding", "host", "severity", "technique_id", "technique", "tactics", "mitigations"])
    by_key = {f["key"]: f for f in findings}
    for k, tids in _mappings().items():
        f = by_key.get(k)
        if not f:
            continue
        for tid in tids:
            t = data.technique(tid)
            if t:
                w.writerow([f["finding"], f["host"], f["severity"], tid, t["name"],
                            "|".join(data.tactic_by_short[s]["name"] for s in t["tactics"] if s in data.tactic_by_short),
                            "|".join(m["id"] for m in t["mitigations"])])
    return buf.getvalue()


# ----------------------------------------------------------------------------- tabs
def _tab_mapping(data, findings):
    c1, c2, c3 = st.columns(3)
    if c1.button("Auto-map findings", key="mitre_btn_auto", use_container_width=True, type="primary",
                 help="Deterministic mapping from finding text using known vulnerability classes and keyword matching."):
        n = _auto_map(data, findings)
        st.toast(f"Mapped {n} of {len(findings)} findings") if findings else st.warning("No findings to map yet.")
    if c2.button("AI-assisted mapping", key="mitre_btn_ai", use_container_width=True,
                 help="Asks the local model for techniques; only IDs that exist in the ATT&CK dataset are kept."):
        if not findings:
            st.warning("No findings to map yet.")
        else:
            with eta_progress("Mapping findings to ATT&CK with the model..."):
                n = _ai_map(data, findings)
            st.toast(f"AI mapped {n} findings") if n else st.warning("The model returned no valid techniques.")
    if c3.button("Clear mappings", key="mitre_btn_clear", use_container_width=True):
        st.session_state["mitre_mappings"] = {}
        for k in [k for k in st.session_state if str(k).startswith("mitre_sel_")]:
            del st.session_state[k]
        st.rerun()

    ids = _selected_ids()
    mapped_n = sum(1 for f in findings if _mappings().get(f["key"]))
    cov = data.coverage(ids)
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Findings mapped", f"{mapped_n}/{len(findings)}")
    m2.metric("Distinct techniques", len({data.parent_id(i) for i in ids}))
    m3.metric("Tactics touched", f"{sum(1 for c in cov if c['mapped'])}/{len(data.tactics)}")
    m4.metric("ATT&CK version", data.meta["version"])

    if not findings:
        st.info("No findings yet. Upload a scan in Live Ops (or save a report) and they will appear here for mapping.")
        return
    all_ids = sorted(data.techniques)
    for f in findings[:40]:
        sug = data.map_finding(f["text"], limit=4)
        with st.expander(f"{f['finding']}  |  {f['severity'] or 'n/a'}  |  {f['host'] or 'no host'}", expanded=False):
            if sug:
                st.caption("Suggested: " + " | ".join(f"{s['id']} {s['name']} ({int(s['score'] * 100)}%)" for s in sug))
            cur = [i for i in _mappings().get(f["key"], []) if i in data.techniques]
            wk = f"mitre_sel_{f['key']}"
            if wk not in st.session_state:
                st.session_state[wk] = cur
            sel = st.multiselect("ATT&CK techniques", all_ids, key=wk, format_func=data.label,
                                 help="Edit freely; the analysis tabs update from these selections.")
            if sel != cur:
                _mappings()[f["key"]] = sel
                st.rerun()
    if len(findings) > 40:
        st.caption(f"Showing the first 40 of {len(findings)} findings.")


def _tab_matrix(data):
    counts = _technique_counts()
    mapped_parents = {data.parent_id(t) for t in counts}
    parent_counts: Dict[str, int] = defaultdict(int)
    for t, n in counts.items():
        parent_counts[data.parent_id(t)] += n
    c1, c2, c3 = st.columns([2, 1, 2])
    platforms = sorted({p for t in data.techniques.values() for p in t["platforms"]})
    plat = c1.multiselect("Platforms", platforms, key="mitre_plat", placeholder="All platforms")
    only = c2.toggle("Only mapped", key="mitre_only", help="Hide techniques with no findings")
    names = {g["name"]: gid for gid, g in data.groups.items()}
    grp_name = c3.selectbox("Overlay threat group", ["None"] + sorted(names, key=str.lower), key="mitre_grp_overlay")
    grp_parents = set()
    if grp_name != "None":
        grp_parents = {data.parent_id(t) for t in data.groups[names[grp_name]]["techniques"] if t in data.techniques}

    cols = []
    for tac in data.tactics:
        techs = data.tactic_techniques(tac["shortname"])
        if plat:
            techs = [t for t in techs if set(plat) & set(t["platforms"])]
        if only:
            techs = [t for t in techs if t["id"] in mapped_parents]
        cells = []
        for t in techs:
            cls = ("hit " if t["id"] in mapped_parents else "") + ("grp" if t["id"] in grp_parents else "")
            badge = f"<b>{parent_counts[t['id']]}</b>" if t["id"] in parent_counts else ""
            cells.append(f"<div class='mt-cell {cls}' title='{html.escape(t['name'])}'>{badge}{html.escape(t['name'])}<i>{t['id']}</i></div>")
        hit = sum(1 for t in techs if t["id"] in mapped_parents)
        cols.append(f"<div class='mt-col'><div class='mt-head'>{html.escape(tac['name'])}<small>{hit}/{len(techs)} with findings</small></div>{''.join(cells)}</div>")
    st.markdown(_MATRIX_CSS + f"<div class='mt-wrap'><div class='mt-grid'>{''.join(cols)}</div></div>", unsafe_allow_html=True)
    st.caption("Amber = techniques your findings enable (badge = findings). Blue outline = technique used by the overlaid threat group.")


def _tab_explorer(data):
    q = st.text_input("Search techniques", key="mitre_q", placeholder="e.g. kerberoasting, T1190, credential dumping")
    pool = data.search(q, 30) if q.strip() else [t for t in sorted(data.techniques.values(), key=lambda x: x["id"])]
    if not pool:
        st.info("No techniques match that search.")
        return
    t = data.technique(st.selectbox("Technique", [p["id"] for p in pool], key="mitre_pick", format_func=data.label))
    url = f"https://attack.mitre.org/techniques/{t['id'].replace('.', '/')}/"
    st.markdown(f"### {t['id']} - {t['name']}")
    st.markdown("".join(f"<span class='mt-chip'>{html.escape(data.tactic_by_short[s]['name'])}</span>" for s in t["tactics"] if s in data.tactic_by_short)
                + "".join(f"<span class='mt-chip'>{html.escape(p)}</span>" for p in t["platforms"]), unsafe_allow_html=True)
    st.write(t["description"])
    st.caption(f"Reference: {url}")
    subs = [data.techniques[s] for s in sorted(data.subs.get(t["id"], []))]
    if subs:
        st.markdown("**Sub-techniques:** " + ", ".join(f"{s['id']} {s['name']}" for s in subs))
    if t["detection"]:
        st.markdown("**Detection**")
        for d in t["detection"]:
            st.markdown(f"- **{d['id']} {d['name']}**" + (f" (data: {', '.join(d['data_components'])})" if d["data_components"] else ""))
            for a in d["analytics"][:1]:
                st.caption(a)
    if t["mitigations"]:
        st.markdown("**Mitigations**")
        st.dataframe(pd.DataFrame([{"ID": m["id"], "Mitigation": data.mitigations.get(m["id"], {}).get("name", ""), "How it helps": m["how"]}
                                   for m in t["mitigations"]]), hide_index=True, use_container_width=True)
    if t["groups"]:
        st.markdown("**Groups using it:** " + ", ".join(data.groups[g]["name"] for g in t["groups"][:15] if g in data.groups)
                    + (f" (+{len(t['groups']) - 15} more)" if len(t["groups"]) > 15 else ""))
    if t["software"]:
        st.markdown("**Software:** " + ", ".join(data.software[s]["name"] for s in t["software"][:10] if s in data.software))
    if st.button("Add to report notes", key=f"mitre_btn_note_{t['id']}"):
        st.session_state["current_notes"] = (st.session_state.get("current_notes", "") + f"\nMITRE ATT&CK: {t['id']} {t['name']} ({', '.join(t['tactics'])})").strip()
        st.toast(f"Added {t['id']} to the report notes")


def _tab_threats(data):
    ids = _selected_ids()
    if not ids:
        st.info("Map at least one finding to a technique first (Findings mapping tab).")
        return
    left, right = st.columns(2, gap="large")
    with left:
        st.markdown("#### Priority mitigations")
        st.caption("Ranked by how many of your mapped techniques each one addresses.")
        mits = data.top_mitigations(ids, 12)
        if mits:
            st.dataframe(pd.DataFrame([{"ID": m["id"], "Mitigation": m["name"], "Covers": len(m["covers"]), "Techniques": ", ".join(m["covers"])}
                                       for m in mits]), hide_index=True, use_container_width=True)
            for m in mits[:5]:
                with st.expander(f"{m['id']} {m['name']}"):
                    st.write(m["description"])
                    if m["how"]:
                        st.caption(m["how"])
        else:
            st.caption("No mitigations recorded for these techniques.")
    with right:
        st.markdown("#### Likely adversaries")
        st.caption("Groups whose known techniques overlap your findings the most.")
        ranked = data.rank_groups(ids, 10)
        if ranked:
            st.dataframe(pd.DataFrame([{"Group": g["name"], "Aliases": ", ".join(g["aliases"][:3]), "Overlap": g["overlap"],
                                        "Group total": g["group_total"]} for g in ranked]), hide_index=True, use_container_width=True)
            pick = st.selectbox("Group detail", [g["id"] for g in ranked], key="mitre_grp_pick",
                                format_func=lambda gid: data.groups[gid]["name"])
            ov = data.group_overlap(pick, ids)
            st.write(ov["group"]["description"])
            st.metric("Group techniques exposed by your findings", f"{ov['pct_of_group']}%", f"{len(ov['overlap'])} of {ov['group_total']}")
            st.caption("Overlapping: " + ", ".join(data.label(t) for t in ov["overlap"]))
        else:
            st.caption("No threat group uses these techniques.")


def _tab_export(data, findings):
    ids = _selected_ids()
    if not ids:
        st.info("Map at least one finding to a technique first (Findings mapping tab).")
        return
    md = _summary_markdown(data, findings)
    st.text_area("ATT&CK summary (Markdown)", md, height=260, key="mitre_md_preview")
    c1, c2, c3, c4 = st.columns(4)
    layer = data.navigator_layer(_technique_counts(), name=f"{st.session_state.get('program_name', 'ASCENSION')} - findings",
                                 description="Generated by Project ASCENSION")
    c1.download_button("Navigator layer (JSON)", json.dumps(layer, indent=2), "ascension_attack_layer.json", "application/json",
                       key="mitre_btn_dl_layer", use_container_width=True)
    c2.download_button("Mapping (CSV)", _csv(data, findings), "ascension_attack_mapping.csv", "text/csv",
                       key="mitre_btn_dl_csv", use_container_width=True)
    c3.download_button("Summary (Markdown)", md, "ascension_attack_summary.md", "text/markdown",
                       key="mitre_btn_dl_md", use_container_width=True)
    if c4.button("Add to report notes", key="mitre_btn_to_notes", use_container_width=True, type="primary",
                 help="Appends this analysis to the notes the Analyst Workbench uses for report generation."):
        st.session_state["current_notes"] = (st.session_state.get("current_notes", "") + "\n\n" + md).strip()
        st.toast("ATT&CK analysis added to the report notes")


def render_mitre_tab() -> None:
    """Render the MITRE ATT&CK analysis page."""
    data = mitre_attack.load()
    if data is None:
        st.error("The ATT&CK dataset is not built yet.")
        st.code("python scripts/build_mitre_data.py --download", language="bash")
        st.caption("Downloads mitre-attack/attack-stix-data and writes data/mitre/attack_enterprise.json (needs internet once).")
        return
    findings = _collect_findings()
    st.caption(f"{data.meta['name']} v{data.meta['version']} (updated {data.meta['modified']}) - {len(data.techniques)} techniques, "
               f"{len(data.groups)} groups, {len(data.mitigations)} mitigations - source: mitre-attack/attack-stix-data, loaded offline.")
    t1, t2, t3, t4, t5 = st.tabs(["Findings mapping", "Matrix", "Technique explorer", "Threats & mitigations", "Export"])
    with t1:
        _tab_mapping(data, findings)
    with t2:
        _tab_matrix(data)
    with t3:
        _tab_explorer(data)
    with t4:
        _tab_threats(data)
    with t5:
        _tab_export(data, findings)
