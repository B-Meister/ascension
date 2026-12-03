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

# ----------------------------------------------------------------------------- presentation helpers
_CSS = """
<style>
.mx-lbl{ font-size:.64rem; font-weight:700; letter-spacing:.12em; text-transform:uppercase; color:var(--mute); margin:1.1rem 0 .45rem; }
.mx-src{ font-size:.7rem; color:var(--dim); font-family:ui-monospace,"Cascadia Mono",Consolas,monospace; padding:0 0 .7rem; margin:0 0 .2rem; letter-spacing:.01em; }
.mx-src b{ color:var(--soft); font-weight:600; } .mx-src i{ font-style:normal; color:var(--line2); padding:0 .45rem; }
.mx-legend{ display:flex; flex-wrap:wrap; gap:1.4rem; align-items:center; font-size:.7rem; color:var(--mute); margin:.2rem 0 .7rem; }
.mx-legend span{ display:inline-flex; align-items:center; gap:.45rem; }
.mx-sw{ display:inline-block; width:11px; height:11px; border:1px solid var(--line2); background:var(--panel); }
.mx-sw.hit{ background:rgba(233,162,59,.12); border-color:var(--acc); }
.mx-sw.grp{ border-color:var(--med); }
.mx-note{ color:var(--mute); font-size:.8rem; padding:.55rem .8rem; border:1px solid var(--line); border-left:2px solid var(--line2); background:var(--inset); margin:0 0 .7rem; }
.mx .mt-grid{ grid-auto-columns:minmax(150px,1fr); }
.mx .mt-col{ max-height:66vh; overflow-y:auto; padding-top:0; scrollbar-width:thin; scrollbar-color:var(--line2) transparent; }
.mx .mt-head{ position:sticky; top:0; z-index:2; background:var(--inset); padding-top:.65rem; }
.mx .mt-cell{ position:relative; }
.mx .mt-cell.hit{ padding-right:1.9rem; }
.mx .mt-cell b{ position:absolute; top:.3rem; right:.3rem; float:none; line-height:1.35; }
.mx .mt-cell.grp{ border-color:var(--med); box-shadow:none; }
.mx .mt-cell:not(.hit):hover{ border-color:var(--line2); color:var(--soft); }
.mx-tech{ display:flex; align-items:baseline; gap:.8rem; margin:.2rem 0 .6rem; }
.mx-tech code{ font-size:.9rem !important; }
.mx-tech b{ font-size:1.15rem; color:#fff; font-weight:650; letter-spacing:-.01em; }
.mx-prose{ color:var(--soft); font-size:.88rem; line-height:1.6; margin:.6rem 0 .2rem; }
.mx-ref{ font-family:ui-monospace,"Cascadia Mono",Consolas,monospace; font-size:.7rem; color:var(--dim); margin:.4rem 0 0; }
.mx-ref a{ color:var(--mute); }
.mx-list{ margin:0; padding:0; list-style:none; }
.mx-list li{ padding:.45rem 0; border-bottom:1px solid var(--line); font-size:.82rem; color:var(--soft); }
.mx-list li:last-child{ border-bottom:0; } .mx-list li small{ display:block; color:var(--dim); font-size:.72rem; margin-top:.15rem; }
.mx-list code{ margin-right:.5rem; }
table.pp-tbl td.mx-id, table.pp-tbl td.mx-num{ font-family:ui-monospace,"Cascadia Mono",Consolas,monospace; font-size:.76rem; }
table.pp-tbl td.mx-num{ text-align:right; color:#fff; } table.pp-tbl th.mx-num{ text-align:right; }
table.pp-tbl td.mx-wrap{ color:var(--mute); font-size:.74rem; line-height:1.45; }
.mx-tblwrap{ border:1px solid var(--line); background:var(--panel); max-height:420px; overflow:auto; }
.mx-tblwrap table.pp-tbl th{ position:sticky; top:0; }
</style>
"""


def _h(title: str, meta: str = "") -> None:
    """Section header row (same pp-h component the dashboard cards use)."""
    right = f"<span>{html.escape(meta)}</span>" if meta else ""
    st.markdown(f"<div class='pp-h'><b>{html.escape(title)}</b>{right}</div>", unsafe_allow_html=True)


def _lbl(text: str) -> None:
    st.markdown(f"<div class='mx-lbl'>{html.escape(text)}</div>", unsafe_allow_html=True)


def _table(headers, rows, id_cols=(), num_cols=(), wrap_cols=()) -> str:
    """Flat hairline HTML table (pp-tbl) with mono id/number columns. Cells are escaped here."""
    def cls(i):
        return " class='mx-id'" if i in id_cols else " class='mx-num'" if i in num_cols else " class='mx-wrap'" if i in wrap_cols else ""

    def hcls(i):
        return " class='mx-num'" if i in num_cols else ""
    head = "".join(f"<th{hcls(i)}>{html.escape(str(h))}</th>" for i, h in enumerate(headers))
    body = "".join("<tr>" + "".join(f"<td{cls(i)}>{html.escape(str(c))}</td>" for i, c in enumerate(r)) + "</tr>" for r in rows)
    return f"<div class='mx-tblwrap'><table class='pp-tbl'><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"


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
    _h("Finding to technique mapping", f"{mapped_n} of {len(findings)} mapped")
    for f in findings[:40]:
        sug = data.map_finding(f["text"], limit=4)
        with st.expander(f"{f['finding']}  |  {f['severity'] or 'n/a'}  |  {f['host'] or 'no host'}", expanded=False):
            if sug:
                st.markdown("<div class='mx-lbl' style='margin-top:.2rem'>Suggested techniques</div>"
                            + "".join(f"<span class='mt-chip'><span style='font-family:ui-monospace,Consolas,monospace;color:var(--mute)'>{html.escape(s['id'])}</span> "
                                      f"{html.escape(s['name'])} <span style='color:var(--dim)'>{int(s['score'] * 100)}%</span></span>" for s in sug),
                            unsafe_allow_html=True)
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
    c2.markdown("<div style='height:1.7rem'></div>", unsafe_allow_html=True)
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
    overlap_n = len(grp_parents & mapped_parents)
    tactics_hit = sum(1 for t in data.tactics if any(x["id"] in mapped_parents for x in data.tactic_techniques(t["shortname"])))
    st.markdown(
        "<div class='pp-stats'>"
        f"<div><small>Techniques hit</small><b>{len(mapped_parents)}</b><i>of {len(data.techniques) - sum(len(v) for v in data.subs.values())}</i></div>"
        f"<div><small>Tactics with findings</small><b>{tactics_hit}</b><i>of {len(data.tactics)}</i></div>"
        f"<div><small>Finding links</small><b>{sum(counts.values())}</b><i>technique mappings</i></div>"
        f"<div><small>Group overlap</small><b>{overlap_n if grp_parents else '-'}</b><i>{html.escape(grp_name) if grp_parents else 'no overlay'}</i></div>"
        "</div>", unsafe_allow_html=True)
    st.markdown(
        "<div class='mx-legend'><span><i class='mx-sw hit'></i>Technique enabled by a finding (badge = finding count)</span>"
        "<span><i class='mx-sw grp'></i>Technique used by the overlaid threat group</span>"
        "<span><i class='mx-sw'></i>No finding</span></div>", unsafe_allow_html=True)
    if only and not mapped_parents:
        st.markdown("<div class='mx-note'>No findings are mapped yet. Run Auto-map on the Findings mapping tab, or turn off Only mapped to browse the full matrix.</div>",
                    unsafe_allow_html=True)
    st.markdown(f"<div class='mx'><div class='mt-wrap'><div class='mt-grid'>{''.join(cols)}</div></div></div>", unsafe_allow_html=True)


def _tab_explorer(data):
    q = st.text_input("Search techniques", key="mitre_q", placeholder="e.g. kerberoasting, T1190, credential dumping")
    pool = data.search(q, 30) if q.strip() else [t for t in sorted(data.techniques.values(), key=lambda x: x["id"])]
    if not pool:
        st.info("No techniques match that search.")
        return
    t = data.technique(st.selectbox("Technique", [p["id"] for p in pool], key="mitre_pick", format_func=data.label))
    url = f"https://attack.mitre.org/techniques/{t['id'].replace('.', '/')}/"
    st.markdown("<div class='pp-h' style='margin-top:.6rem'><b>Technique detail</b></div>"
                f"<div class='mx-tech'><code>{html.escape(t['id'])}</code><b>{html.escape(t['name'])}</b></div>", unsafe_allow_html=True)
    st.markdown("".join(f"<span class='mt-chip'>{html.escape(data.tactic_by_short[s]['name'])}</span>" for s in t["tactics"] if s in data.tactic_by_short)
                + "".join(f"<span class='mt-chip' style='color:var(--mute)'>{html.escape(p)}</span>" for p in t["platforms"]), unsafe_allow_html=True)
    left, right = st.columns([3, 2], gap="large")
    with left:
        _lbl("Description")
        st.markdown(f"<div class='mx-prose' style='margin-top:0'>{html.escape(t['description'])}</div>"
                    f"<div class='mx-ref'>Reference: <a href='{html.escape(url)}'>{html.escape(url)}</a></div>", unsafe_allow_html=True)
        subs = [data.techniques[s] for s in sorted(data.subs.get(t["id"], []))]
        if subs:
            _lbl("Sub-techniques")
            st.markdown("<ul class='mx-list'>" + "".join(f"<li><code>{html.escape(s['id'])}</code>{html.escape(s['name'])}</li>" for s in subs) + "</ul>",
                        unsafe_allow_html=True)
        if t["detection"]:
            _lbl("Detection")
            items = []
            for d in t["detection"]:
                extra = f" (data: {', '.join(d['data_components'])})" if d["data_components"] else ""
                note = "".join(f"<small>{html.escape(a)}</small>" for a in d["analytics"][:1])
                items.append(f"<li><code>{html.escape(d['id'])}</code>{html.escape(d['name'])}<span style='color:var(--dim)'>{html.escape(extra)}</span>{note}</li>")
            st.markdown("<ul class='mx-list'>" + "".join(items) + "</ul>", unsafe_allow_html=True)
    with right:
        if t["mitigations"]:
            _lbl("Mitigations")
            st.markdown(_table(["ID", "Mitigation", "How it helps"],
                               [[m["id"], data.mitigations.get(m["id"], {}).get("name", ""), m["how"]] for m in t["mitigations"]],
                               id_cols=(0,), wrap_cols=(2,)), unsafe_allow_html=True)
        if t["groups"]:
            _lbl("Groups using it")
            st.markdown("".join(f"<span class='mt-chip'>{html.escape(data.groups[g]['name'])}</span>" for g in t["groups"][:15] if g in data.groups)
                        + (f"<span class='mt-chip' style='color:var(--dim)'>+{len(t['groups']) - 15} more</span>" if len(t["groups"]) > 15 else ""),
                        unsafe_allow_html=True)
        if t["software"]:
            _lbl("Software")
            st.markdown("".join(f"<span class='mt-chip'>{html.escape(data.software[s]['name'])}</span>" for s in t["software"][:10] if s in data.software),
                        unsafe_allow_html=True)
    st.write("")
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
        _h("Priority mitigations", "ranked by techniques addressed")
        mits = data.top_mitigations(ids, 12)
        if mits:
            st.markdown(_table(["ID", "Mitigation", "Covers", "Techniques"],
                               [[m["id"], m["name"], len(m["covers"]), ", ".join(m["covers"])] for m in mits],
                               id_cols=(0,), num_cols=(2,), wrap_cols=(3,)), unsafe_allow_html=True)
            _lbl("Mitigation detail")
            for m in mits[:5]:
                with st.expander(f"{m['id']} {m['name']}"):
                    st.write(m["description"])
                    if m["how"]:
                        st.caption(m["how"])
        else:
            st.caption("No mitigations recorded for these techniques.")
    with right:
        _h("Likely adversaries", "overlap with your mapped techniques")
        ranked = data.rank_groups(ids, 10)
        if ranked:
            st.markdown(_table(["Group", "Aliases", "Overlap", "Group total"],
                               [[g["name"], ", ".join(g["aliases"][:3]), g["overlap"], g["group_total"]] for g in ranked],
                               num_cols=(2, 3), wrap_cols=(1,)), unsafe_allow_html=True)
            pick = st.selectbox("Group detail", [g["id"] for g in ranked], key="mitre_grp_pick",
                                format_func=lambda gid: data.groups[gid]["name"])
            ov = data.group_overlap(pick, ids)
            st.markdown(f"<div class='mx-prose' style='font-size:.82rem'>{html.escape(ov['group']['description'])}</div>", unsafe_allow_html=True)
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
    _h("Report export", f"{len(ids)} techniques across {len(_mappings())} mapped findings")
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
    st.markdown(_CSS, unsafe_allow_html=True)
    st.markdown(
        f"<div class='mx-src'><b>{html.escape(str(data.meta['name']))} v{html.escape(str(data.meta['version']))}</b><i>/</i>updated {html.escape(str(data.meta['modified']))}"
        f"<i>/</i>{len(data.techniques)} techniques<i>/</i>{len(data.groups)} groups<i>/</i>{len(data.mitigations)} mitigations"
        "<i>/</i>source mitre-attack/attack-stix-data, loaded offline</div>", unsafe_allow_html=True)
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
