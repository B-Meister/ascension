"""
Project ASCENSION | Master theme.

One theme, no switcher. Native tokens (colors, 2px radius, chart palette) live in
.streamlit/config.toml; this module adds the finishing layer: density, typography, hairline
borders, flat controls, the navigation rail, dashboard components and a matching Plotly
template. Everything is self-hosted CSS (system fonts only) so it stays air-gap safe.

Design language: near-black surfaces, 1px hairlines instead of shadows, 2px corners, one amber
accent reserved for state (active, focus, primary action), severity colors only for severity.
"""

import streamlit as st

CHART_TEMPLATE = "ascension"

ACCENT = "#e9a23b"
COLORWAY = [ACCENT, "#4d9be6", "#3fb68b", "#e5484d", "#9b87f5", "#8a919c"]

_FONT = '"Inter","Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,Roboto,"Helvetica Neue",Arial,sans-serif'
_MONO = '"JetBrains Mono","Cascadia Mono","Cascadia Code",Consolas,"SFMono-Regular",Menlo,monospace'


def _register_plotly_template() -> None:
    """Register a transparent, hairline-grid Plotly template that matches the theme."""
    import plotly.graph_objects as go
    import plotly.io as pio

    if CHART_TEMPLATE in pio.templates:
        return
    t = go.layout.Template(pio.templates["plotly_dark"])
    axis = dict(gridcolor="#1c2025", zerolinecolor="#2a3038", linecolor="#2a3038", ticks="outside", tickcolor="#2a3038",
                title=dict(font=dict(size=12, color="#8a919c")))
    t.layout.update(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", colorway=COLORWAY,
        font=dict(family=_FONT, color="#c4c9d1", size=12),
        xaxis=axis, yaxis=axis,
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(size=11, color="#a8aeb8")),
        hoverlabel=dict(bgcolor="#14171b", bordercolor=ACCENT, font=dict(family=_FONT, color="#e7e9ee", size=12)),
        margin=dict(l=44, r=20, t=44, b=40),
        title=dict(font=dict(size=13, color="#e7e9ee"), x=0.01),
    )
    pio.templates[CHART_TEMPLATE] = t


def master_css() -> str:
    return (
        """
<style>
:root{
  --bg:#0a0b0d; --panel:#0f1114; --panel2:#13161a; --inset:#0b0c0e;
  --line:#1d2127; --line2:#2a3038; --text:#e7e9ee; --soft:#c4c9d1; --mute:#8a919c; --dim:#5f6670;
  --acc:#e9a23b; --acc-d:#b9801f; --r:2px;
  --crit:#e5484d; --high:#f0883e; --med:#4d9be6; --low:#3fb68b;
}
html, body, .stApp, [class*="css"]{ font-family:__FONT__ !important; -webkit-font-smoothing:antialiased; font-feature-settings:"tnum" 1,"cv11" 1; }
.stApp{ background:var(--bg) !important; color:var(--text); }
code, pre, kbd, samp, [data-testid="stCode"] *{ font-family:__MONO__ !important; font-size:.84em !important; }
pre, [data-testid="stCode"] pre{ background:var(--inset) !important; border:1px solid var(--line); border-radius:var(--r) !important; }
:not(pre) > code{ background:#161a1f; border:1px solid var(--line); border-radius:var(--r); padding:.05em .35em; color:#f0c667; }
a{ color:var(--acc) !important; text-decoration:none !important; } a:hover{ text-decoration:underline !important; }
hr{ border-color:var(--line) !important; margin:1rem 0 !important; }
::selection{ background:rgba(233,162,59,.35); }
::-webkit-scrollbar{ width:8px; height:8px; } ::-webkit-scrollbar-track{ background:transparent; }
::-webkit-scrollbar-thumb{ background:#262b32; border-radius:0; } ::-webkit-scrollbar-thumb:hover{ background:#38404a; }

/* ---------- layout chrome ---------- */
header[data-testid="stHeader"]{ background:transparent !important; height:2.4rem; }
[data-testid="stAppDeployButton"], .stAppDeployButton, .stDeployButton, [data-testid="stDecoration"]{ display:none !important; }
.block-container, [data-testid="stMainBlockContainer"]{ padding:1.2rem 2.2rem 3rem !important; max-width:1680px !important; }
[data-testid="stVerticalBlock"]{ gap:.9rem; }
h1,h2,h3,h4,h5,h6{ letter-spacing:-.005em; color:var(--text); }
h1{ font-size:1.45rem !important; font-weight:650 !important; margin:0 0 .6rem !important; padding:0 !important; }
h2{ font-size:1.12rem !important; font-weight:650 !important; padding:.3rem 0 .2rem !important; }
h3{ font-size:.98rem !important; font-weight:650 !important; padding:.2rem 0 .1rem !important; }
h4,h5,h6{ font-size:.88rem !important; font-weight:650 !important; padding:.1rem 0 !important; }
[data-testid="stMain"] h3, [data-testid="stMain"] h4{
  font-size:.7rem !important; font-weight:700 !important; text-transform:uppercase; letter-spacing:.13em; color:var(--soft) !important;
  padding:.2rem 0 .5rem !important; margin:.5rem 0 .2rem !important; border-bottom:1px solid var(--line); }
[data-testid="stMain"] [data-testid="stExpander"] h3, [data-testid="stMain"] [data-testid="stExpander"] h4{ border-bottom:0; }
p, li{ font-size:.9rem; line-height:1.55; }
[data-testid="stCaptionContainer"], .stCaption, small{ color:var(--mute) !important; font-size:.78rem !important; }
[data-testid="stWidgetLabel"] p, label p{ font-size:.76rem !important; font-weight:600 !important; color:var(--mute) !important; letter-spacing:.02em; }

/* ---------- sidebar ---------- */
section[data-testid="stSidebar"]{ background:#0c0d10 !important; border-right:1px solid var(--line); min-width:260px; }
section[data-testid="stSidebar"] [data-testid="stSidebarUserContent"]{ padding:1rem .9rem 2rem; }
section[data-testid="stSidebar"] [data-testid="stVerticalBlock"]{ gap:.55rem; }
section[data-testid="stSidebar"] h3, section[data-testid="stSidebar"] h2{
  font-size:.66rem !important; font-weight:700 !important; text-transform:uppercase; letter-spacing:.14em;
  color:var(--dim) !important; margin:1.1rem 0 0 !important; padding:0 0 .45rem !important; }
section[data-testid="stSidebar"] hr{ margin:.7rem 0 !important; }
.pp-brand{ display:flex; align-items:center; gap:.65rem; padding:.15rem 0 1rem; border-bottom:1px solid var(--line); margin-bottom:.8rem; }
.pp-brand b{ display:block; font-size:.98rem; letter-spacing:.2em; color:#fff; font-weight:700; line-height:1.1; }
.pp-brand small{ display:block; font-size:.58rem !important; color:var(--dim) !important; letter-spacing:.24em; text-transform:uppercase; margin-top:.3rem; }
.st-key-nav_page div[role="radiogroup"]{ gap:0; }
.st-key-nav_page label[data-baseweb="radio"]{ width:100%; margin:0; padding:.62rem .8rem; border-radius:0; border-left:2px solid transparent;
  color:var(--mute); transition:background .12s,color .12s,border-color .12s; }
.st-key-nav_page label[data-baseweb="radio"] > div:first-child{ display:none !important; }
.st-key-nav_page label[data-baseweb="radio"]:hover{ background:#12151a; color:var(--text); }
.st-key-nav_page label[data-baseweb="radio"]:has(input:checked){ background:linear-gradient(90deg,rgba(233,162,59,.10),rgba(233,162,59,0) 70%); color:#fff; border-left-color:var(--acc); }
.st-key-nav_page label[data-baseweb="radio"] span[role="img"]{ font-size:1.2rem !important; vertical-align:-.24em !important; margin-right:.6rem; color:var(--dim); transition:color .12s; }
.st-key-nav_page label[data-baseweb="radio"]:hover span[role="img"]{ color:var(--soft); }
.st-key-nav_page label[data-baseweb="radio"]:has(input:checked) span[role="img"]{ color:var(--acc); }
.st-key-nav_page label[data-baseweb="radio"] p{ font-size:.88rem !important; font-weight:550 !important; color:inherit !important; letter-spacing:0; line-height:1.4; }

/* ---------- surfaces ---------- */
div[data-testid="stVerticalBlockBorderWrapper"]{ background:var(--panel); border:1px solid var(--line) !important; border-radius:var(--r) !important; box-shadow:none; }
div[data-testid="stExpander"]{ border:0 !important; }
div[data-testid="stExpander"] details{ background:var(--panel); border:1px solid var(--line) !important; border-radius:var(--r) !important; }
div[data-testid="stExpander"] details[open] > summary{ border-bottom:1px solid var(--line); }
div[data-testid="stExpander"] summary{ font-weight:600; font-size:.86rem; padding:.55rem .8rem; }
div[data-testid="stExpander"] summary:hover{ background:#12151a; }
div[data-testid="stMetric"]{ background:var(--panel); border:1px solid var(--line); border-left:2px solid var(--acc); border-radius:var(--r); padding:.7rem .95rem; }
div[data-testid="stMetricLabel"] p{ color:var(--mute) !important; font-size:.68rem !important; text-transform:uppercase; letter-spacing:.1em; font-weight:650 !important; }
div[data-testid="stMetricValue"]{ color:#fff; font-weight:650; font-variant-numeric:tabular-nums; }
div[data-testid="stAlert"]{ border-radius:var(--r) !important; border:1px solid var(--line) !important; border-left-width:3px !important; background:var(--panel2) !important; padding:.1rem .2rem; }
div[data-testid="stAlert"] p{ font-size:.84rem; color:var(--soft); }
div[data-testid="stAlert"]:has([data-testid="stAlertContentSuccess"]), div[data-testid="stAlertContentSuccess"]{ border-left-color:var(--low) !important; }
div[data-testid="stAlert"]:has([data-testid="stAlertContentWarning"]){ border-left-color:var(--acc) !important; }
div[data-testid="stAlert"]:has([data-testid="stAlertContentError"]){ border-left-color:var(--crit) !important; }
div[data-testid="stAlert"]:has([data-testid="stAlertContentInfo"]){ border-left-color:var(--med) !important; }
div[data-testid="stDataFrame"], div[data-testid="stTable"]{ border:1px solid var(--line); border-radius:var(--r); overflow:hidden; }
[data-testid="stChatMessage"]{ background:var(--panel); border:1px solid var(--line); border-radius:var(--r); padding:.8rem 1rem; }
[data-testid^="stChatMessageAvatar"]{ border-radius:var(--r) !important; }
[data-testid="stToast"], div[data-baseweb="popover"] > div, div[role="dialog"]{ border-radius:var(--r) !important; border:1px solid var(--line2); }

/* ---------- controls ---------- */
.stButton > button, .stDownloadButton > button, [data-testid="stFormSubmitButton"] > button, button[data-testid^="stBaseButton"]{
  border-radius:var(--r) !important; min-height:2.2rem; padding:.3rem .95rem; font-size:.82rem; font-weight:600; letter-spacing:.01em;
  background:transparent; color:var(--soft); border:1px solid var(--line2) !important; box-shadow:none !important; transition:border-color .12s,color .12s,background .12s; }
.stButton > button:hover, .stDownloadButton > button:hover, button[data-testid^="stBaseButton"]:hover{ border-color:var(--acc) !important; color:var(--acc) !important; background:rgba(233,162,59,.06); }
.stButton > button:active, button[data-testid^="stBaseButton"]:active{ background:rgba(233,162,59,.14); }
.stButton > button p, .stDownloadButton > button p{ font-size:.82rem !important; color:inherit !important; }
button[data-testid="stBaseButton-primary"], button[data-testid="stBaseButton-primaryFormSubmit"]{ background:var(--acc) !important; color:#14100a !important; border-color:var(--acc) !important; }
button[data-testid="stBaseButton-primary"]:hover{ background:#f2b04f !important; color:#14100a !important; border-color:#f2b04f !important; }
button[data-testid="stBaseButton-primary"] p{ color:#14100a !important; }
button[data-testid="stBaseButton-tertiary"], button[data-testid="stBaseButton-borderlessIcon"], button[data-testid="stBaseButton-headerNoPadding"], button[data-testid="stBaseButton-header"]{
  border-color:transparent !important; background:transparent !important; min-height:0; padding:.2rem .3rem; }
label[data-baseweb="checkbox"] > div:first-child{ border-radius:var(--r) !important; }
label[data-baseweb="checkbox"] > div:first-child > div{ border-radius:1px !important; }
[data-testid="stMetricDelta"]{ border-radius:var(--r) !important; padding:0 .4rem; font-size:.74rem; font-variant-numeric:tabular-nums; }
div[data-baseweb="input"], div[data-baseweb="textarea"], div[data-baseweb="select"] > div, div[data-baseweb="base-input"], [data-testid="stFileUploaderDropzone"]{
  background:var(--inset) !important; border-color:var(--line2) !important; border-radius:var(--r) !important; box-shadow:none !important; }
div[data-baseweb="input"] input, div[data-baseweb="textarea"] textarea{ font-size:.86rem; color:var(--text); }
div[data-baseweb="input"]:focus-within, div[data-baseweb="textarea"]:focus-within, div[data-baseweb="select"] > div:focus-within{ border-color:var(--acc) !important; box-shadow:0 0 0 1px var(--acc) !important; }
[data-testid="stFileUploaderDropzone"]{ border-style:dashed !important; }
span[data-baseweb="tag"]{ border-radius:var(--r) !important; background:#1a1f26 !important; border:1px solid var(--line2); color:var(--soft) !important; font-size:.76rem; }
ul[role="listbox"], div[data-baseweb="menu"]{ background:#12151a !important; border:1px solid var(--line2); border-radius:var(--r) !important; }
li[role="option"]{ font-size:.84rem; } li[role="option"]:hover, li[aria-selected="true"]{ background:#1a1f26 !important; }
[data-testid="stProgress"] [role="progressbar"]{ border-radius:0 !important; height:4px !important; background:#1a1f26 !important; }
[data-testid="stProgress"] [role="progressbar"] > div{ background:var(--acc) !important; border-radius:0 !important; }
div[data-baseweb="slider"] div[role="slider"]{ background:var(--acc) !important; box-shadow:none !important; border-radius:var(--r) !important; }
button[data-baseweb="tab"]{ font-size:.74rem; font-weight:700; letter-spacing:.09em; text-transform:uppercase; color:var(--mute); padding:.7rem 1.1rem; background:transparent; }
button[data-baseweb="tab"]:hover{ color:var(--text); }
button[data-baseweb="tab"][aria-selected="true"]{ color:#fff; }
button[data-baseweb="tab"] p{ font-size:.74rem !important; color:inherit !important; font-weight:700 !important; }
div[data-baseweb="tab-highlight"]{ background:var(--acc) !important; height:2px !important; }
div[data-baseweb="tab-border"]{ background:var(--line) !important; height:1px !important; }
[data-testid="stTabs"] [role="tablist"]{ gap:0; }

/* ---------- top bar ---------- */
.pp-top{ display:flex; align-items:center; justify-content:space-between; gap:1rem; padding:0 0 .85rem; margin:0 0 1.1rem; border-bottom:1px solid var(--line); }
.pp-top h1{ margin:0 !important; font-size:1.3rem !important; letter-spacing:-.01em; }
.pp-eyebrow{ display:block; font-size:.62rem; letter-spacing:.2em; text-transform:uppercase; color:var(--dim); margin-bottom:.15rem; font-weight:700; }
.pp-chips{ display:flex; align-items:center; gap:.4rem; flex-wrap:wrap; justify-content:flex-end; }
.pp-chip{ display:inline-flex; align-items:center; gap:.45rem; background:var(--panel); border:1px solid var(--line); border-radius:var(--r);
  padding:.28rem .65rem; font-size:.72rem; color:var(--soft); font-family:__MONO__; letter-spacing:.01em; }
.pp-dot{ width:7px; height:7px; border-radius:50%; background:var(--low); box-shadow:0 0 6px rgba(63,182,139,.6); }
.pp-dot.off{ background:var(--crit); box-shadow:0 0 6px rgba(229,72,77,.6); }

/* ---------- dashboard components ---------- */
.pp-h{ display:flex; align-items:center; justify-content:space-between; padding:0 0 .65rem; margin:0 0 .8rem; border-bottom:1px solid var(--line); }
.pp-h b{ font-size:.68rem; font-weight:700; letter-spacing:.14em; text-transform:uppercase; color:var(--soft); }
.pp-h span{ font-size:.7rem; color:var(--dim); font-family:__MONO__; }
.pp-stats{ display:grid; grid-template-columns:repeat(4,1fr); border:1px solid var(--line); background:var(--inset); margin-bottom:.9rem; }
.pp-stats div{ padding:.7rem .95rem; border-right:1px solid var(--line); }
.pp-stats div:last-child{ border-right:0; }
.pp-stats small{ display:block; color:var(--mute) !important; font-size:.64rem !important; font-weight:700; text-transform:uppercase; letter-spacing:.12em; }
.pp-stats b{ font-size:1.5rem; color:#fff; font-weight:650; font-variant-numeric:tabular-nums; line-height:1.25; }
.pp-stats i{ font-style:normal; color:var(--dim); font-size:.7rem; margin-left:.4rem; }
table.pp-tbl{ width:100%; border-collapse:collapse; font-size:.82rem; }
table.pp-tbl th{ text-align:left; font-weight:700; color:var(--dim); background:var(--inset); padding:.5rem .8rem; font-size:.62rem; text-transform:uppercase; letter-spacing:.12em; border-bottom:1px solid var(--line); }
table.pp-tbl td{ padding:.62rem .8rem; border-bottom:1px solid var(--line); color:var(--soft); font-variant-numeric:tabular-nums; }
table.pp-tbl tr:hover td{ background:#12151a; } table.pp-tbl tr:last-child td{ border-bottom:0; }
table.pp-tbl td.pp-name{ color:#fff; font-weight:600; }
.pp-pill{ display:inline-block; min-width:26px; text-align:center; border-radius:var(--r); padding:.1rem .35rem; font-size:.68rem; font-weight:700; margin-right:.25rem; font-family:__MONO__; border:1px solid transparent; }
.pp-pill.c{ background:rgba(229,72,77,.12); color:#ff7a7f; border-color:rgba(229,72,77,.35); } .pp-pill.h{ background:rgba(240,136,62,.12); color:#ffa465; border-color:rgba(240,136,62,.35); }
.pp-pill.m{ background:rgba(77,155,230,.12); color:#7db8ee; border-color:rgba(77,155,230,.35); } .pp-pill.l{ background:rgba(63,182,139,.12); color:#5ccba4; border-color:rgba(63,182,139,.35); }
.pp-bar{ display:inline-block; vertical-align:middle; width:72px; height:4px; background:#1c2128; overflow:hidden; margin-right:.55rem; }
.pp-bar span{ display:block; height:100%; background:var(--acc); }
.pp-upd{ display:flex; align-items:center; justify-content:space-between; padding:.7rem .95rem; margin-bottom:.45rem; border:1px solid var(--line); border-left-width:3px; background:var(--inset); }
.pp-upd small{ display:block; font-size:.64rem !important; font-weight:700; text-transform:uppercase; letter-spacing:.12em; }
.pp-upd b{ font-size:1.35rem; color:#fff; font-weight:650; font-variant-numeric:tabular-nums; } .pp-upd em{ font-style:normal; font-size:.7rem; color:var(--dim); margin-left:.45rem; }
.pp-upd.c{ border-left-color:var(--crit); } .pp-upd.c small{ color:#ff7a7f !important; }
.pp-upd.h{ border-left-color:var(--high); } .pp-upd.h small{ color:#ffa465 !important; }
.pp-upd.p{ border-left-color:var(--acc); } .pp-upd.p small{ color:#f0c667 !important; }
.pp-upd.o{ border-left-color:var(--med); } .pp-upd.o small{ color:#7db8ee !important; }
.pp-bars{ display:grid; grid-template-columns:repeat(5,1fr); gap:.45rem; }
.pp-col{ text-align:center; }
.pp-track{ height:150px; background:var(--inset); border:1px solid var(--line); display:flex; align-items:flex-end; }
.pp-fill{ width:100%; background:var(--acc); opacity:.92; }
.pp-col:nth-child(1) .pp-fill{ background:var(--crit); } .pp-col:nth-child(2) .pp-fill{ background:var(--high); }
.pp-col:nth-child(3) .pp-fill{ background:var(--med); } .pp-col:nth-child(4) .pp-fill{ background:var(--low); } .pp-col:nth-child(5) .pp-fill{ background:var(--mute); }
.pp-col small{ display:block; margin-top:.5rem; color:var(--mute) !important; font-size:.62rem !important; font-weight:700; text-transform:uppercase; letter-spacing:.1em; }
.pp-col b{ font-size:1rem; color:#fff; font-variant-numeric:tabular-nums; }
.pp-tl{ position:relative; margin-top:.2rem; }
.pp-ev{ display:grid; grid-template-columns:116px 12px 1fr; gap:.5rem; margin-bottom:.45rem; align-items:start; }
.pp-ev .t{ text-align:right; font-size:.68rem; color:var(--dim); padding-top:.6rem; font-family:__MONO__; white-space:nowrap; }
.pp-ev .d{ width:6px; height:6px; margin:.85rem auto 0; background:var(--acc); }
.pp-ev .b{ background:var(--inset); border:1px solid var(--line); border-left:2px solid var(--line2); padding:.5rem .8rem; font-size:.82rem; color:var(--soft); }
.pp-ev .b small{ display:block; color:var(--dim) !important; font-size:.64rem !important; margin-bottom:.15rem; text-transform:uppercase; letter-spacing:.08em; }
.pp-ev .b strong{ color:var(--text); font-weight:600; }
.pp-kv{ display:flex; justify-content:space-between; padding:.5rem 0; border-bottom:1px solid var(--line); font-size:.82rem; }
.pp-kv:last-child{ border-bottom:0; } .pp-kv span{ color:var(--mute); } .pp-kv b{ color:var(--text); font-weight:600; font-family:__MONO__; font-size:.78rem; }
.pp-tacs{ display:grid; grid-template-columns:repeat(5,1fr); gap:.35rem; }
.pp-tac{ background:var(--inset); border:1px solid var(--line); padding:.55rem .7rem; }
.pp-tac small{ display:block; font-size:.58rem !important; letter-spacing:.1em; text-transform:uppercase; color:var(--mute) !important; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.pp-tac b{ font-size:1.15rem; font-variant-numeric:tabular-nums; color:var(--dim); font-weight:650; }
.pp-tac i{ font-style:normal; font-size:.62rem; color:var(--dim); margin-left:.3rem; font-family:__MONO__; }
.pp-tac.on{ border-color:rgba(233,162,59,.55); background:rgba(233,162,59,.07); } .pp-tac.on b{ color:#fff; }
.pp-empty{ color:var(--mute); font-size:.84rem; padding:1rem .2rem; }

/* ---------- ATT&CK matrix ---------- */
.mt-wrap{ overflow-x:auto; padding-bottom:.5rem; }
.mt-grid{ display:grid; grid-auto-flow:column; grid-auto-columns:minmax(140px,1fr); gap:.35rem; min-width:max-content; }
.mt-col{ background:var(--inset); border:1px solid var(--line); padding:.35rem; }
.mt-head{ font-size:.62rem; font-weight:700; text-transform:uppercase; letter-spacing:.1em; color:var(--soft); padding:.35rem .3rem .5rem; border-bottom:1px solid var(--line); margin-bottom:.35rem; }
.mt-head small{ display:block; color:var(--dim) !important; font-weight:500; letter-spacing:.02em; text-transform:none; margin-top:.15rem; font-size:.66rem !important; }
.mt-cell{ font-size:.68rem; color:var(--mute); background:var(--panel); border:1px solid var(--line); border-radius:var(--r); padding:.3rem .4rem; margin-bottom:.22rem; line-height:1.25; }
.mt-cell i{ font-style:normal; color:var(--dim); display:block; font-size:.6rem; font-family:__MONO__; }
.mt-cell.hit{ background:rgba(233,162,59,.12); border-color:var(--acc); color:#ffd58a; }
.mt-cell.grp{ box-shadow:inset 0 0 0 1px var(--med); }
.mt-cell b{ float:right; background:var(--acc); color:#14100a; padding:0 .35rem; font-size:.6rem; font-family:__MONO__; }
.mt-chip{ display:inline-block; background:var(--panel2); border:1px solid var(--line2); border-radius:var(--r); padding:.1rem .55rem; margin:0 .3rem .3rem 0; font-size:.7rem; color:var(--soft); }
</style>
""".replace("__FONT__", _FONT).replace("__MONO__", _MONO)
    )


def apply_theme(mode: str = "") -> str:
    """Inject the master theme and return the Plotly template name for charts.

    `mode` is accepted for backward compatibility and ignored: there is a single theme.
    """
    _register_plotly_template()
    st.markdown(master_css(), unsafe_allow_html=True)
    return CHART_TEMPLATE
