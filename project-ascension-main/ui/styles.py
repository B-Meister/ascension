"""
Project ASCENSION | UI Styles Component.

This module provides the comprehensive CSS styling definitions for the Streamlit application.
It dynamically injects global styles, advanced typography (Inter, Outfit, JetBrains Mono),
smooth transitions, and supports multiple premium themes (Operator, Director, War Room)
using CSS-in-JS patterns to drastically enhance the application's visual fidelity and UX.
"""

import streamlit as st


def apply_theme(mode: str) -> str:
    """Apply premium CSS styling based on the selected theme mode.

    Injects customized HTML and CSS into the Streamlit application to modify the default
    look and feel. It sets global typography, updates Streamlit element overrides (tabs,
    expanders, metrics, buttons), and applies specific color palettes and glassmorphism
    effects according to the user-selected mode.

    Args:
        mode (str): The name of the theme mode to apply. Expected values are:
            - 'Operator (Green)': A dark, matrix-style theme for operational focus.
            - 'Director (Light)': A clean, white theme suited for reporting and management.
            - 'War Room (Red)': A dark, high-alert theme for critical situations.

    Returns:
        str: The corresponding Plotly chart theme string ('plotly_dark' or 'plotly_white'),
             which can be used to synchronize data visualizations with the UI theme.
    """

    # Base Global CSS: Stunning Layouts, Glassmorphism, Advanced Typography
    # This block is applied unconditionally to establish baseline styling rules
    # such as font fallbacks and shared component structural modifications.
    # Note: External font imports (e.g. Google Fonts) are omitted to enforce true air-gap compliance.
    st.markdown(
        """
        <style>
        /* Typography System — fallback fonts for air-gapped deployments */
        .stApp {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
        }
        h1, h2, h3, h4, h5, h6 {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif !important;
            letter-spacing: -0.03em;
        }
        h1 {
            font-size: 2.75rem !important;
            font-weight: 800 !important;
            margin-bottom: 1.5rem !important;
        }
        code, pre, .stCodeBlock {
            font-family: 'Cascadia Code', 'Fira Code', Consolas, 'Courier New', monospace !important;
            font-size: 0.9em !important;
            border-radius: 8px !important;
        }

        /* Streamlit Element Overrides */
        header[data-testid="stHeader"] {
            background-color: transparent !important;
        }
        .block-container {
            padding-top: 2rem !important;
            padding-bottom: 3rem !important;
            max-width: 1400px !important;
        }

        /* Smooth Transitions Global */
        .stButton > button,
        .stTextInput > div > div > input,
        .stTextArea > div > div > textarea,
        .stSelectbox > div > div > div,
        div[data-testid="stMetricValue"],
        div[data-testid="stExpander"],
        .stTabs [data-baseweb="tab"],
        div[data-testid="metric-container"],
        .stDataFrame {
            transition: all 0.4s cubic-bezier(0.175, 0.885, 0.32, 1.275);
        }

        /* Button Layout Fixes
           Buttons must shrink to their column and wrap their label instead of overflowing it.
           Inside a column they fill the column so every button in a row has the same width and height. */
        .stButton > button, .stDownloadButton > button, [data-testid="stFormSubmitButton"] > button {
            white-space: normal !important;
            min-width: 0 !important;
            max-width: 100% !important;
            min-height: 2.75rem;
            line-height: 1.2 !important;
            text-align: center;
            overflow-wrap: normal;
        }
        .stButton > button p, .stDownloadButton > button p {
            margin: 0 !important;
            white-space: normal !important;
            overflow-wrap: normal;
            word-break: normal;
            hyphens: none;
            /* shrinks with the window so labels wrap between words instead of splitting mid-word */
            font-size: clamp(0.6rem, 0.95vw, 0.8rem) !important;
        }
        [data-testid="stColumn"] [data-testid="stElementContainer"]:has(.stButton),
        [data-testid="stColumn"] [data-testid="stElementContainer"]:has(.stDownloadButton),
        [data-testid="stColumn"] .stButton, [data-testid="stColumn"] .stDownloadButton {
            width: 100% !important;
        }
        [data-testid="stColumn"] .stButton > button, [data-testid="stColumn"] .stDownloadButton > button {
            width: 100% !important;
        }
        /* Material icons inside buttons/expanders stay one line and vertically centered */
        [data-testid="stIconMaterial"] {
            flex-shrink: 0;
            line-height: 1 !important;
            vertical-align: middle;
        }
        .stButton > button > div, .stDownloadButton > button > div {
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 0.4rem;
            flex-wrap: nowrap;
        }
        div[data-testid="stExpander"] summary {
            align-items: center;
            gap: 0.5rem;
        }

        /* File-uploader hint text wraps instead of being cut off */
        [data-testid="stFileUploaderDropzoneInstructions"] span,
        [data-testid="stFileUploaderDropzoneInstructions"] small {
            white-space: normal !important;
            overflow: visible !important;
            text-overflow: clip !important;
        }

        /* Metrics: wrap instead of cutting values, labels and deltas off with "..." */
        [data-testid="stMetricValue"], [data-testid="stMetricValue"] *,
        [data-testid="stMetricLabel"], [data-testid="stMetricLabel"] *,
        [data-testid="stMetricDelta"], [data-testid="stMetricDelta"] * {
            overflow: visible !important;
            text-overflow: clip !important;
            white-space: normal !important;
            overflow-wrap: break-word;
        }
        div[data-testid="stMetricDelta"] * {
            overflow: visible !important;
            text-overflow: clip !important;
            white-space: normal !important;
        }
        div[data-testid="stMetricDelta"] { align-items: center; line-height: 1.2; height: auto !important; }

        /* Modern Tabs (Segmented Control style) */
        .stTabs [role="tablist"]::-webkit-scrollbar, .stTabs [data-baseweb="tab-list"]::-webkit-scrollbar {
            display: none;
        }
        .stTabs [role="tablist"], .stTabs [data-baseweb="tab-list"] {
            gap: 12px;
            background-color: transparent;
            padding: 6px;
            border-bottom: none !important;
            overflow-x: auto;
            overflow-y: hidden;
            white-space: nowrap;
            display: flex;
            flex-wrap: nowrap;
            -ms-overflow-style: none;  /* IE and Edge */
            scrollbar-width: none;  /* Firefox */
        }
        .stTabs button[role="tab"] {
            border-radius: 12px !important;
            padding: 12px 28px !important;
            margin: 0 !important;
            border: none !important;
            border-bottom: none !important;
            background-color: transparent !important;
            font-family: 'Outfit', sans-serif !important;
            font-weight: 700 !important;
            text-transform: uppercase;
            letter-spacing: 0.08em;
            font-size: 0.85rem !important;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .stTabs button[role="tab"]:focus {
            outline: none !important;
            box-shadow: none !important;
        }
        .stTabs [data-baseweb="tab-highlight"] {
            display: none !important; /* Hide default underline */
        }

        /* Cards / Expanders */
        div[data-testid="stExpander"] {
            border-radius: 16px !important;
            border: 1px solid rgba(128, 128, 128, 0.1) !important;
            overflow: hidden;
        }

        /* Custom Scrollbar */
        ::-webkit-scrollbar {
            width: 10px;
            height: 10px;
        }
        ::-webkit-scrollbar-track {
            background: transparent;
        }
        ::-webkit-scrollbar-thumb {
            background: rgba(128, 128, 128, 0.25);
            border-radius: 10px;
            border: 2px solid transparent;
            background-clip: padding-box;
        }
        ::-webkit-scrollbar-thumb:hover {
            background: rgba(128, 128, 128, 0.5);
            border: 2px solid transparent;
            background-clip: padding-box;
        }

        /* Animation: Fade In Up */
        @keyframes fadeInUp {
            from { opacity: 0; transform: translateY(15px); }
            to { opacity: 1; transform: translateY(0); }
        }
        .stApp > header + div > div > div > div {
            animation: fadeInUp 0.7s cubic-bezier(0.16, 1, 0.3, 1) forwards;
        }

        /* Checkbox styling */
        .stCheckbox > div {
            align-items: center;
        }
        </style>
    """,
        # unsafe_allow_html is required here to inject raw CSS blocks directly
        # into the DOM.
        unsafe_allow_html=True,
    )

    if mode == "Midnight Blue":
        st.markdown(
            """
        <style>
        .stApp {
            background: radial-gradient(circle at top right, #090f23 0%, #03050c 100%);
            color: #e2e8f0;
        }
        [data-testid="stSidebar"] {
            background-color: rgba(3, 5, 12, 0.7) !important;
            backdrop-filter: blur(24px);
            -webkit-backdrop-filter: blur(24px);
            border-right: 1px solid rgba(56, 189, 248, 0.15);
        }

        /* Tabs */
        .stTabs [role="tablist"], .stTabs [data-baseweb="tab-list"] {
            background-color: rgba(56, 189, 248, 0.03);
            border: 1px solid rgba(56, 189, 248, 0.08);
            border-radius: 16px;
            padding: 8px;
        }
        .stTabs button[role="tab"] { color: #7dd3fc !important; opacity: 0.5; }
        .stTabs button[role="tab"]:hover { opacity: 0.8; }
        .stTabs button[role="tab"][aria-selected="true"] {
            background-color: rgba(56, 189, 248, 0.12) !important;
            color: #38bdf8 !important;
            opacity: 1;
            box-shadow: 0 0 20px rgba(56, 189, 248, 0.15), inset 0 1px 0 rgba(255,255,255,0.05);
            border: 1px solid rgba(56, 189, 248, 0.2) !important;
            transform: scale(1.02);
        }

        /* Glassmorphic Inputs */
        .stTextInput > div > div > input, .stTextArea > div > div > textarea, .stSelectbox > div > div > div {
            color: #bae6fd;
            background-color: rgba(56, 189, 248, 0.02) !important;
            border: 1px solid rgba(56, 189, 248, 0.15) !important;
            backdrop-filter: blur(12px);
            border-radius: 12px;
            box-shadow: inset 0 2px 6px 0 rgba(0, 0, 0, 0.4);
            padding: 0.75rem 1rem;
        }
        .stTextInput > div > div > input:focus, .stTextArea > div > div > textarea:focus, .stSelectbox > div > div > div:focus {
            border-color: #38bdf8 !important;
            background-color: rgba(56, 189, 248, 0.05) !important;
            box-shadow: 0 0 0 4px rgba(56, 189, 248, 0.15), inset 0 2px 4px 0 rgba(0, 0, 0, 0.4);
            color: #f0f9ff;
        }

        /* Premium Metrics */
        div[data-testid="stMetricValue"] {
            color: #38bdf8;
            font-weight: 800;
            font-size: clamp(1.1rem, 2.2vw, 2.2rem) !important;
            text-shadow: 0 0 30px rgba(56, 189, 248, 0.6);
        }
        div[data-testid="stMetricLabel"] {
            color: #bae6fd;
            font-weight: 600;
            font-family: 'Outfit', sans-serif !important;
            letter-spacing: 0.08em;
            text-transform: uppercase;
        }
        div[data-testid="metric-container"] {
            background: linear-gradient(135deg, rgba(56, 189, 248, 0.08) 0%, rgba(3, 5, 12, 0.6) 100%);
            padding: 1.5rem;
            border-radius: 20px;
            border: 1px solid rgba(56, 189, 248, 0.15);
            backdrop-filter: blur(16px);
            box-shadow: 0 8px 32px 0 rgba(0, 0, 0, 0.4);
            border-top: 1px solid rgba(56, 189, 248, 0.3);
            transition: all 0.3s ease;
        }
        div[data-testid="metric-container"]:hover {
            transform: translateY(-5px);
            box-shadow: 0 15px 40px 0 rgba(56, 189, 248, 0.2);
            border-color: rgba(56, 189, 248, 0.3);
        }

        /* Dynamic Buttons */
        .stButton > button {
            background: linear-gradient(180deg, rgba(2, 132, 199, 0.9) 0%, rgba(3, 105, 161, 1) 100%);
            color: white !important;
            border: 1px solid #7dd3fc;
            border-radius: 12px;
            font-weight: 800;
            font-size: 0.8rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            padding: 0.55rem 0.9rem;
            box-shadow: 0 4px 15px rgba(0, 0, 0, 0.5), inset 0 1px 0 rgba(255, 255, 255, 0.3);
        }
        .stButton > button:hover {
            transform: translateY(-3px) scale(1.02);
            background: linear-gradient(180deg, rgba(14, 165, 233, 1) 0%, rgba(2, 132, 199, 1) 100%);
            box-shadow: 0 15px 30px -5px rgba(56, 189, 248, 0.5), inset 0 1px 0 rgba(255, 255, 255, 0.4);
            border-color: #e0f2fe;
        }
        .stButton > button:active {
            transform: translateY(0) scale(0.98);
        }

        h1, h2, h3 {
            color: #f0f9ff;
            text-shadow: 0 0 15px rgba(56, 189, 248, 0.2);
        }
        h1 {
            background: -webkit-linear-gradient(0deg, #38bdf8, #f0f9ff);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }

        /* Expanders & DataFrames */
        .stDataFrame {
            border: 1px solid rgba(56, 189, 248, 0.2);
            border-radius: 16px;
        }
        div[data-testid="stExpander"] > details {
            background-color: rgba(3, 5, 12, 0.6) !important;
            border: 1px solid rgba(56, 189, 248, 0.15) !important;
        }
        div[data-testid="stExpander"] > details[open] {
            border: 1px solid rgba(56, 189, 248, 0.3) !important;
            box-shadow: 0 0 25px rgba(56, 189, 248, 0.08);
        }
        hr {
            border-color: rgba(56, 189, 248, 0.15);
        }

        /* Alerts */
        div[data-testid="stAlert"] {
            background-color: rgba(56, 189, 248, 0.05) !important;
            border: 1px solid rgba(56, 189, 248, 0.2) !important;
            backdrop-filter: blur(12px);
            border-radius: 12px;
            color: #bae6fd !important;
            box-shadow: inset 0 2px 4px 0 rgba(0, 0, 0, 0.4);
        }
        div[data-testid="stAlert"] p {
            color: #bae6fd !important;
        }
        </style>
        """,
            unsafe_allow_html=True,
        )
        return "plotly_dark"

    elif mode == "Operator (Green)":
        # Inject styling specific to the 'Operator' theme
        # Characterized by dark backgrounds, neon green accents, and blurred panel
        # backgrounds
        st.markdown(
            """
        <style>
        .stApp {
            background: radial-gradient(circle at top left, #051614 0%, #020706 100%);
            color: #d1d5db;
        }
        [data-testid="stSidebar"] {
            background-color: rgba(3, 9, 8, 0.7) !important;
            backdrop-filter: blur(24px);
            -webkit-backdrop-filter: blur(24px);
            border-right: 1px solid rgba(16, 185, 129, 0.1);
        }

        /* Tabs */
        .stTabs [role="tablist"], .stTabs [data-baseweb="tab-list"] {
            background-color: rgba(16, 185, 129, 0.03);
            border: 1px solid rgba(16, 185, 129, 0.08);
            border-radius: 16px;
            padding: 8px;
        }
        .stTabs button[role="tab"] { color: #6ee7b7 !important; opacity: 0.5; }
        .stTabs button[role="tab"]:hover { opacity: 0.8; }
        .stTabs button[role="tab"][aria-selected="true"] {
            background-color: rgba(16, 185, 129, 0.12) !important;
            color: #34d399 !important;
            opacity: 1;
            box-shadow: 0 0 20px rgba(16, 185, 129, 0.15), inset 0 1px 0 rgba(255,255,255,0.05);
            border: 1px solid rgba(16, 185, 129, 0.2) !important;
            transform: scale(1.02);
        }

        /* Glassmorphic Inputs */
        .stTextInput > div > div > input, .stTextArea > div > div > textarea, .stSelectbox > div > div > div {
            color: #10b981;
            background-color: rgba(16, 185, 129, 0.02) !important;
            backdrop-filter: blur(12px);
            border: 1px solid rgba(16, 185, 129, 0.15) !important;
            border-radius: 12px;
            box-shadow: inset 0 2px 6px 0 rgba(0, 0, 0, 0.4);
            padding: 0.75rem 1rem;
        }
        .stTextInput > div > div > input:focus, .stTextArea > div > div > textarea:focus, .stSelectbox > div > div > div:focus {
            border-color: #34d399 !important;
            background-color: rgba(16, 185, 129, 0.05) !important;
            box-shadow: 0 0 0 4px rgba(52, 211, 153, 0.1), inset 0 2px 4px 0 rgba(0, 0, 0, 0.2);
            color: #6ee7b7;
        }

        /* Premium Metrics */
        div[data-testid="stMetricValue"] {
            color: #34d399;
            font-weight: 800;
            text-shadow: 0 0 24px rgba(52, 211, 153, 0.5);
            font-size: clamp(1.1rem, 2.2vw, 2.2rem) !important;
        }
        div[data-testid="stMetricLabel"] {
            color: #9ca3af;
            font-weight: 600;
            font-family: 'Outfit', sans-serif !important;
            letter-spacing: 0.05em;
        }
        div[data-testid="metric-container"] {
            background: linear-gradient(135deg, rgba(16, 185, 129, 0.08) 0%, rgba(2, 7, 6, 0.4) 100%);
            padding: 1.5rem;
            border-radius: 20px;
            border: 1px solid rgba(16, 185, 129, 0.15);
            backdrop-filter: blur(16px);
            box-shadow: 0 8px 32px 0 rgba(0, 0, 0, 0.2);
            border-top: 1px solid rgba(52, 211, 153, 0.3);
        }
        div[data-testid="metric-container"]:hover {
            transform: translateY(-5px);
            box-shadow: 0 12px 40px 0 rgba(16, 185, 129, 0.15);
            border: 1px solid rgba(16, 185, 129, 0.3);
        }

        /* Dynamic Buttons */
        .stButton > button {
            background: linear-gradient(135deg, rgba(16, 185, 129, 0.15) 0%, rgba(5, 150, 105, 0.25) 100%);
            color: #6ee7b7 !important;
            border: 1px solid rgba(16, 185, 129, 0.4);
            border-radius: 12px;
            font-weight: 700;
            padding: 0.5rem 1.5rem;
            box-shadow: 0 4px 12px -2px rgba(0, 0, 0, 0.4), inset 0 1px 0 rgba(255,255,255,0.05);
        }
        .stButton > button:hover {
            transform: translateY(-3px) scale(1.02);
            box-shadow: 0 12px 24px -5px rgba(16, 185, 129, 0.4);
            background: linear-gradient(135deg, rgba(16, 185, 129, 0.25) 0%, rgba(5, 150, 105, 0.4) 100%);
            border-color: #34d399;
            color: #ffffff !important;
        }

        /* Headers */
        h1, h2, h3 {
            color: #f3f4f6;
            text-shadow: 0 0 20px rgba(16, 185, 129, 0.1);
        }
        h1 {
            background: -webkit-linear-gradient(0deg, #34d399, #f3f4f6);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }

        /* Tables & Expanders */
        .stDataFrame {
            border: 1px solid rgba(16, 185, 129, 0.2);
            border-radius: 16px;
            overflow: hidden;
        }
        div[data-testid="stExpander"] > details {
            background-color: rgba(3, 9, 8, 0.4) !important;
            border: 1px solid rgba(16, 185, 129, 0.15) !important;
        }
        div[data-testid="stExpander"] > details[open] {
            border: 1px solid rgba(16, 185, 129, 0.3) !important;
            box-shadow: 0 0 20px rgba(16, 185, 129, 0.05);
        }
        hr {
            border-color: rgba(16, 185, 129, 0.15);
        }

        /* Alerts (Success, Info, Warning, Error) */
        div[data-testid="stAlert"] {
            background-color: rgba(16, 185, 129, 0.05) !important;
            border: 1px solid rgba(16, 185, 129, 0.2) !important;
            backdrop-filter: blur(12px);
            border-radius: 12px;
            color: #d1d5db !important;
            box-shadow: inset 0 2px 4px 0 rgba(0, 0, 0, 0.2);
        }
        div[data-testid="stAlert"] p {
            color: #d1d5db !important;
        }
        </style>""",
            unsafe_allow_html=True,
        )
        return "plotly_dark"

    elif mode == "Director (Light)":
        # Inject styling specific to the 'Director' theme
        # Features light backgrounds, subtle shadows, blue accents, and a clean
        # professional aesthetic
        st.markdown(
            """
        <style>
        .stApp {
            background-color: #f8fafc;
            background-image:
                radial-gradient(at 0% 0%, hsla(213,100%,94%,1) 0, transparent 50%),
                radial-gradient(at 100% 0%, hsla(210,100%,96%,1) 0, transparent 50%);
            color: #1e293b;
        }
        /* Force text dark so it doesn't break if Streamlit global theme is dark */
        .stApp, .stApp p, .stApp span:not([data-testid="stIconMaterial"]), .stApp label, .stApp li, .stMarkdown p, .stMarkdown li {
            color: #1e293b;
        }
        [data-testid="stSidebar"] {
            background-color: rgba(255, 255, 255, 0.6) !important;
            backdrop-filter: blur(24px);
            -webkit-backdrop-filter: blur(24px);
            border-right: 1px solid rgba(226, 232, 240, 0.8);
            box-shadow: 4px 0 30px rgba(15, 23, 42, 0.03);
        }

        /* Tabs */
        .stTabs [role="tablist"], .stTabs [data-baseweb="tab-list"] {
            background-color: rgba(241, 245, 249, 0.6);
            border: 1px solid rgba(226, 232, 240, 0.8);
            border-radius: 16px;
            padding: 8px;
            backdrop-filter: blur(10px);
        }
        .stTabs button[role="tab"] { color: #64748b !important; opacity: 0.7; }
        .stTabs button[role="tab"]:hover { opacity: 1; color: #475569 !important; }
        .stTabs button[role="tab"][aria-selected="true"] {
            background-color: #ffffff !important;
            color: #2563eb !important;
            opacity: 1;
            box-shadow: 0 4px 15px rgba(0,0,0,0.06), 0 1px 2px rgba(0,0,0,0.04);
            border: 1px solid rgba(226, 232, 240, 0.8) !important;
            transform: scale(1.02);
        }

        /* Inputs */
        .stTextInput > div > div > input, .stTextArea > div > div > textarea, .stSelectbox > div > div > div {
            background-color: rgba(255, 255, 255, 0.85) !important;
            backdrop-filter: blur(12px);
            border: 1px solid rgba(203, 213, 225, 0.8) !important;
            border-radius: 12px;
            color: #0f172a !important;
            box-shadow: inset 0 2px 5px 0 rgba(0, 0, 0, 0.03);
            padding: 0.75rem 1rem;
        }
        .stTextInput > div > div > input:focus, .stTextArea > div > div > textarea:focus, .stSelectbox > div > div > div:focus {
            border-color: #2563eb !important;
            box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.2);
            outline: none;
        }

        /* Premium Metrics */
        div[data-testid="stMetricValue"] {
            color: #1d4ed8;
            font-weight: 800;
            font-size: clamp(1.1rem, 2.2vw, 2.2rem) !important;
            text-shadow: 0 2px 10px rgba(37, 99, 235, 0.15);
        }
        div[data-testid="stMetricLabel"] {
            color: #64748b;
            font-weight: 600;
            font-family: 'Outfit', sans-serif !important;
            letter-spacing: 0.05em;
        }
        div[data-testid="metric-container"] {
            background: linear-gradient(180deg, rgba(255,255,255,0.9) 0%, rgba(248,250,252,0.9) 100%);
            padding: 1.5rem;
            border-radius: 20px;
            box-shadow: 0 10px 25px -5px rgba(15, 23, 42, 0.05), 0 4px 10px -5px rgba(15, 23, 42, 0.02);
            border: 1px solid rgba(226, 232, 240, 0.8);
            backdrop-filter: blur(16px);
            border-top: 2px solid #ffffff;
        }
        div[data-testid="metric-container"]:hover {
            transform: translateY(-5px);
            box-shadow: 0 20px 35px -10px rgba(15, 23, 42, 0.08), 0 8px 15px -5px rgba(15, 23, 42, 0.04);
            border-color: rgba(203, 213, 225, 0.8);
        }

        /* Dynamic Buttons */
        .stButton > button {
            background: linear-gradient(180deg, #ffffff 0%, #f8fafc 100%);
            color: #0f172a !important;
            border: 1px solid rgba(203, 213, 225, 0.8);
            border-radius: 12px;
            font-weight: 600;
            padding: 0.5rem 1.5rem;
            box-shadow: 0 2px 4px rgba(15, 23, 42, 0.05), inset 0 1px 0 #ffffff;
        }
        .stButton > button:hover {
            transform: translateY(-3px) scale(1.02);
            box-shadow: 0 10px 20px -5px rgba(15, 23, 42, 0.1);
            border-color: #94a3b8;
            color: #2563eb !important;
            background: linear-gradient(180deg, #ffffff 0%, #f1f5f9 100%);
        }
        .stButton > button:active {
            transform: translateY(0) scale(0.98);
        }

        h1, h2, h3 { color: #0f172a; }
        h1 {
            background: -webkit-linear-gradient(0deg, #1e3a8a, #3b82f6);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }

        /* Expanders */
        div[data-testid="stExpander"] > details {
            background-color: rgba(255, 255, 255, 0.7) !important;
            border: 1px solid rgba(226, 232, 240, 0.8) !important;
            backdrop-filter: blur(12px);
        }
        div[data-testid="stExpander"] > details[open] {
            border-color: rgba(203, 213, 225, 0.9) !important;
            box-shadow: 0 10px 25px -5px rgba(15, 23, 42, 0.05);
        }
        hr {
            border-color: rgba(226, 232, 240, 0.8);
        }

        /* Alerts */
        div[data-testid="stAlert"] {
            background-color: rgba(255, 255, 255, 0.8) !important;
            border: 1px solid rgba(203, 213, 225, 0.8) !important;
            backdrop-filter: blur(12px);
            border-radius: 12px;
            color: #0f172a !important;
            box-shadow: 0 4px 15px rgba(0,0,0,0.06);
        }
        div[data-testid="stAlert"] p {
            color: #0f172a !important;
        }
        </style>""",
            unsafe_allow_html=True,
        )
        return "plotly_white"

    elif mode == "War Room (Red)":
        # Inject styling specific to the 'War Room' theme
        # Uses deep red and black gradients, aggressive styling, and high-contrast
        # alert aesthetics
        st.markdown(
            """
        <style>
        .stApp {
            background: radial-gradient(circle at top right, #350808 0%, #0a0101 80%);
            color: #fecaca;
        }
        [data-testid="stSidebar"] {
            background-color: rgba(10, 1, 1, 0.8) !important;
            backdrop-filter: blur(24px);
            -webkit-backdrop-filter: blur(24px);
            border-right: 1px solid rgba(239, 68, 68, 0.15);
        }

        /* Tabs */
        .stTabs [role="tablist"], .stTabs [data-baseweb="tab-list"] {
            background-color: rgba(239, 68, 68, 0.03);
            border: 1px solid rgba(239, 68, 68, 0.1);
            border-radius: 16px;
            padding: 8px;
        }
        .stTabs button[role="tab"] { color: #f87171 !important; opacity: 0.5; }
        .stTabs button[role="tab"]:hover { opacity: 0.8; }
        .stTabs button[role="tab"][aria-selected="true"] {
            background-color: rgba(239, 68, 68, 0.15) !important;
            color: #ef4444 !important;
            opacity: 1;
            box-shadow: 0 0 25px rgba(239, 68, 68, 0.2), inset 0 1px 0 rgba(255,255,255,0.05);
            border: 1px solid rgba(239, 68, 68, 0.3) !important;
            transform: scale(1.02);
        }

        /* Glassmorphic Inputs */
        .stTextInput > div > div > input, .stTextArea > div > div > textarea, .stSelectbox > div > div > div {
            color: #fca5a5;
            background-color: rgba(239, 68, 68, 0.02) !important;
            border: 1px solid rgba(239, 68, 68, 0.15) !important;
            backdrop-filter: blur(12px);
            border-radius: 12px;
            box-shadow: inset 0 2px 6px 0 rgba(0, 0, 0, 0.4);
            padding: 0.75rem 1rem;
        }
        .stTextInput > div > div > input:focus, .stTextArea > div > div > textarea:focus {
            border-color: #ef4444 !important;
            background-color: rgba(239, 68, 68, 0.05) !important;
            box-shadow: 0 0 0 4px rgba(239, 68, 68, 0.15), inset 0 2px 4px 0 rgba(0, 0, 0, 0.4);
            color: #fef2f2;
        }

        /* Premium Metrics */
        div[data-testid="stMetricValue"] {
            color: #ef4444;
            font-weight: 800;
            font-size: clamp(1.1rem, 2.2vw, 2.2rem) !important;
            text-shadow: 0 0 30px rgba(239, 68, 68, 0.6);
        }
        div[data-testid="stMetricLabel"] {
            color: #fca5a5;
            font-weight: 600;
            font-family: 'Outfit', sans-serif !important;
            letter-spacing: 0.08em;
            text-transform: uppercase;
        }
        div[data-testid="metric-container"] {
            background: linear-gradient(135deg, rgba(239, 68, 68, 0.1) 0%, rgba(10, 1, 1, 0.6) 100%);
            padding: 1.5rem;
            border-radius: 20px;
            border: 1px solid rgba(239, 68, 68, 0.2);
            backdrop-filter: blur(16px);
            box-shadow: 0 8px 32px 0 rgba(0, 0, 0, 0.4);
            border-top: 1px solid rgba(239, 68, 68, 0.4);
        }
        div[data-testid="metric-container"]:hover {
            transform: translateY(-5px);
            box-shadow: 0 15px 40px 0 rgba(239, 68, 68, 0.25);
            border-color: rgba(239, 68, 68, 0.4);
        }

        /* Dynamic Buttons */
        .stButton > button {
            background: linear-gradient(180deg, rgba(220, 38, 38, 0.9) 0%, rgba(153, 27, 27, 1) 100%);
            color: white !important;
            border: 1px solid #fca5a5;
            border-radius: 12px;
            font-weight: 800;
            font-size: 0.8rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            padding: 0.55rem 0.9rem;
            box-shadow: 0 4px 15px rgba(0, 0, 0, 0.5), inset 0 1px 0 rgba(255, 255, 255, 0.3);
        }
        .stButton > button:hover {
            transform: translateY(-3px) scale(1.02);
            background: linear-gradient(180deg, rgba(239, 68, 68, 1) 0%, rgba(185, 28, 28, 1) 100%);
            box-shadow: 0 15px 30px -5px rgba(239, 68, 68, 0.6), inset 0 1px 0 rgba(255, 255, 255, 0.4);
            border-color: #fef2f2;
        }
        .stButton > button:active {
            transform: translateY(0) scale(0.98);
        }

        h1, h2, h3 {
            color: #fef2f2;
            text-shadow: 0 0 15px rgba(239, 68, 68, 0.2);
        }
        h1 {
            background: -webkit-linear-gradient(0deg, #f87171, #fef2f2);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }

        /* Expanders & DataFrames */
        .stDataFrame {
            border: 1px solid rgba(239, 68, 68, 0.2);
            border-radius: 16px;
        }
        div[data-testid="stExpander"] > details {
            background-color: rgba(10, 1, 1, 0.6) !important;
            border: 1px solid rgba(239, 68, 68, 0.2) !important;
        }
        div[data-testid="stExpander"] > details[open] {
            border: 1px solid rgba(239, 68, 68, 0.4) !important;
            box-shadow: 0 0 25px rgba(239, 68, 68, 0.1);
        }
        hr {
            border-color: rgba(239, 68, 68, 0.2);
        }

        /* Alerts */
        div[data-testid="stAlert"] {
            background-color: rgba(239, 68, 68, 0.05) !important;
            border: 1px solid rgba(239, 68, 68, 0.2) !important;
            backdrop-filter: blur(12px);
            border-radius: 12px;
            color: #fecaca !important;
            box-shadow: inset 0 2px 4px 0 rgba(0, 0, 0, 0.4);
        }
        div[data-testid="stAlert"] p {
            color: #fecaca !important;
        }
        </style>""",
            unsafe_allow_html=True,
        )
        return "plotly_dark"

    elif mode == "PentestPad":
        from ui.pentestpad import theme_css

        st.markdown(theme_css(), unsafe_allow_html=True)
        return "plotly_dark"

    elif mode == "Cyber Red":
        # Inject styling specific to the 'Cyber Red' theme (default)
        # Pure black to very dark grey backgrounds with dark crimson accents and a
        # faint grid texture. Widgets are styled explicitly so the look does not depend
        # on the browser's light/dark preference.
        st.markdown(
            """
        <style>
        :root {
            --cr-red: #d4152e;
            --cr-red-bright: #ff3b4e;
            --cr-red-dark: #8a0b1c;
            --cr-red-deep: #3a050c;
            --cr-black: #000000;
            --cr-grey-0: #0a0a0b;
            --cr-grey-1: #111113;
            --cr-grey-2: #19191c;
            --cr-text: #e6e6e8;
            --cr-muted: #9a9aa2;
        }
        .stApp {
            background-color: var(--cr-black);
            background-image:
                linear-gradient(rgba(212, 21, 46, 0.045) 1px, transparent 1px),
                linear-gradient(90deg, rgba(212, 21, 46, 0.045) 1px, transparent 1px),
                radial-gradient(circle at top right, #1c1c1f 0%, #0a0a0b 45%, #000000 100%);
            background-size: 44px 44px, 44px 44px, 100% 100%;
            background-attachment: fixed;
            color: var(--cr-text);
        }
        .stApp, .stApp p, .stApp span:not([data-testid="stIconMaterial"]), .stApp label,
        .stApp li, .stMarkdown p, .stMarkdown li, .stCaption, [data-testid="stCaptionContainer"] {
            color: var(--cr-text);
        }
        [data-testid="stCaptionContainer"], .stApp small { color: var(--cr-muted) !important; }
        [data-testid="stSidebar"] {
            background-color: rgba(8, 8, 9, 0.92) !important;
            backdrop-filter: blur(24px);
            -webkit-backdrop-filter: blur(24px);
            border-right: 1px solid rgba(212, 21, 46, 0.35);
            box-shadow: 4px 0 30px rgba(212, 21, 46, 0.08);
        }

        /* Tabs */
        .stTabs [role="tablist"], .stTabs [data-baseweb="tab-list"] {
            background-color: var(--cr-grey-1);
            border: 1px solid rgba(212, 21, 46, 0.25);
            border-radius: 16px;
            padding: 8px;
        }
        .stTabs button[role="tab"] { color: #c9c9ce !important; opacity: 0.6; }
        .stTabs button[role="tab"]:hover { opacity: 1; color: var(--cr-red-bright) !important; }
        .stTabs button[role="tab"][aria-selected="true"] {
            background-color: rgba(212, 21, 46, 0.18) !important;
            color: var(--cr-red-bright) !important;
            opacity: 1;
            box-shadow: 0 0 22px rgba(212, 21, 46, 0.35), inset 0 1px 0 rgba(255,255,255,0.05);
            border: 1px solid rgba(212, 21, 46, 0.55) !important;
            transform: scale(1.02);
        }

        /* Inputs */
        .stTextInput > div > div > input, .stTextArea > div > div > textarea,
        .stNumberInput input, .stSelectbox > div > div > div,
        [data-baseweb="select"] > div, [data-baseweb="input"], [data-baseweb="textarea"] {
            color: var(--cr-text) !important;
            background-color: var(--cr-grey-0) !important;
            border: 1px solid rgba(212, 21, 46, 0.35) !important;
            border-radius: 12px;
            box-shadow: inset 0 2px 6px 0 rgba(0, 0, 0, 0.6);
        }
        .stTextInput > div > div > input, .stTextArea > div > div > textarea {
            padding: 0.75rem 1rem;
        }
        .stTextInput > div > div > input:focus, .stTextArea > div > div > textarea:focus {
            border-color: var(--cr-red-bright) !important;
            box-shadow: 0 0 0 3px rgba(212, 21, 46, 0.3), inset 0 2px 4px 0 rgba(0, 0, 0, 0.6);
            color: #ffffff !important;
        }
        input::placeholder, textarea::placeholder { color: #6b6b73 !important; }

        /* Dropdown menus and popovers */
        [data-baseweb="popover"] > div, [data-baseweb="menu"], [data-baseweb="popover"] ul {
            background-color: var(--cr-grey-1) !important;
            color: var(--cr-text) !important;
            border: 1px solid rgba(212, 21, 46, 0.4);
        }
        [data-baseweb="menu"] li:hover, [data-baseweb="popover"] li:hover,
        [data-baseweb="popover"] li[aria-selected="true"] {
            background-color: rgba(212, 21, 46, 0.22) !important;
        }

        /* Radio, checkbox, toggle, slider accents */
        input[type="radio"], input[type="checkbox"] { accent-color: var(--cr-red); }
        [data-baseweb="slider"] [role="slider"] {
            background-color: var(--cr-red) !important;
            box-shadow: 0 0 10px rgba(212, 21, 46, 0.7);
        }
        [data-testid="stSlider"] div[data-baseweb="slider"] > div > div {
            background: linear-gradient(90deg, var(--cr-red) 0%, #2a2a2e 0%);
        }

        /* File uploader */
        [data-testid="stFileUploaderDropzone"] {
            background-color: var(--cr-grey-1) !important;
            border: 1px dashed rgba(212, 21, 46, 0.5) !important;
            border-radius: 14px;
        }

        /* Premium Metrics */
        div[data-testid="stMetricValue"] {
            color: var(--cr-red-bright);
            font-weight: 800;
            font-size: clamp(1.1rem, 2.2vw, 2.2rem) !important;
            text-shadow: 0 0 26px rgba(212, 21, 46, 0.65);
        }
        div[data-testid="stMetricLabel"] {
            color: #c9c9ce;
            font-weight: 600;
            font-family: 'Outfit', sans-serif !important;
            letter-spacing: 0.08em;
            text-transform: uppercase;
        }
        div[data-testid="metric-container"] {
            background: linear-gradient(135deg, rgba(212, 21, 46, 0.12) 0%, var(--cr-grey-1) 60%);
            padding: 1.5rem;
            border-radius: 20px;
            border: 1px solid rgba(212, 21, 46, 0.3);
            backdrop-filter: blur(16px);
            box-shadow: 0 8px 32px 0 rgba(0, 0, 0, 0.7);
            border-top: 1px solid rgba(255, 59, 78, 0.5);
        }
        div[data-testid="metric-container"]:hover {
            transform: translateY(-5px);
            box-shadow: 0 15px 40px 0 rgba(212, 21, 46, 0.3);
            border-color: rgba(255, 59, 78, 0.55);
        }

        /* Dynamic Buttons */
        .stButton > button, .stDownloadButton > button, [data-testid="stFormSubmitButton"] > button {
            background: linear-gradient(180deg, #a80f24 0%, #5c0713 100%);
            color: #ffffff !important;
            border: 1px solid rgba(255, 59, 78, 0.55);
            border-radius: 12px;
            font-weight: 800;
            font-size: 0.8rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            padding: 0.55rem 0.9rem;
            box-shadow: 0 4px 15px rgba(0, 0, 0, 0.7), inset 0 1px 0 rgba(255, 255, 255, 0.15);
        }
        .stButton > button:hover, .stDownloadButton > button:hover,
        [data-testid="stFormSubmitButton"] > button:hover {
            transform: translateY(-2px);
            background: linear-gradient(180deg, #d4152e 0%, #7a0a19 100%);
            box-shadow: 0 15px 30px -5px rgba(212, 21, 46, 0.6), inset 0 1px 0 rgba(255, 255, 255, 0.25);
            border-color: #ff8a96;
        }
        .stButton > button:active { transform: translateY(0) scale(0.98); }
        .stButton > button:disabled {
            background: var(--cr-grey-2);
            border-color: #2c2c31;
            color: #6b6b73 !important;
            box-shadow: none;
        }

        h1, h2, h3, h4 {
            color: #f4f4f5;
            text-shadow: 0 0 16px rgba(212, 21, 46, 0.35);
        }
        h1 {
            background: -webkit-linear-gradient(0deg, #ff3b4e, #f4f4f5 70%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        a, a:visited { color: var(--cr-red-bright) !important; }

        /* Expanders & DataFrames */
        .stDataFrame, [data-testid="stDataFrame"] {
            border: 1px solid rgba(212, 21, 46, 0.3);
            border-radius: 16px;
            background-color: var(--cr-grey-1);
        }
        div[data-testid="stExpander"] > details {
            background-color: var(--cr-grey-1) !important;
            border: 1px solid rgba(212, 21, 46, 0.25) !important;
        }
        div[data-testid="stExpander"] > details[open] {
            border: 1px solid rgba(212, 21, 46, 0.5) !important;
            box-shadow: 0 0 25px rgba(212, 21, 46, 0.12);
        }
        div[data-testid="stExpander"] summary:hover { color: var(--cr-red-bright); }
        hr { border-color: rgba(212, 21, 46, 0.3); }

        /* Chat, code, progress */
        [data-testid="stChatMessage"] {
            background-color: var(--cr-grey-1);
            border: 1px solid rgba(212, 21, 46, 0.18);
            border-radius: 14px;
        }
        [data-testid="stChatInput"] textarea { background-color: var(--cr-grey-0) !important; color: var(--cr-text) !important; }
        code, pre, .stCodeBlock { background-color: #0d0d0f !important; color: #f2b8bf !important; }
        [data-testid="stProgress"] > div > div > div > div { background-color: var(--cr-red) !important; }

        /* Alerts */
        div[data-testid="stAlert"] {
            background-color: rgba(212, 21, 46, 0.07) !important;
            border: 1px solid rgba(212, 21, 46, 0.35) !important;
            backdrop-filter: blur(12px);
            border-radius: 12px;
            color: var(--cr-text) !important;
            box-shadow: inset 0 2px 4px 0 rgba(0, 0, 0, 0.5);
        }
        div[data-testid="stAlert"] p { color: var(--cr-text) !important; }
        /* Success/info/warning boxes carry their own tint on an inner element; keep them on-theme */
        div[data-testid="stAlert"] > div, div[data-testid="stAlertContainer"] {
            background-color: var(--cr-grey-1) !important;
            color: var(--cr-text) !important;
            border-radius: 12px;
        }

        /* Scrollbar */
        ::-webkit-scrollbar-thumb { background: rgba(212, 21, 46, 0.45); }
        ::-webkit-scrollbar-thumb:hover { background: rgba(255, 59, 78, 0.7); }
        </style>""",
            unsafe_allow_html=True,
        )
        return "plotly_dark"

    return "plotly_dark"
