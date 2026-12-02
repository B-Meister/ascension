"""
Project ASCENSION | Main UI Application.

This module initializes the Streamlit interface and sets up the foundational application state,
background threads (such as file monitors), and theme management. It acts as the top-level
orchestrator, coordinating the routing and rendering logic for various operational tabs including
`Live Ops`, `Analyst`, `Director`, `RE Lab`, and the `Knowledge Base`.

Streamlit's execution model reruns this entire script top-to-bottom upon every user interaction.
Therefore, caching (`@st.cache_resource`) and session state (`st.session_state`) are heavily
relied upon to persist singletons and application data across these reruns.
"""

import atexit
import os
import time
import uuid

import pandas as pd
import streamlit as st

from modules import file_monitor, reporting
from modules.config import Config
from modules.logger import get_ui_logger
from ui.pentestpad import PAGES, render_dashboard_page, render_topbar
from ui.sidebar import render_sidebar
from ui.tabs.analyst import render_analyst_tab
from ui.tabs.director import render_director_tab
from ui.tabs.knowledge_base import render_knowledge_base_tab
from ui.tabs.mitre import render_mitre_tab
from ui.tabs.ops import render_ops_tab

# Initialize UI logger for streaming error tracking to the console or log files.
ui_logger = get_ui_logger()

# Store global reference for atexit cleanup to avoid st.session_state access during shutdown.
# Accessing Streamlit state during interpreter shutdown often raises
# thread-safety errors.
_active_stop_event = None


def cleanup_threads() -> None:
    """Ensure background threads are gracefully stopped on application shutdown.

    This function is registered with `atexit` to prevent orphaned, hanging threads
    (such as the directory watcher) when the application process terminates.
    It intentionally avoids accessing `st.session_state` as the Streamlit context
    may have already been torn down when this executes.

    Returns:
        None
    """
    try:
        file_monitor.stop_monitor()
        print("File monitor stopped cleanly.")
    except Exception as e:
        print(f"Error during thread cleanup: {e}")


# Register the cleanup handler to execute automatically upon script exit
atexit.register(cleanup_threads)


def auto_save_session() -> None:
    """Helper to automatically save the current session state to disk.

    This acts as a safety net to prevent data loss. It attempts to invoke the
    SessionManager's serialization functionality, actively catching and logging
    any errors to guarantee that auto-save failures do not crash the primary UI thread.

    Returns:
        None
    """
    try:
        # Check if session_manager exists in state before attempting to call it
        if "session_manager" in st.session_state:
            st.session_state.session_manager.save_session()
            ui_logger.debug("Auto-save completed successfully")
    except Exception as e:
        # Log error but swallow the exception so the user's workflow is uninterrupted
        ui_logger.error(f"Auto-save failed: {e}")


class OfflineAIEngine:
    """Fallback engine when Ollama/local models are offline or not loaded."""

    def __init__(self, reason: str = "Local AI model offline or not loaded."):
        self.reason = reason
        self.prompts = {
            "generate_report": {"system": "", "user_template": ""},
            "refine_report": {"system": "", "user_template": ""},
        }
        self.compliance_engine = None

    def check_connection(self) -> bool:
        return False

    def get_knowledge_base_stats(self) -> dict:
        return {"chunk_count": 0, "document_count": 0}

    def generate_report(self, *args, **kwargs):
        raise RuntimeError(f"AI Engine Offline: {self.reason}")

    def refine_report(self, *args, **kwargs):
        raise RuntimeError(f"AI Engine Offline: {self.reason}")

    def search_knowledge_base(self, *args, **kwargs):
        return []

    def query_knowledge_base(self, *args, **kwargs):
        return f"AI Engine Offline: {self.reason}"

    def update_provider(self, *args, **kwargs):
        pass

    def save_prompts(self):
        pass


@st.cache_resource
def _get_ai_engine():
    """Initializes and caches the AIEngine singleton.

    Using `@st.cache_resource` ensures that heavy initialization procedures
    (like loading embedding models or connecting to vector databases) only
    happen once per Streamlit process, not on every button click.

    Returns:
        AIEngine: The persistent AI engine instance or an OfflineAIEngine if offline.
    """
    # Lazy import to avoid loading heavy modules unless absolutely needed
    try:
        from modules.ai_engine import get_shared_ai_engine
        return get_shared_ai_engine()
    except Exception as e:
        ui_logger.warning(f"AI Engine offline or failed to initialize: {e}")
        return OfflineAIEngine(str(e))


def _create_session_manager(session_id: str):
    """Initializes a per-session SessionManager or explicit single-user mode instance.

    Ensures session state isolation across browser sessions unless single-user mode is explicitly configured.

    Returns:
        SessionManager: An isolated session manager instance.
    """
    from modules.session_manager import SessionManager

    if os.getenv("ASCENSION_DEPLOYMENT_MODEL", "").lower() == "single-user":
        return SessionManager(session_file=os.path.join(Config.DATA_DIR, "session_state.json"))

    sessions_dir = os.path.join(Config.DATA_DIR, "sessions")
    os.makedirs(sessions_dir, exist_ok=True)
    safe_session_id = "".join(c for c in session_id if c.isalnum() or c in ("-", "_"))[:48]
    if not safe_session_id:
        safe_session_id = "default"
    session_file = os.path.join(sessions_dir, f"session_{safe_session_id}.json")
    return SessionManager(session_file=session_file)


@st.cache_resource
def _get_kb_manager():
    """Initializes and caches the KnowledgeBaseManager singleton.

    Returns:
        KnowledgeBaseManager: The persistent instance handling vector DB operations.
    """
    from modules.kb_manager import KnowledgeBaseManager

    return KnowledgeBaseManager()


def init_session_state() -> None:
    """Initializes missing Streamlit session state variables.

    This function bootstraps the application's required context. Because Streamlit
    clears standard Python variables on rerun, we must inject our singletons and
    default placeholder values into the `st.session_state` dictionary if they are
    not already present.

    Returns:
        None
    """
    # 1. Ensure required OS-level data directories (logs, DBs) exist before proceeding
    Config.ensure_dirs()

    # Resolve stable per-session identifier
    if "session_id" not in st.session_state:
        try:
            from streamlit.runtime.scriptrunner import get_script_run_ctx

            ctx = get_script_run_ctx()
            st.session_state.session_id = (
                ctx.session_id if (ctx and getattr(ctx, "session_id", None)) else uuid.uuid4().hex[:12]
            )
        except Exception:
            st.session_state.session_id = uuid.uuid4().hex[:12]

    # 2. Initialize Core Managers (per-session isolated SessionManager)
    if "session_manager" not in st.session_state:
        st.session_state.session_manager = _create_session_manager(st.session_state.session_id)
        # Attempt to resume previous state from disk
        st.session_state.session_manager.load_session()

    if "ai_engine" not in st.session_state:
        st.session_state.ai_engine = _get_ai_engine()
        # Ensure the reporting database tables are created
        reporting.init_db()

    if "kb_manager" not in st.session_state:
        st.session_state.kb_manager = _get_kb_manager()

    # 3. Initialize Background Task: Process-level File Monitor singleton
    # Exactly one monitor thread runs per process, reused across browser sessions.
    if not file_monitor.is_monitor_running():
        stop_event = file_monitor.start_monitor()
        st.session_state.file_monitor_stop_event = stop_event
    st.session_state.file_monitor_started = True

    # 4. General Application State Variables
    # JUNIOR DEV NOTE: Streamlit reruns this ENTIRE file every time a user interacts
    # with the UI. If we declared `scan_data = pd.DataFrame()` normally, it would be
    # wiped out on every click. `st.session_state` preserves it across reruns.
    if "scan_data" not in st.session_state:
        st.session_state.scan_data = pd.DataFrame()
    if "current_finding" not in st.session_state:
        st.session_state.current_finding = ""
    if "current_sev" not in st.session_state:
        st.session_state.current_sev = "Medium"
    if "current_notes" not in st.session_state:
        st.session_state.current_notes = ""
    if "current_report" not in st.session_state:
        st.session_state.current_report = ""
    if "report_history" not in st.session_state:
        st.session_state.report_history = []
    if "demo_mode" not in st.session_state:
        st.session_state.demo_mode = False

    # 5. Default CVSS Placeholder Values
    if "cvss_vector" not in st.session_state:
        st.session_state.cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    if "cvss_score" not in st.session_state:
        st.session_state.cvss_score = 0.0


def inject_custom_css() -> None:
    """Inject custom CSS to enhance the overall Streamlit UI aesthetics with air-gapped system fonts."""
    if st.session_state.get("theme", "PentestPad") in ("PentestPad", "Cyber Red"):
        # The Cyber Red theme (ui/styles.py) owns all colors. Only paint the page black here so there is
        # no indigo/white flash before the sidebar applies the full theme.
        st.markdown(
            "<style>.stApp{background:#000;color:#e6e6e8;}</style>",
            unsafe_allow_html=True,
        )
        return
    st.markdown("""
        <style>
        /* Air-gapped typography fallback stack (no external Google Fonts imports) */
        html, body, [class*="css"]  {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
        }

        .stApp {
            background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 100%);
            color: #f8fafc;
        }

        section[data-testid="stSidebar"] {
            background: rgba(15, 23, 42, 0.6) !important;
            backdrop-filter: blur(12px) !important;
            border-right: 1px solid rgba(255, 255, 255, 0.1);
        }

        .stRadio div[role="radiogroup"] > label {
            background: rgba(255, 255, 255, 0.05);
            border-radius: 8px;
            padding: 10px 15px;
            margin-bottom: 8px;
            transition: all 0.3s ease;
        }
        .stRadio div[role="radiogroup"] > label:hover {
            background: rgba(99, 102, 241, 0.2);
            transform: translateX(5px);
        }

        .stTextInput input, .stTextArea textarea, .stSelectbox > div > div {
            background-color: rgba(30, 41, 59, 0.7) !important;
            color: #f8fafc !important;
            border: 1px solid rgba(99, 102, 241, 0.3) !important;
            border-radius: 8px !important;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1) !important;
            transition: all 0.3s ease !important;
        }
        .stTextInput input:focus, .stTextArea textarea:focus, .stSelectbox > div > div:focus {
            border-color: #6366f1 !important;
            box-shadow: 0 0 0 2px rgba(99, 102, 241, 0.4) !important;
            background-color: rgba(30, 41, 59, 0.9) !important;
        }

        .stButton > button {
            background: linear-gradient(90deg, #4f46e5 0%, #7c3aed 100%) !important;
            color: white !important;
            border: none !important;
            border-radius: 8px !important;
            padding: 10px 24px !important;
            font-weight: 600 !important;
            transition: all 0.3s ease !important;
            box-shadow: 0 4px 15px rgba(124, 58, 237, 0.3) !important;
        }
        .stButton > button:hover {
            transform: translateY(-2px) !important;
            box-shadow: 0 8px 20px rgba(124, 58, 237, 0.5) !important;
            filter: brightness(1.1);
        }

        h1, h2, h3 {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif !important;
            background: -webkit-linear-gradient(45deg, #818cf8, #c084fc);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }

        div[data-testid="stMetricValue"] {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif !important;
            font-weight: 700 !important;
            color: #e0e7ff !important;
        }
        </style>
    """, unsafe_allow_html=True)


def main() -> None:
    """Main execution point for the Streamlit application.

    This function configures the page layout, initializes state, processes auto-saves,
    and then sequentially renders the sidebar and the main multi-tabbed interface.
    It acts as the primary orchestration loop for the Streamlit rendering lifecycle.

    Returns:
        None
    """
    # Configure the browser tab title, layout mode, and favicon
    st.set_page_config(layout="wide", page_title="ASCENSION | GX10", page_icon=None)

    # Ensure all state variables exist before building the UI
    init_session_state()

    # Theme Initialization (Agent 4C compatibility)
    if "theme" not in st.session_state:
        # Fallback to the default theme if none was loaded from the saved session
        st.session_state.theme = "PentestPad"

    # Inject Rich Aesthetics CSS Theme (after the theme is known, so Cyber Red can take over)
    inject_custom_css()

    # Periodic background auto-save mechanism
    if Config.AUTO_SAVE_ENABLED:
        # Initialize the timer on the first run
        if "last_auto_save_time" not in st.session_state:
            st.session_state.last_auto_save_time = time.time()

        current_time = time.time()
        # If the delta exceeds our configured interval, trigger the save
        if (
            current_time - st.session_state.last_auto_save_time
            > Config.AUTO_SAVE_INTERVAL
        ):
            auto_save_session()
            st.session_state.last_auto_save_time = current_time
            ui_logger.debug(
                f"Periodic auto-save triggered (interval: {Config.AUTO_SAVE_INTERVAL}s)"
            )

    # Render left-hand navigation and control sidebar
    render_sidebar()

    # -------------------------------------------------------------------------
    # MAIN INTERFACE RENDERING
    # -------------------------------------------------------------------------
    # Page selected in the sidebar navigation (ui/pentestpad.py). Only the active page is
    # rendered, so a click on one page no longer re-executes every other page's code.
    page = st.session_state.get("nav_page", PAGES[0])
    render_topbar(page)

    if st.session_state.get("demo_mode", False):
        st.warning("DEMO MODE ACTIVE: Operational telemetry is simulated and isolated from production metrics.")

    if page == "Dashboard":
        render_dashboard_page()
    elif page == "Live Ops":
        render_ops_tab()
    elif page == "Analyst Workbench":
        render_analyst_tab()
    elif page == "MITRE ATT&CK":
        render_mitre_tab()
    elif page == "Director Dashboard":
        render_director_tab()
    elif page == "Knowledge Base":
        render_knowledge_base_tab()


if __name__ == "__main__":
    main()
