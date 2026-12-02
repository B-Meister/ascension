"""
Project ASCENSION | UI Sidebar Component.

This module provides the primary sidebar rendering logic for the Streamlit application.
It acts as the central control panel for the application, handling UI theme selection,
AI inference parameter configuration, RAG knowledge base document ingestion, and
engagement context settings (e.g., Program Name, Contract ID) via Streamlit's session state.
"""

import base64
import functools
import os
import re

import streamlit as st

from modules.config import Config
from modules.error_handling import handle_errors
from modules.offline_ingestor import OfflineIngestor
from modules.utils import sanitize_input
from ui.pentestpad import render_brand, render_nav
from ui.styles import apply_theme


@functools.lru_cache(maxsize=4)
def _logo_data_uri(filename: str) -> str:
    """Return the named file in assets/ as a base64 data URI, or "" if it is missing."""
    path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "assets", filename)
    try:
        with open(path, "rb") as fh:
            return "data:image/png;base64," + base64.b64encode(fh.read()).decode("ascii")
    except OSError:
        return ""


def render_integration_status() -> None:
    """Render external integration status indicators in the sidebar.

    Polls the dispatcher for the status of configured external integrations
    (e.g., Ghostwriter, VECTR, RedEye, CLIO) and displays color-coded status badges
    reflecting their current operational state.

    Note:
        Catches and displays any generalized exceptions encountered when checking
        the integration status, preventing the UI from crashing.

    Returns:
        None
    """
    st.subheader("Integration Status")

    try:
        from modules.config import Config

        clio_status = "Active" if Config.CLIO_ENABLED else "Disabled (Local Bridge)"
        st.caption(f"CLIO Pipeline: {clio_status}")
        st.caption(f"AI Engine: Local Ollama ({Config.MODEL_NAME})")
    except Exception as e:
        st.caption(f"Integration status unavailable: {e}")


def render_sidebar() -> None:
    """Render the primary sidebar for the Streamlit interface.

    This function builds out all the sidebar components within the `st.sidebar` context.
    Key functionalities include:
    - Capturing and sanitizing global engagement context (Program Name, Contract ID).
    - Allowing real-time theme switching (Operator, Director, War Room).
    - Managing AI backend settings, such as inference engine and temperature.
    - Handling document ingestion for the Retrieval-Augmented Generation (RAG) knowledge base.
    - Integrating integration status indicators.
    - Toggling auto-refresh intervals for live operational dashboards.

    Returns:
        None
    """
    with st.sidebar:
        # Load custom ASCENSION logo (red variant for the red themes).
        # It is embedded as a data URI: Streamlit's /media route returned HTTP 500 for it on this
        # Streamlit version, which left a broken-image icon at the top of the sidebar.
        pentestpad_theme = st.session_state.get("theme", "PentestPad") == "PentestPad"
        red_theme = st.session_state.get("theme", "PentestPad") in ("Cyber Red", "War Room (Red)")
        logo_html = _logo_data_uri("logo_red.png" if red_theme else "logo_small.png")
        if pentestpad_theme:
            render_brand()
        elif logo_html:
            st.markdown(
                f'<img src="{logo_html}" alt="ASCENSION" '
                'style="width:100%;max-width:220px;display:block;margin:0 auto 0.75rem auto;'
                'border-radius:14px;border:1px solid rgba(128,128,128,0.35);">',
                unsafe_allow_html=True,
            )
        else:
            st.title("ASCENSION")

        # Page navigation (the main area renders only the selected page; see ui/app.py)
        render_nav()
        st.divider()

        # CONTEXT INPUTS
        st.subheader("Engagement Context")
        # Use session state to persist values across page reruns to maintain context
        # throughout the user's entire workflow session.
        if "program_name" not in st.session_state:
            st.session_state.program_name = "Cyber Storm 2025"
        if "contract_id" not in st.session_state:
            st.session_state.contract_id = "CTR-25-001"
        if "target_hardware" not in st.session_state:
            st.session_state.target_hardware = "ASUS Ascent GX10"

        program_name_raw = st.text_input(
            "Program Name",
            value=st.session_state.program_name,
            help="The name of the penetration testing program or engagement (e.g., 'ACME Corp Q4 Assessment')",
        )

        # Real-time validation for Program Name
        if program_name_raw:
            # Sanitize inputs immediately
            sanitized_name = sanitize_input(program_name_raw)

            if len(sanitized_name) < 3:
                st.warning("Program name should be at least 3 characters")
            elif not re.match(r"^[\w\s\-\.]+$", sanitized_name):
                st.error("Program name contains invalid characters")
            else:
                st.success("Program name valid")

            # Update session state with sanitized value
            st.session_state.program_name = sanitized_name
        else:
            st.session_state.program_name = ""

        contract_id_raw = st.text_input(
            "Contract ID",
            value=st.session_state.contract_id,
            help="Unique identifier for this engagement contract (e.g., 'PEN-2024-001')",
        )

        # Real-time validation for Contract ID
        if contract_id_raw:
            # Example pattern: ABC-2024-001
            if re.match(r"^[A-Z]{2,5}-\d{4}-\d{3,5}$", contract_id_raw):
                st.caption("Valid contract ID format")
            else:
                st.info("Suggested format: ABC-2024-001")

        # Sanitize contract_id (program_name already sanitized above)
        st.session_state.contract_id = sanitize_input(contract_id_raw, max_length=50)

        target_hardware_raw = st.text_input(
            "Hardware Target",
            value=st.session_state.target_hardware,
            help="Reference hardware for operations (e.g., 'ASUS Ascent GX10')",
        )
        st.session_state.target_hardware = sanitize_input(target_hardware_raw, max_length=100)

        # Demo Mode Toggle (explicit, visibly persistent)
        if "demo_mode" not in st.session_state:
            st.session_state.demo_mode = False
        demo_val = st.toggle(
            "Demo Mode",
            value=st.session_state.demo_mode,
            key="toggle_demo_mode",
            help="Enable simulated engagement data and telemetry without modifying production database.",
        )
        if demo_val != st.session_state.demo_mode:
            st.session_state.demo_mode = demo_val
            st.rerun()

        if st.session_state.demo_mode:
            st.warning("DEMO MODE ACTIVE: Using isolated simulated telemetry.")

        st.divider()

        # THEME SELECTOR
        # Ensure theme is in session state (should be handled by app.py but good
        # for safety)
        if "theme" not in st.session_state:
            st.session_state.theme = "PentestPad"

        theme_options = [
            "PentestPad",
            "Cyber Red",
            "Midnight Blue",
            "Operator (Green)",
            "Director (Light)",
            "War Room (Red)",
        ]

        # Safety Check: Handle edge case where a persisted theme in state
        # is no longer supported in the application configuration.
        if st.session_state.theme not in theme_options:
            st.session_state.theme = theme_options[0]

        mode = st.radio(
            "Interface Theme",
            theme_options,
            index=theme_options.index(st.session_state.theme),
        )

        # If theme changed, update state and save
        if mode != st.session_state.theme:
            st.session_state.theme = mode
            # Save to disk immediately
            if "session_manager" in st.session_state:
                st.session_state.session_manager.save_session()
            st.rerun()

        # Explicit Session Save
        if st.button(
            "Save Session", help="Manually save current session state to disk"
        ):
            if "session_manager" in st.session_state:
                if st.session_state.session_manager.save_session():
                    st.toast("Session saved successfully!")
                else:
                    st.error("Failed to save session.")

        chart_theme = apply_theme(mode)
        st.session_state.chart_theme = chart_theme

        st.markdown("---")

        # AI PARAMETERS
        with st.expander("Inference Engine Configuration"):
            # Must mirror every engine string InferenceProviderFactory.create_provider()
            # accepts (modules/inference_provider.py). 'llamacpp_server' is the deployment
            # default (required for vendor-fork-only GGUF builds like Ternary Bonsai 27B) --
            # if it were missing from this list, the selectbox below would silently fall
            # back to index 0 on first render, which the change-detection logic would then
            # treat as a user-initiated switch and reconfigure the whole app onto that
            # engine instead of the one actually configured/running.
            engine_options = [
                "llamacpp_server",
                "ollama",
                "vllm",
                "sglang",
                "atlas",
                "llamacpp",
            ]

            # Ensure engine is in session state
            if "inference_engine" not in st.session_state:
                st.session_state.inference_engine = Config.INFERENCE_ENGINE

            if st.session_state.inference_engine not in engine_options:
                # Unknown/custom engine string: show it without forcing a switch.
                st.caption(
                    f"Configured engine '{st.session_state.inference_engine}' is not in "
                    "the selectable list; select one below to override."
                )
                default_index = 0
            else:
                default_index = engine_options.index(st.session_state.inference_engine)

            selected_engine = st.selectbox(
                "Engine",
                engine_options,
                index=default_index,
                help="Select the AI backend. llama-server is required for Ternary Bonsai 27B. vLLM is best for batching/concurrency. llama.cpp is best for low memory footprint.",
            )

            if selected_engine != st.session_state.inference_engine:
                st.session_state.inference_engine = selected_engine

                # Update global config
                Config.INFERENCE_ENGINE = selected_engine

                # Update the provider in the existing AI Engine instance
                st.session_state.ai_engine.update_provider(selected_engine)
                st.rerun()

            st.caption(f"Currently active model: {Config.MODEL_NAME}")

            # Optional second, genuinely-smaller model (see Config.FAST_MODEL_NAME/
            # FAST_MODEL_ENDPOINT) for hardware too small to fit Bonsai 27B's working
            # set in VRAM. Served by its own separately-started llama-server instance.
            ai_eng = st.session_state.get("ai_engine")
            # Not shown under `--profile qwen`: that launch serves only the small model, so
            # there is no second (Bonsai) model to switch between.
            if (
                ai_eng is not None
                and hasattr(ai_eng, "set_fast_model")
                and os.environ.get("ASCENSION_PROFILE", "bonsai") == "bonsai"
            ):
                if "fast_model_enabled" not in st.session_state:
                    st.session_state.fast_model_enabled = ai_eng.is_using_fast_model()

                fast_enabled = st.toggle(
                    f"Fast Mode ({Config.FAST_MODEL_NAME})",
                    value=st.session_state.fast_model_enabled,
                    help=(
                        f"Switches to {Config.FAST_MODEL_NAME} ({Config.FAST_MODEL_ENDPOINT}), "
                        "a much smaller, general-purpose model that fits entirely in a small "
                        "GPU's VRAM -- roughly 10x faster generation on hardware too small for "
                        "Bonsai 27B, but not specialized for security analysis and likely less "
                        "accurate on CVSS/MITRE/structured-report tasks. Requires that model's "
                        "llama-server to already be running on its own port."
                    ),
                )
                if fast_enabled != st.session_state.fast_model_enabled:
                    st.session_state.fast_model_enabled = fast_enabled
                    ai_eng.set_fast_model(fast_enabled)
                    st.rerun()
                if fast_enabled:
                    st.caption(f"Fast Mode ACTIVE — using {Config.FAST_MODEL_NAME}, not Bonsai.")

        with st.expander("Swarm Parameters"):
            temp = st.slider(
                "Model Temperature",
                0.0,
                1.0,
                0.3,
                help="Controls AI creativity: 0.0-0.3 for factual reports, 0.4-0.6 for balanced output, 0.7-1.0 for creative variations",
            )

            if temp < 0.2:
                st.caption("Very focused - best for technical accuracy")
            elif temp < 0.5:
                st.caption("Balanced - recommended for most reports")
            elif temp < 0.8:
                st.caption("Creative - may introduce variations")
            else:
                st.caption("High creativity - review output carefully")

            st.session_state["ai_temp"] = temp

        # PROMPT LIBRARY
        with st.expander("Prompt Library"):
            st.caption("Customize AI Personas")

            prompt_type = st.selectbox(
                "Select Template", ["generate_report", "refine_report"]
            )

            current_prompts = st.session_state.ai_engine.prompts.get(prompt_type, {})

            new_system = st.text_area(
                "System Prompt",
                value=current_prompts.get("system", ""),
                height=100,
            )
            new_template = st.text_area(
                "User Template",
                value=current_prompts.get("user_template", ""),
                height=150,
            )

            if st.button("Save Prompts"):
                try:
                    st.session_state.ai_engine.prompts[prompt_type]["system"] = (
                        new_system
                    )
                    st.session_state.ai_engine.prompts[prompt_type]["user_template"] = (
                        new_template
                    )
                    st.session_state.ai_engine.save_prompts()
                    st.success("Prompts Updated!")
                except Exception as e:
                    st.error(f"Failed to save prompts: {str(e)}")

        st.markdown("---")

        # RAG KNOWLEDGE BASE
        st.subheader("Knowledge Base")
        st.markdown("**Drag and drop reference materials.**")
        uploaded_files = st.file_uploader(
            "Upload Knowledge Base",
            type=["pdf", "txt", "csv", "json", "md", "docx", "html", "xml"],
            accept_multiple_files=True,
            help="Upload documents to the RAG knowledge base (PDF, TXT, CSV, JSON, MD, DOCX, HTML, XML)",
            label_visibility="collapsed",
        )

        if uploaded_files:
            if st.button("Ingest Uploaded Documents"):
                with handle_errors("ingesting documents"):
                    progress_bar = st.progress(0)
                    status_text = st.empty()

                    db_dir = os.path.dirname(Config.VECTOR_DB_PATH)
                    if db_dir and not os.path.exists(db_dir):
                        os.makedirs(db_dir)

                    success_count = 0
                    total_files = len(uploaded_files)

                    for i, uploaded in enumerate(uploaded_files):
                        status_text.text(f"Processing {uploaded.name}...")
                        path = os.path.join(
                            os.path.dirname(Config.VECTOR_DB_PATH),
                            uploaded.name,
                        )

                        with open(path, "wb") as f:
                            f.write(uploaded.getbuffer())

                        success, msg = st.session_state.ai_engine.ingest_document(path)
                        if success:
                            success_count += 1
                        else:
                            st.error(f"Error with {uploaded.name}: {msg}")

                        progress_bar.progress((i + 1) / total_files)

                    status_text.text("Ingestion Complete.")
                    if success_count > 0:
                        st.success(
                            f"Successfully indexed {success_count}/{total_files} documents."
                        )

        if st.button("Reset Knowledge Base", type="primary"):
            with st.popover("Confirm Reset"):
                st.write(
                    "Are you sure you want to wipe the Knowledge Base? This cannot be undone."
                )
                if st.button("Yes, Wipe It", type="primary"):
                    st.session_state.ai_engine.reset_knowledge_base()
                    st.rerun()

        # NEW: Manual text ingestion (Agent 4B)
        with st.expander("Add Custom Text", expanded=False):
            st.caption("Paste policy text, notes, or reference material directly")

            custom_text_title = st.text_input(
                "Title/Source Name",
                placeholder="e.g., 'Internal Password Policy v2.1'",
                key="custom_text_title",
            )

            custom_text = st.text_area(
                "Content",
                height=200,
                placeholder="Paste your policy text, compliance requirements, or reference material here...",
                key="custom_text_content",
            )

            if st.button("Add to Knowledge Base", key="ingest_text"):
                if not custom_text.strip():
                    st.warning("Please enter some text content")
                elif not custom_text_title.strip():
                    st.warning("Please provide a title/source name")
                elif len(custom_text) < 50:
                    st.warning(
                        "Text too short - please provide more content (min 50 characters)"
                    )
                else:
                    with st.spinner("Adding to knowledge base..."):
                        success, message = (
                            st.session_state.ai_engine.ingest_text_content(
                                text=custom_text, source_name=custom_text_title
                            )
                        )
                    if success:
                        st.success(f"Added '{custom_text_title}' to knowledge base")
                        # Clear inputs by setting session state (requires rerun or callback, but simple assignment works for next run)
                        # To clear immediately we would need to use callbacks or rerun, but let's just show success for now.
                        # Actually, let's try to clear it if possible, but Streamlit widgets are tricky.
                        # We can use st.session_state keys to clear.
                        st.session_state.custom_text_title = ""
                        st.session_state.custom_text_content = ""
                        st.rerun()
                    else:
                        st.error(f"Failed to add content: {message}")

        # Knowledge base stats
        st.divider()
        if st.session_state.get("ai_engine"):
            kb_stats = st.session_state.ai_engine.get_knowledge_base_stats()
            c1, c2 = st.columns(2)
            c1.metric("Vector Segments", kb_stats.get("chunk_count", 0))

            # Show tracked document count from KB Manager if available
            if st.session_state.get("kb_manager"):
                kb_mgr_stats = st.session_state.kb_manager.get_stats()
                c2.metric("KB Documents", kb_mgr_stats.get("total_documents", 0))
                cats_used = kb_mgr_stats.get("categories_used", 0)
                st.caption(f"Categories: {cats_used}")
            else:
                c2.metric("Documents", kb_stats.get("document_count", 0))

        if st.button("Ingest Local ExploitDB"):
            ingestor = OfflineIngestor()
            with st.spinner("Ingesting local exploits..."):
                success, msg = ingestor.ingest_exploitdb(limit=50)
                if success:
                    st.success(msg)
                else:
                    st.error(msg)

        if st.button("Ingest Weekly Updates (JSON)"):
            ingestor = OfflineIngestor()
            with st.spinner("Processing update packages..."):
                success, msg = ingestor.ingest_updates()
                if success:
                    st.success(msg)
                else:
                    st.error(msg)

        st.markdown("---")

        # Integration Status
        render_integration_status()

        st.markdown("---")
        # Real-time Dashboard Updates
        # Non-blocking auto-refresh without sleep loops to preserve UI responsiveness
        auto_refresh = st.toggle("Auto-Refresh Dashboards (5s)", value=st.session_state.get("auto_refresh", False), key="sidebar_auto_refresh")
        st.session_state.auto_refresh = auto_refresh
        if auto_refresh:
            st.caption("Non-blocking auto-refresh active (5s interval).")
