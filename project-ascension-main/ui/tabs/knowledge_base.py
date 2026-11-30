"""
Project ASCENSION | Knowledge Base UI Dashboard.

This module orchestrates the comprehensive Knowledge Base interface for the Streamlit application.
It acts as a centralized, highly-available intelligence repository designed for penetration testing
teams to ingest, index, and query critical assets such as security policies, compliance frameworks,
threat intelligence feeds, and live engagement notes.

The architecture relies on a dual-backend integration model:
1. `KnowledgeBaseManager`: Responsible for persistent state via SQLite, delivering rapid
   Full-Text Search (FTS5) capabilities and robust Document CRUD lifecycle management.
2. `AIEngine`: Provides advanced semantic reasoning, vector embedding generation, automated
   document chunking, and Retrieval-Augmented Generation (RAG) for AI-driven synthesis.

This component is critical for empowering operators to rapidly recall historical findings
and cross-reference compliance mandates during active engagements.
"""

import os
from datetime import datetime

import pandas as pd
import plotly.express as px
import streamlit as st
import typing

from modules.config import Config
from modules.error_handling import handle_errors
from modules.logger import get_ui_logger

ui_logger = get_ui_logger()


# ---------------------------------------------------------------------------
# Helper Utilities
# ---------------------------------------------------------------------------


def _get_kb_manager():
    """Retrieves the KnowledgeBaseManager from the Streamlit session state.

    Returns:
        KnowledgeBaseManager | None: The initialized KnowledgeBaseManager instance,
            or None if it has not been set in the session state.
    """
    return st.session_state.get("kb_manager")


def _get_ai_engine():
    """Retrieves the AIEngine from the Streamlit session state.

    Returns:
        AIEngine | None: The initialized AIEngine instance, or None if it has
            not been set in the session state.
    """
    return st.session_state.get("ai_engine")


def _chart_template() -> str:
    """Returns the current Plotly chart template from session state.

    Falls back to 'plotly_dark' if no theme is configured in the session.

    Returns:
        str: The Plotly template name, e.g., 'plotly_dark' or 'plotly_white'.
    """
    return st.session_state.get("chart_theme", "plotly_dark")


def _format_score(score: float) -> str:
    """Formats a relevance score as a percentage string.

    Args:
        score (float): A float between 0 and 1 representing the relevance score.

    Returns:
        str: The formatted percentage string, e.g., '87.3%'.
    """
    return f"{score * 100:.1f}%"


def _safe_date(date_val) -> str:
    """Safely formats a date value into a readable string format.

    Handles ISO strings, datetime objects, and missing values gracefully.

    Args:
        date_val (datetime | str | None): The date value to format. Can be a
            datetime object, an ISO format string, or None.

    Returns:
        str: The formatted date string (YYYY-MM-DD HH:MM), or 'N/A' if the
            input is missing or invalid.
    """
    if date_val is None:
        return "N/A"
    if isinstance(date_val, str):
        try:
            return datetime.fromisoformat(date_val).strftime("%Y-%m-%d %H:%M")
        except (ValueError, TypeError):
            return date_val
    if isinstance(date_val, datetime):
        return date_val.strftime("%Y-%m-%d %H:%M")
    return str(date_val)


# ---------------------------------------------------------------------------
# Main Tab Renderer
# ---------------------------------------------------------------------------


def render_knowledge_base_tab() -> None:
    """Render the primary Knowledge Base dashboard within the Streamlit interface.

    This function serves as the central router for the Knowledge Base component, constructing
    a logical, tabbed workspace that separates concerns into five distinct operational domains:

    1. Search & Discovery: Facilitates hybrid (BM25 + Semantic) querying to locate specific intel.
    2. Document Library: Provides an interactive data grid for cataloging and editing metadata.
    3. Ingestion Hub: A drag-and-drop pipeline for parsing, chunking, and embedding new documents.
    4. AI Synthesis: A Retrieval-Augmented Generation (RAG) interface for interrogating the database.
    5. Analytics: Visualizes systemic health, including document coverage and category distributions.

    By delegating the rendering logic of each domain to specialized private helper functions,
    this design maintains strict separation of concerns and improves UI rendering performance.

    Returns:
        None
    """
    st.header("Knowledge Base")
    st.caption(
        "Centralized knowledge repository for policies, compliance frameworks, threat intelligence, and engagement notes."
    )

    tab_search, tab_library, tab_ingest, tab_synth, tab_analytics = st.tabs(
        [
            "Search & Discovery",
            "Document Library",
            "Ingestion Hub",
            "AI Synthesis",
            "Analytics",
        ]
    )

    with tab_search:
        _render_search_tab()

    with tab_library:
        _render_library_tab()

    with tab_ingest:
        _render_ingestion_tab()

    with tab_synth:
        _render_synthesis_tab()

    with tab_analytics:
        _render_analytics_tab()


# ---------------------------------------------------------------------------
# Sub-tab 1: Search & Discovery
# ---------------------------------------------------------------------------


def _render_search_tab() -> None:
    """Renders the Search & Discovery sub-tab within the Knowledge Base.

    Provides a comprehensive search interface featuring:
    - Full-width search input query bar.
    - Search mode selection: Hybrid (BM25 + Semantic), Keyword Only (BM25), or Semantic Only (Vector).
    - Category filtering based on available categories in the database.
    - Result count limiting.

    Results are executed against the active backend (KnowledgeBaseManager or AIEngine) and
    rendered as expandable UI cards displaying relevance scores, source metadata, and text snippets.
    Users can also append search results directly to their analyst notes.

    Returns:
        None
    """
    st.subheader("Search & Discovery")

    ai_engine = _get_ai_engine()
    kb_stats = ai_engine.get_knowledge_base_stats() if ai_engine else {}
    if kb_stats.get("chunk_count", 0) == 0 and kb_stats.get("document_count", 0) == 0:
        st.info("EMPTY KB STATE: The Knowledge Base is currently empty. Ingest reference materials in the Ingestion Hub to enable search.")

    # --- Search controls ---
    kb_search_query = st.text_input(
        "Search the Knowledge Base",
        placeholder="e.g. 'PCI DSS encryption requirements', 'password policy', 'CVE-2024-...'",
        key="kb_tab_search_query",
    )

    kb_manager = _get_kb_manager()
    available_categories = ["All"]
    if kb_manager and hasattr(kb_manager, "get_categories"):
        cat_list = kb_manager.get_categories() or []
        for c in cat_list:
            name = c.get("name", str(c)) if isinstance(c, dict) else str(c)
            if name not in available_categories:
                available_categories.append(name)

    ctrl_col1, ctrl_col2, ctrl_col3, ctrl_col4 = st.columns([2, 1, 1, 1])

    with ctrl_col1:
        search_mode = st.radio(
            "Search Mode",
            ["Hybrid (Recommended)", "Keyword Only", "Semantic Only"],
            horizontal=True,
            key="kb_search_mode",
        )

    with ctrl_col2:
        search_category = st.selectbox(
            "Category Filter",
            available_categories,
            key="kb_search_category_filter",
        )

    with ctrl_col3:
        result_count = st.number_input(
            "Results",
            min_value=1,
            max_value=50,
            value=10,
            key="kb_search_result_count",
        )

    with ctrl_col4:
        st.markdown("")  # Spacer for alignment
        search_clicked = st.button(
            "Search",
            type="primary",
            key="kb_execute_search",
            use_container_width=True,
        )

    # --- Execute search ---
    if search_clicked:
        if not kb_search_query:
            st.warning("Please enter a search query.")
            return

        ai_engine = _get_ai_engine()

        if not kb_manager and not ai_engine:
            st.error(
                "Knowledge Base services are not initialized. Please check your configuration."
            )
            return

        with handle_errors("knowledge base search"):
            with st.spinner("Searching knowledge base..."):
                results = []

                mode_key = search_mode.split(" ")[
                    0
                ].lower()  # hybrid / keyword / semantic
                cat_filter = None if search_category == "All" else search_category

                if (
                    mode_key == "hybrid"
                    and kb_manager
                    and hasattr(kb_manager, "hybrid_search")
                ):
                    # hybrid_search requires a rag_engine instance
                    rag_engine = (
                        getattr(ai_engine, "_rag_engine", None) if ai_engine else None
                    )
                    if rag_engine:
                        results = kb_manager.hybrid_search(
                            kb_search_query,
                            rag_engine=rag_engine,
                            k=result_count,
                            category=cat_filter,
                        )
                    elif ai_engine:
                        # Fallback to semantic-only if rag_engine not accessible
                        results = ai_engine.search_knowledge_base(
                            kb_search_query,
                            k=result_count,
                            category=cat_filter,
                        )
                    else:
                        results = kb_manager.search_fts(
                            kb_search_query, limit=result_count
                        )
                elif (
                    mode_key == "keyword"
                    and kb_manager
                    and hasattr(kb_manager, "search_fts")
                ):
                    fts_raw = kb_manager.search_fts(kb_search_query, limit=result_count)
                    # Normalize FTS results to have consistent keys for the results
                    # renderer
                    results = []
                    for r in fts_raw:
                        # Filter by category if needed
                        doc_cat = r.get("category", "Uncategorized")
                        if cat_filter and doc_cat != cat_filter:
                            continue
                        results.append(
                            {
                                "title": r.get("title", ""),
                                "content": r.get("snippet", ""),
                                "source": r.get("title", ""),
                                "score": min(
                                    1.0, abs(r.get("rank", 0)) / 20.0
                                ),  # Normalize BM25 rank
                                "document_id": r.get("document_id", ""),
                                "category": doc_cat,
                                "search_type": "keyword",
                            }
                        )
                elif (
                    mode_key == "semantic"
                    and ai_engine
                    and hasattr(ai_engine, "search_knowledge_base")
                ):
                    # Pure semantic search using vector embeddings
                    results = ai_engine.search_knowledge_base(
                        kb_search_query, k=result_count, category=cat_filter
                    )
                elif ai_engine and hasattr(ai_engine, "search_knowledge_base"):
                    # Fallback to AI engine vector search if other modes are unavailable
                    results = ai_engine.search_knowledge_base(
                        kb_search_query, k=result_count, category=cat_filter
                    )
                else:
                    st.error("No search backend is available for the selected mode.")
                    return

            # Store results in session state
            st.session_state["kb_last_results"] = results
            st.session_state["kb_last_query"] = kb_search_query

    # --- Render results ---
    results = st.session_state.get("kb_last_results", [])
    last_query = st.session_state.get("kb_last_query", "")

    if last_query and not results:
        st.info(
            "No results found. Try different keywords, broaden your query, or switch search modes."
        )
        with st.expander("Search Tips"):
            st.markdown("""
            - **Broaden your terms**: Use more general keywords
            - **Try Hybrid mode**: Combines keyword and semantic matching
            - **Check spelling**: Ensure query terms are correct
            - **Ingest more documents**: Add relevant content via the Ingestion Hub
            """)
        return

    if results:
        st.success(f'Found **{len(results)}** results for: *"{last_query}"*')

        for i, result in enumerate(results):
            # Extract fields safely
            title = result.get("title", result.get("source", f"Result {i + 1}"))
            category = result.get("category", "Uncategorized")
            score = result.get("score", 0.0)
            source = result.get("source", result.get("file_name", "Unknown"))
            content = result.get("content", result.get("text", "No content available"))
            date_added = result.get("date_added", result.get("date", None))

            # Truncate title for display
            display_title = (title[:60] + "…") if len(str(title)) > 60 else title
            tldr = result.get("tldr", "")

            with st.expander(
                f"**{i + 1}.** {display_title}  —  `{category}`  |  {_format_score(score)}",
                expanded=(i == 0),
            ):
                if tldr:
                    st.info(f"**TLDR:** {tldr}")

                # Metadata row
                meta_c1, meta_c2, meta_c3 = st.columns(3)
                with meta_c1:
                    st.caption(f"**Source:** {source}")
                with meta_c2:
                    st.caption(f"**Category:** {category}")
                with meta_c3:
                    st.caption(f"**Date:** {_safe_date(date_added)}")

                # Relevance score bar
                st.progress(min(score, 1.0), text=f"Relevance: {_format_score(score)}")

                st.divider()

                # Full content
                st.markdown(content)

                # Action button
                if st.button("Use in Report", key=f"kb_use_result_{i}"):
                    current_notes = st.session_state.get("current_notes", "")
                    snippet = content[:2000] if len(content) > 2000 else content
                    st.session_state.current_notes = (
                        current_notes + f"\n\n[From KB — {title}]:\n{snippet}"
                    )
                    st.toast(f"Added '{display_title}' to analyst notes.")
                    ui_logger.info(f"KB result '{title}' appended to analyst notes")


# ---------------------------------------------------------------------------
# Sub-tab 2: Document Library
# ---------------------------------------------------------------------------


def _render_library_tab() -> None:
    """Renders the Document Library sub-tab within the Knowledge Base.

    Displays high-level document statistics and a comprehensive, filterable data table
    containing all ingested documents.

    Features include:
    - Metric cards showing total documents, chunks, and categories.
    - Filters for Category, File Type, and Status.
    - A detailed side-panel for inspecting individual documents, updating metadata (tags/categories),
      and deleting entries.
    - Bulk export functionality to download the document list as a CSV file.

    Returns:
        None
    """
    st.subheader("Document Library")

    kb_manager = _get_kb_manager()
    if not kb_manager:
        st.warning(
            "Knowledge Base Manager is not initialized. Document library is unavailable."
        )
        return

    with handle_errors("loading document library"):
        # --- Statistics row ---
        stats: dict[str, typing.Any] = {}
        if hasattr(kb_manager, "get_stats"):
            stats = kb_manager.get_stats() or {}

        stat_c1, stat_c2, stat_c3, stat_c4 = st.columns(4)
        stat_c1.metric("Total Documents", stats.get("total_documents", 0))
        stat_c2.metric("Total Segments", stats.get("total_chunks", 0))
        stat_c3.metric("Categories Used", stats.get("categories_used", 0))
        stat_c4.metric("Most Recent", _safe_date(stats.get("most_recent", None)))

        st.divider()

        # --- Fetch documents ---
        documents: list[dict[str, typing.Any]] = []
        if hasattr(kb_manager, "list_documents"):
            documents = kb_manager.list_documents() or []

        if not documents:
            st.info(
                "No documents in the knowledge base yet. Head to the **Ingestion Hub** to add content."
            )
            return

        # --- Filter controls ---
        filter_c1, filter_c2, filter_c3 = st.columns(3)

        categories = ["All"]
        if hasattr(kb_manager, "get_categories"):
            cat_list = kb_manager.get_categories() or []
            # Categories may be dicts or strings
            for c in cat_list:
                if isinstance(c, dict):
                    categories.append(c.get("name", str(c)))
                else:
                    categories.append(str(c))

        with filter_c1:
            filter_category = st.selectbox(
                "Category", categories, key="kb_lib_filter_cat"
            )

        # Collect unique file types
        file_types = sorted(
            {
                doc.get("file_type", "Unknown")
                for doc in documents
                if doc.get("file_type")
            }
        )
        with filter_c2:
            filter_type = st.selectbox(
                "File Type", ["All"] + file_types, key="kb_lib_filter_type"
            )

        statuses = sorted(
            {doc.get("status", "active") for doc in documents if doc.get("status")}
        )
        with filter_c3:
            filter_status = st.selectbox(
                "Status", ["All"] + statuses, key="kb_lib_filter_status"
            )

        # Apply filters
        filtered_docs = documents
        if filter_category != "All":
            filtered_docs = [
                d for d in filtered_docs if d.get("category") == filter_category
            ]
        if filter_type != "All":
            filtered_docs = [
                d for d in filtered_docs if d.get("file_type") == filter_type
            ]
        if filter_status != "All":
            filtered_docs = [
                d for d in filtered_docs if d.get("status") == filter_status
            ]

        # --- Document table ---
        if filtered_docs:
            table_data = []
            for doc in filtered_docs:
                table_data.append(
                    {
                        "Title": doc.get("title", "Untitled"),
                        "Category": doc.get("category", "Uncategorized"),
                        "Type": doc.get("file_type", "N/A"),
                        "Segments": doc.get("chunk_count", 0),
                        "Date Added": _safe_date(
                            doc.get("date_added", doc.get("created_at"))
                        ),
                        "Status": doc.get("status", "active"),
                    }
                )

            df_docs = pd.DataFrame(table_data)
            st.dataframe(
                df_docs,
                use_container_width=True,
                hide_index=True,
                column_config={
                    "Segments": st.column_config.NumberColumn(format="%d"),
                },
            )

            st.caption(f"Showing {len(filtered_docs)} of {len(documents)} documents")
        else:
            st.info("No documents match the current filters.")

        # --- Document detail panel ---
        st.divider()
        st.markdown("#### Document Details")

        doc_titles = [d.get("title", "Untitled") for d in filtered_docs]
        if doc_titles:
            selected_title = st.selectbox(
                "Select a document to inspect",
                doc_titles,
                key="kb_lib_detail_select",
            )

            selected_doc = next(
                (d for d in filtered_docs if d.get("title") == selected_title),
                None,
            )
            if selected_doc:
                detail_c1, detail_c2 = st.columns([2, 1])

                with detail_c1:
                    st.markdown(f"**Title:** {selected_doc.get('title', 'Untitled')}")
                    st.markdown(
                        f"**Source:** `{selected_doc.get('source', selected_doc.get('file_name', 'N/A'))}`"
                    )
                    st.markdown(f"**Category:** {selected_doc.get('category', 'N/A')}")
                    st.markdown(f"**Status:** {selected_doc.get('status', 'active')}")
                    st.markdown(f"**Segments:** {selected_doc.get('chunk_count', 0)}")
                    st.markdown(
                        f"**Date Added:** {_safe_date(selected_doc.get('date_added', selected_doc.get('created_at')))}"
                    )

                    # Tags display
                    doc_id = selected_doc.get("id")
                    if doc_id and hasattr(kb_manager, "get_document_tags"):
                        tags = kb_manager.get_document_tags(doc_id) or []
                        if tags:
                            tag_str = " ".join([f"`{t}`" for t in tags])
                            st.markdown(f"**Tags:** {tag_str}")
                        else:
                            st.caption("No tags assigned.")

                    # Summary
                    summary = selected_doc.get("summary", "")
                    if summary:
                        with st.expander("Summary", expanded=True):
                            st.markdown(summary)

                with detail_c2:
                    st.markdown("**Actions**")

                    # Edit category
                    editable_cats = [c for c in categories if c != "All"]
                    if editable_cats:
                        current_cat = selected_doc.get(
                            "category",
                            editable_cats[0] if editable_cats else "",
                        )
                        cat_idx = (
                            editable_cats.index(current_cat)
                            if current_cat in editable_cats
                            else 0
                        )
                        new_cat = st.selectbox(
                            "Update Category",
                            editable_cats,
                            index=cat_idx,
                            key="kb_lib_edit_cat",
                        )

                        if st.button("Save Category", key="kb_lib_save_cat"):
                            if doc_id and hasattr(kb_manager, "update_document"):
                                with handle_errors("updating document category"):
                                    kb_manager.update_document(doc_id, category=new_cat)
                                    st.toast(f"Category updated to '{new_cat}'")
                                    ui_logger.info(
                                        f"KB document '{selected_title}' category changed to '{new_cat}'"
                                    )
                                    st.rerun()

                    # Add tags
                    new_tags = st.text_input(
                        "Add Tags (comma-separated)", key="kb_lib_add_tags"
                    )
                    if st.button("Add Tags", key="kb_lib_save_tags"):
                        if (
                            doc_id
                            and new_tags
                            and hasattr(kb_manager, "add_document_tags")
                        ):
                            tag_list = [
                                t.strip() for t in new_tags.split(",") if t.strip()
                            ]
                            with handle_errors("adding tags"):
                                kb_manager.add_document_tags(doc_id, tag_list)
                                st.toast(f"Added {len(tag_list)} tag(s)")
                                st.rerun()

                    st.divider()

                    # Delete
                    if st.button(
                        "Delete Document",
                        type="secondary",
                        key="kb_lib_delete_btn",
                    ):
                        st.session_state["kb_confirm_delete"] = doc_id

                    if st.session_state.get("kb_confirm_delete") == doc_id:
                        st.warning(f"Permanently delete **{selected_title}**?")
                        confirm_c1, confirm_c2 = st.columns(2)
                        with confirm_c1:
                            if st.button("Yes, Delete", key="kb_lib_confirm_yes"):
                                if hasattr(kb_manager, "delete_document"):
                                    with handle_errors("deleting document"):
                                        kb_manager.delete_document(doc_id)
                                        st.toast(f"Deleted '{selected_title}'")
                                        ui_logger.info(
                                            f"KB document '{selected_title}' deleted"
                                        )
                                        st.session_state.pop("kb_confirm_delete", None)
                                        st.rerun()
                        with confirm_c2:
                            if st.button("Cancel", key="kb_lib_confirm_no"):
                                st.session_state.pop("kb_confirm_delete", None)
                                st.rerun()

        # --- Bulk export ---
        st.divider()
        if st.button("Export Document List (CSV)", key="kb_lib_export_csv"):
            with handle_errors("exporting document list"):
                if hasattr(kb_manager, "export_document_list"):
                    csv_data = kb_manager.export_document_list()
                    if csv_data:
                        st.download_button(
                            "Download CSV",
                            csv_data,
                            file_name=f"kb_documents_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                            mime="text/csv",
                            key="kb_lib_csv_download",
                        )
                else:
                    # Manual CSV from table data
                    if filtered_docs:
                        df_export = pd.DataFrame(
                            [
                                {
                                    "Title": d.get("title", ""),
                                    "Category": d.get("category", ""),
                                    "Type": d.get("file_type", ""),
                                    "Segments": d.get("chunk_count", 0),
                                    "Date Added": _safe_date(
                                        d.get("date_added", d.get("created_at"))
                                    ),
                                    "Status": d.get("status", "active"),
                                }
                                for d in filtered_docs
                            ]
                        )
                        csv_str = df_export.to_csv(index=False)
                        st.download_button(
                            "Download CSV",
                            csv_str,
                            file_name=f"kb_documents_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                            mime="text/csv",
                            key="kb_lib_csv_download_manual",
                        )


# ---------------------------------------------------------------------------
# Sub-tab 3: Ingestion Hub
# ---------------------------------------------------------------------------


def _render_ingestion_tab() -> None:
    """Renders the Ingestion Hub sub-tab within the Knowledge Base.

    Provides a two-column interface for importing new knowledge into the system.

    Ingestion methods:
    - **File Upload** (Left Column): Supports multiple file types (PDF, TXT, CSV, JSON, MD, DOCX, etc.).
      Files are saved temporarily, chunked, embedded, and indexed by the AIEngine and KnowledgeBaseManager.
    - **Raw Text Paste** (Right Column): Allows direct pasting of text snippets, which are processed similarly.

    Both methods allow users to assign initial categories, tag lists, and opt-in to
    auto-generating AI summaries during the ingestion pipeline.

    Returns:
        None
    """
    st.subheader("Ingestion Hub")

    kb_manager = _get_kb_manager()
    ai_engine = _get_ai_engine()

    if not kb_manager and not ai_engine:
        st.warning(
            "Knowledge Base services are not initialized. Ingestion is unavailable."
        )
        return

    # Get available categories
    available_categories = list(Config.KB_DEFAULT_CATEGORIES)
    if kb_manager and hasattr(kb_manager, "get_categories"):
        cat_list = kb_manager.get_categories() or []
        for c in cat_list:
            name = c.get("name", str(c)) if isinstance(c, dict) else str(c)
            if name not in available_categories:
                available_categories.append(name)

    col_file, col_text = st.columns(2)

    # --- Left column: File upload ---
    with col_file:
        st.markdown("#### File Upload")
        st.markdown("**Drop documents here to index them for AI synthesis.**")

        uploaded_files = st.file_uploader(
            "Upload documents to ingest",
            type=["pdf", "txt", "csv", "json", "md", "docx", "html", "xml"],
            accept_multiple_files=True,
            key="kb_ingest_files",
            label_visibility="collapsed",
        )

        ingest_category = st.selectbox(
            "Category",
            available_categories,
            key="kb_ingest_file_cat",
        )

        ingest_tags = st.text_input(
            "Tags (comma-separated)",
            placeholder="e.g. compliance, pci-dss, encryption",
            key="kb_ingest_file_tags",
        )

        auto_summary = st.checkbox(
            "Auto-generate AI summary",
            value=Config.KB_AUTO_SUMMARY,
            key="kb_ingest_auto_summary",
            help="Use AI to generate a summary of each document during ingestion",
        )

        if st.button(
            "Ingest Documents",
            type="primary",
            key="kb_ingest_files_btn",
            disabled=not uploaded_files,
        ):
            if not uploaded_files:
                st.warning("Please upload at least one file.")
            else:
                tag_list = (
                    [t.strip() for t in ingest_tags.split(",") if t.strip()]
                    if ingest_tags
                    else []
                )
                # Use the vector DB directory for temporary file storage
                staging_dir = os.path.dirname(Config.VECTOR_DB_PATH)
                os.makedirs(staging_dir, exist_ok=True)

                with st.status(
                    f"Ingesting {len(uploaded_files)} document(s)...",
                    expanded=True,
                ) as status:
                    progress = st.progress(0, text="Preparing...")
                    success_count = 0
                    error_count = 0

                    for idx, uploaded_file in enumerate(uploaded_files):
                        file_label = uploaded_file.name
                        progress_pct = (idx + 1) / len(uploaded_files)
                        progress.progress(
                            progress_pct, text=f"Processing: {file_label}"
                        )
                        st.write(f"Ingesting **{file_label}**...")

                        try:
                            # Step 1: Save file to disk (ai_engine.ingest_document
                            # requires a file path)
                            file_path = os.path.join(staging_dir, file_label)
                            with open(file_path, "wb") as f:
                                f.write(uploaded_file.getbuffer())

                            file_size = os.path.getsize(file_path)
                            file_ext = (
                                file_label.rsplit(".", 1)[-1].lower()
                                if "." in file_label
                                else "unknown"
                            )

                            # Prevent duplicates early
                            if kb_manager and hasattr(kb_manager, "check_duplicate"):
                                if kb_manager.check_duplicate(file_label, file_size):
                                    st.error(f"{file_label}: Duplicate document (same name and size)")
                                    error_count += 1
                                    continue

                            # Step 2: Ingest into vector store via AIEngine
                            chunk_count = 0
                            if ai_engine and hasattr(ai_engine, "ingest_document"):
                                ok, msg = ai_engine.ingest_document(
                                    file_path, category=ingest_category
                                )
                                if not ok:
                                    st.error(f"{file_label}: {msg}")
                                    error_count += 1
                                    continue
                                # Extract chunk count from message if available
                                import re as _re

                                m = _re.search(r"(\d+)\s+chunks?", msg)
                                chunk_count = int(m.group(1)) if m else 1

                            # Step 3: Generate summary if enabled
                            summary = ""
                            if (
                                auto_summary
                                and ai_engine
                                and hasattr(ai_engine, "summarize_document")
                            ):
                                try:
                                    # Read first 3000 chars for summarization
                                    try:
                                        with open(
                                            file_path,
                                            "r",
                                            encoding="utf-8",
                                            errors="ignore",
                                        ) as f:
                                            sample_text = f.read(3000)
                                    except Exception:
                                        sample_text = ""
                                    if sample_text:
                                        summary = ai_engine.summarize_document(
                                            file_label, sample_text
                                        )
                                except Exception as sum_err:
                                    ui_logger.warning(
                                        f"Summary generation failed for {file_label}: {sum_err}"
                                    )
                                    summary = ""

                            # Step 4: Register in KB Manager for metadata tracking
                            if kb_manager and hasattr(kb_manager, "add_document"):
                                doc = kb_manager.add_document(
                                    title=file_label,
                                    source_path=file_path,
                                    file_type=file_ext,
                                    file_size=file_size,
                                    chunk_count=chunk_count,
                                    category=ingest_category,
                                    tags=tag_list,
                                    summary=summary,
                                )
                                # Also index content in FTS5 for keyword search
                                try:
                                    with open(
                                        file_path,
                                        "r",
                                        encoding="utf-8",
                                        errors="ignore",
                                    ) as f:
                                        fts_content = f.read(
                                            50000
                                        )  # Index first 50K chars
                                    kb_manager.add_fts_content(
                                        doc.id, file_label, fts_content
                                    )
                                except Exception as fts_err:
                                    ui_logger.warning(
                                        f"FTS indexing failed for {file_label}: {fts_err}"
                                    )

                            success_count += 1
                            st.write(f"{file_label} — {chunk_count} segments ingested")
                            ui_logger.info(
                                f"KB document ingested: {file_label} [{ingest_category}]"
                            )

                        except Exception as e:
                            error_count += 1
                            st.error(f"Error ingesting {file_label}: {e}")
                            ui_logger.error(f"KB ingestion error for {file_label}: {e}")

                    progress.progress(1.0, text="Complete!")

                    if error_count > 0:
                        status.update(
                            label=f"Ingestion complete: {success_count} succeeded, {error_count} failed",
                            state=("error" if success_count == 0 else "complete"),
                            expanded=False,
                        )
                    else:
                        status.update(
                            label=f"Successfully ingested {success_count} document(s)!",
                            state="complete",
                            expanded=False,
                        )
                        st.toast(f"{success_count} document(s) ingested!")

    # --- Right column: Text ingestion ---
    with col_text:
        st.markdown("#### Text Content")

        text_title = st.text_input(
            "Title",
            placeholder="e.g. Internal Password Policy 2025",
            key="kb_ingest_text_title",
        )

        text_content = st.text_area(
            "Content",
            height=300,
            placeholder="Paste or type document content here...",
            key="kb_ingest_text_content",
        )

        text_category = st.selectbox(
            "Category",
            available_categories,
            key="kb_ingest_text_cat",
        )

        text_tags = st.text_input(
            "Tags (comma-separated)",
            placeholder="e.g. policy, internal, passwords",
            key="kb_ingest_text_tags",
        )

        if st.button(
            "Add to Knowledge Base",
            type="primary",
            key="kb_ingest_text_btn",
        ):
            if not text_title or not text_content:
                st.warning("Please provide both a title and content.")
            elif len(text_content) < 50:
                st.warning("Text too short — please provide at least 50 characters.")
            else:
                tag_list = (
                    [t.strip() for t in text_tags.split(",") if t.strip()]
                    if text_tags
                    else []
                )

                with handle_errors("adding text content to knowledge base"):
                    with st.spinner("Adding to Knowledge Base..."):
                        content_size = len(text_content.encode("utf-8"))
                        if kb_manager and hasattr(kb_manager, "check_duplicate"):
                            if kb_manager.check_duplicate(text_title, content_size):
                                st.error(f"Duplicate document '{text_title}' with exact same size already exists.")
                                return

                        # Step 1: Ingest into vector store
                        chunk_count = 0
                        if ai_engine and hasattr(ai_engine, "ingest_text_content"):
                            ok, msg = ai_engine.ingest_text_content(
                                text=text_content,
                                source_name=text_title,
                                category=text_category,
                            )
                            if ok:
                                import re as _re

                                m = _re.search(r"(\d+)\s+chunks?", msg)
                                chunk_count = int(m.group(1)) if m else 1
                            else:
                                st.error(f"Ingestion failed: {msg}")
                                return

                        # Step 2: Generate summary
                        summary = ""
                        if (
                            Config.KB_AUTO_SUMMARY
                            and ai_engine
                            and hasattr(ai_engine, "summarize_document")
                        ):
                            try:
                                summary = ai_engine.summarize_document(
                                    text_title, text_content
                                )
                            except Exception as sum_err:
                                ui_logger.warning(
                                    f"Summary generation failed for {text_title}: {sum_err}"
                                )

                        # Step 3: Register in KB Manager
                        if kb_manager and hasattr(kb_manager, "add_document"):
                            doc = kb_manager.add_document(
                                title=text_title,
                                source_path="",
                                file_type="text",
                                file_size=len(text_content.encode("utf-8")),
                                chunk_count=chunk_count,
                                category=text_category,
                                tags=tag_list,
                                summary=summary,
                            )
                            # Index in FTS5
                            kb_manager.add_fts_content(
                                doc.id, text_title, text_content[:50000]
                            )

                    st.toast(f"'{text_title}' added to Knowledge Base!")
                    ui_logger.info(
                        f"KB text content added: {text_title} [{text_category}]"
                    )
                    st.session_state["kb_ingest_text_title"] = ""
                    st.session_state["kb_ingest_text_content"] = ""
                    st.rerun()


# ---------------------------------------------------------------------------
# Sub-tab 4: AI Synthesis
# ---------------------------------------------------------------------------


def _render_synthesis_tab() -> None:
    """Renders the AI Synthesis sub-tab within the Knowledge Base.

    Provides a question interface that synthesizes answers from the
    knowledge base using RAG, displaying AI-generated responses with
    source citations and confidence scoring. Users can also save the
    synthesized answer back into the Knowledge Base as a new entry.

    Returns:
        None
    """
    st.subheader("Ask the Knowledge Base")
    st.caption(
        "Pose a question and let AI synthesize an answer from your ingested documents."
    )

    ai_engine = _get_ai_engine()
    kb_manager = _get_kb_manager()

    if not ai_engine:
        st.warning(
            "AI Engine is not initialized. AI Synthesis requires an active AI connection."
        )
        return

    # Check connection / offline status
    ai_online = True
    if hasattr(ai_engine, "check_connection"):
        try:
            ai_online = ai_engine.check_connection()
        except Exception:
            ai_online = False

    if not ai_online:
        st.warning("OFFLINE STATE: Local AI model is not responding. Ensure Ollama is running.")

    kb_stats = ai_engine.get_knowledge_base_stats() if hasattr(ai_engine, "get_knowledge_base_stats") else {}
    if kb_stats.get("chunk_count", 0) == 0 and kb_stats.get("document_count", 0) == 0:
        st.info("EMPTY KB STATE: The Knowledge Base is currently empty. Ingest documents in the Ingestion Hub before running synthesis.")

    # --- Question input ---
    synth_question = st.text_input(
        "Your Question",
        placeholder="e.g. 'What are our password complexity requirements?' or 'Summarize PCI DSS Section 6'",
        key="kb_synth_question",
    )

    ctrl_c1, ctrl_c2 = st.columns([3, 1])
    with ctrl_c1:
        num_sources = st.slider(
            "Number of sources to consider",
            min_value=1,
            max_value=10,
            value=5,
            key="kb_synth_sources",
        )
    with ctrl_c2:
        st.markdown("")  # Spacer
        synth_clicked = st.button(
            "Synthesize Answer",
            type="primary",
            key="kb_synth_btn",
            use_container_width=True,
        )

    # --- Execute synthesis ---
    if synth_clicked:
        if not synth_question:
            st.warning("Please enter a question.")
            return

        with handle_errors("AI knowledge synthesis"):
            with st.status("Synthesizing answer...", expanded=True) as status:
                st.write("Searching knowledge base for relevant documents...")

                # Generate synthesis using the AI engine's synthesize_answer method
                answer_placeholder = st.empty()
                full_answer = ""
                sources: list[str] = []

                if hasattr(ai_engine, "synthesize_answer"):
                    st.write(f"Retrieving top {num_sources} source(s)...")
                    st.write("Generating synthesized answer...")

                    result = ai_engine.synthesize_answer(
                        synth_question,
                        k=num_sources,
                        stream=True,
                    )

                    if isinstance(result, tuple) and len(result) == 2:
                        stream, sources = result
                    else:
                        stream = result
                        sources = []

                    if stream:
                        malformed_count = 0
                        synth_failed = False
                        synth_err_msg = ""
                        try:
                            for chunk in stream:
                                if isinstance(chunk, str) and chunk.startswith("Error:"):
                                    synth_failed = True
                                    synth_err_msg = chunk
                                    break
                                try:
                                    content = (chunk.get("message") or {}).get(
                                        "content", ""
                                    ) if isinstance(chunk, dict) else (str(chunk) if isinstance(chunk, str) else "")
                                    if content.startswith("Error:"):
                                        synth_failed = True
                                        synth_err_msg = content
                                        break
                                    if content:
                                        full_answer += content
                                        answer_placeholder.markdown(full_answer + "▌")
                                except (
                                    KeyError,
                                    TypeError,
                                    AttributeError,
                                ) as e:
                                    malformed_count += 1
                                    ui_logger.debug(
                                        f"Malformed synthesis chunk: {type(e).__name__}: {e}"
                                    )
                                    continue
                        except Exception as e:
                            ui_logger.error(f"Streaming error during synthesis: {e}")
                            synth_failed = True
                            synth_err_msg = str(e)

                        if malformed_count > 0:
                            ui_logger.warning(
                                f"Synthesis had {malformed_count} malformed chunks"
                            )

                        if synth_failed or not full_answer.strip():
                            answer_placeholder.empty()
                            st.error(f"Synthesis failed: {synth_err_msg or 'Empty response from model'}")
                            status.update(label="Synthesis failed", state="error", expanded=True)
                            return

                        answer_placeholder.markdown(full_answer)

                elif hasattr(ai_engine, "query_knowledge_base"):
                    # Fallback to basic query
                    st.write(
                        "Using basic knowledge base query (synthesize not available)..."
                    )
                    full_answer = ai_engine.query_knowledge_base(synth_question)
                    answer_placeholder.markdown(full_answer)
                else:
                    st.error("No synthesis capability available on the AI Engine.")
                    status.update(
                        label="Synthesis failed", state="error", expanded=False
                    )
                    return

                status.update(
                    label="Synthesis complete!",
                    state="complete",
                    expanded=False,
                )

            # Store results
            st.session_state["kb_synth_answer"] = full_answer
            st.session_state["kb_synth_sources"] = sources

    # --- Display persisted results ---
    stored_answer = st.session_state.get("kb_synth_answer", "")
    stored_sources = st.session_state.get("kb_synth_sources", [])

    if stored_answer:
        st.divider()

        # Answer display
        st.markdown("#### Synthesized Answer")
        st.info(stored_answer)

        # Sources
        if stored_sources:
            with st.expander(
                f"Sources Used ({len(stored_sources)})", expanded=False
            ):
                for idx, src in enumerate(stored_sources):
                    src_title = src.get("title", src.get("source", f"Source {idx + 1}"))
                    src_score = src.get("score", 0.0)
                    st.markdown(
                        f"**{idx + 1}.** {src_title} — Relevance: {_format_score(src_score)}"
                    )
                    st.progress(min(src_score, 1.0))
                    preview = src.get("content", src.get("text", ""))
                    if preview:
                        st.caption(preview[:300] + ("…" if len(preview) > 300 else ""))
                    if idx < len(stored_sources) - 1:
                        st.divider()

        # Save as KB entry
        if st.button("Save Synthesis as KB Entry", key="kb_synth_save"):
            with handle_errors("saving synthesis to knowledge base"):
                synth_title = f"AI Synthesis: {st.session_state.get('kb_synth_question', 'Untitled')[:80]}"
                content_size = len(stored_answer.encode("utf-8"))

                if kb_manager and hasattr(kb_manager, "check_duplicate"):
                    if kb_manager.check_duplicate(synth_title, content_size):
                        st.warning("This synthesis has already been saved.")
                        return

                # Ingest into vector store
                if ai_engine and hasattr(ai_engine, "ingest_text_content"):
                    ai_engine.ingest_text_content(
                        text=stored_answer,
                        source_name=synth_title,
                    )

                # Register in KB Manager
                if kb_manager and hasattr(kb_manager, "add_document"):
                    doc = kb_manager.add_document(
                        title=synth_title,
                        source_path="",
                        file_type="synthesis",
                        file_size=len(stored_answer.encode("utf-8")),
                        chunk_count=1,
                        category="Engagement Notes",
                        tags=["ai-generated", "synthesis"],
                        summary=stored_answer[: Config.KB_SUMMARY_MAX_CHARS],
                    )
                    kb_manager.add_fts_content(doc.id, synth_title, stored_answer)

                st.toast(f"Saved as '{synth_title}'")
                ui_logger.info(f"AI Synthesis saved to KB: {synth_title}")


# ---------------------------------------------------------------------------
# Sub-tab 5: Analytics
# ---------------------------------------------------------------------------


def _render_analytics_tab() -> None:
    """Renders the Analytics sub-tab within the Knowledge Base.

    Displays KB statistics, category distribution charts, ingestion
    timeline charts, category management controls, a graph network of
    compliance mappings, and an overall Knowledge Base health status.

    Returns:
        None
    """
    st.subheader("Knowledge Base Analytics")

    kb_manager = _get_kb_manager()
    if not kb_manager:
        st.warning(
            "Knowledge Base Manager is not initialized. Analytics are unavailable."
        )
        return

    with handle_errors("loading analytics"):
        # --- Top metrics row ---
        stats: dict[str, typing.Any] = {}
        if hasattr(kb_manager, "get_stats"):
            stats = kb_manager.get_stats() or {}

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Total Documents", stats.get("total_documents", 0))
        m2.metric("Total Segments", stats.get("total_chunks", 0))
        m3.metric("Categories", stats.get("categories_used", 0))
        m4.metric("Tags", stats.get("total_tags", stats.get("tags_count", 0)))

        st.divider()

        # --- Charts row ---
        chart_c1, chart_c2 = st.columns(2)

        with chart_c1:
            st.markdown("#### Category Distribution")
            _render_category_chart(kb_manager)

        with chart_c2:
            st.markdown("#### Ingestion Timeline")
            _render_timeline_chart(kb_manager)

        st.divider()

        # --- Category Management ---
        st.markdown("#### Category Management")
        _render_category_management(kb_manager)

        st.divider()

        # --- Graph Network ---
        st.markdown("#### Knowledge Graph Network")
        _render_graph_network()

        st.divider()

        # --- Health Status ---
        st.markdown("#### Knowledge Base Health")
        _render_health_status(kb_manager, stats)


def _render_graph_network() -> None:
    """Renders a Plotly network graph representing compliance relations.

    This visualizes the connections between various compliance frameworks
    (NIST, MITRE, CWE) using an interactive 2D graph layout.

    Returns:
        None
    """
    st.info("Interactive compliance network graph is archived in MVP mode.")


def _render_category_chart(kb_manager) -> None:
    """Renders the category distribution pie chart.

    Args:
        kb_manager: The active KnowledgeBaseManager instance used to fetch
            category distribution data.

    Returns:
        None
    """
    cat_data: list[typing.Any] = []
    if hasattr(kb_manager, "get_category_distribution"):
        cat_data = kb_manager.get_category_distribution() or []

    if not cat_data:
        # Fallback: try to derive from documents
        if hasattr(kb_manager, "list_documents"):
            docs = kb_manager.list_documents() or []
            if docs:
                cat_counts: dict[str, int] = {}
                for d in docs:
                    cat = d.get("category", "Uncategorized")
                    cat_counts[cat] = cat_counts.get(cat, 0) + 1
                cat_data = [{"category": k, "count": v} for k, v in cat_counts.items()]

    if cat_data:
        df_cat = pd.DataFrame(cat_data)
        # Normalize column names
        if "name" in df_cat.columns and "category" not in df_cat.columns:
            df_cat = df_cat.rename(columns={"name": "category"})
        if "doc_count" in df_cat.columns and "count" not in df_cat.columns:
            df_cat = df_cat.rename(columns={"doc_count": "count"})

        if "category" in df_cat.columns and "count" in df_cat.columns:
            fig_pie = px.pie(
                df_cat,
                values="count",
                names="category",
                title="Documents by Category",
                template=_chart_template(),
                color_discrete_sequence=px.colors.qualitative.Set3,
                hole=0.35,
            )
            fig_pie.update_layout(
                margin=dict(t=40, b=20, l=20, r=20),
                height=380,
                showlegend=True,
                legend=dict(
                    orientation="h",
                    yanchor="bottom",
                    y=-0.2,
                    xanchor="center",
                    x=0.5,
                ),
            )
            fig_pie.update_traces(
                textposition="inside",
                textinfo="percent+label",
            )
            st.plotly_chart(fig_pie, use_container_width=True)
        else:
            st.info("Category data format not recognized.")
    else:
        st.info("No category data available yet.")


def _render_timeline_chart(kb_manager) -> None:
    """Renders the ingestion timeline bar chart.

    Args:
        kb_manager: The active KnowledgeBaseManager instance used to fetch
            historical ingestion data.

    Returns:
        None
    """
    timeline_data: list[typing.Any] = []
    if hasattr(kb_manager, "get_ingestion_timeline"):
        timeline_data = kb_manager.get_ingestion_timeline() or []

    if not timeline_data:
        # Fallback: derive from document dates
        if hasattr(kb_manager, "list_documents"):
            docs = kb_manager.list_documents() or []
            if docs:
                date_counts: dict[str, int] = {}
                for d in docs:
                    raw_date = d.get("date_added", d.get("created_at", ""))
                    if raw_date:
                        try:
                            date_key = datetime.fromisoformat(str(raw_date)).strftime(
                                "%Y-%m-%d"
                            )
                        except (ValueError, TypeError):
                            date_key = str(raw_date)[:10]
                        date_counts[date_key] = date_counts.get(date_key, 0) + 1
                if date_counts:
                    timeline_data = [
                        {"date": k, "count": v} for k, v in sorted(date_counts.items())
                    ]

    if timeline_data:
        df_timeline = pd.DataFrame(timeline_data)
        # Normalize column names
        if (
            "ingestion_date" in df_timeline.columns
            and "date" not in df_timeline.columns
        ):
            df_timeline = df_timeline.rename(columns={"ingestion_date": "date"})
        if "doc_count" in df_timeline.columns and "count" not in df_timeline.columns:
            df_timeline = df_timeline.rename(columns={"doc_count": "count"})

        if "date" in df_timeline.columns and "count" in df_timeline.columns:
            df_timeline["date"] = pd.to_datetime(df_timeline["date"], errors="coerce")
            df_timeline = df_timeline.dropna(subset=["date"]).sort_values("date")

            if not df_timeline.empty:
                fig_bar = px.bar(
                    df_timeline,
                    x="date",
                    y="count",
                    title="Documents Ingested Over Time",
                    template=_chart_template(),
                    color_discrete_sequence=["#10b981"],
                )
                fig_bar.update_layout(
                    xaxis_title="Date",
                    yaxis_title="Documents Ingested",
                    margin=dict(t=40, b=20, l=20, r=20),
                    height=380,
                    bargap=0.3,
                )
                st.plotly_chart(fig_bar, use_container_width=True)
            else:
                st.info("No valid timeline data to display.")
        else:
            st.info("Timeline data format not recognized.")
    else:
        st.info("No ingestion timeline data available yet.")


def _render_category_management(kb_manager) -> None:
    """Renders the category management section.

    Lists existing categories with document counts, and provides
    controls for adding new categories with custom names, descriptions,
    and icons.

    Args:
        kb_manager: The active KnowledgeBaseManager instance.

    Returns:
        None
    """
    mgmt_c1, mgmt_c2 = st.columns([2, 1])

    with mgmt_c1:
        st.markdown("**Existing Categories**")
        categories: list[str] = []
        if hasattr(kb_manager, "get_categories"):
            categories = kb_manager.get_categories() or []

        if categories:
            for cat in categories:
                if isinstance(cat, dict):
                    name = cat.get("name", "Unknown")
                    desc = cat.get("description", "")
                    icon = cat.get("icon", "")
                    count = cat.get("doc_count", cat.get("count", 0))
                    prefix = f"{icon} " if icon else ""
                    st.markdown(f"{prefix}**{name}** — {count} document(s)")
                    if desc:
                        st.caption(f"  _{desc}_")
                else:
                    st.markdown(f"**{cat}**")
        else:
            st.caption(
                "No categories defined. Default categories from config will be used on first ingestion."
            )

    with mgmt_c2:
        st.markdown("**Add New Category**")

        new_cat_name = st.text_input("Category Name", key="kb_analytics_new_cat_name")
        new_cat_desc = st.text_input("Description", key="kb_analytics_new_cat_desc")
        new_cat_icon = st.text_input(
            "Badge / Label (Text only, no emojis)",
            value="",
            key="kb_analytics_new_cat_icon",
            max_chars=12,
        )

        if st.button("Add Category", key="kb_analytics_add_cat"):
            if not new_cat_name:
                st.warning("Please provide a category name.")
            elif hasattr(kb_manager, "add_category"):
                with handle_errors("adding category"):
                    kb_manager.add_category(
                        name=new_cat_name,
                        description=new_cat_desc,
                        icon=new_cat_icon,
                    )
                    st.toast(f"Category '{new_cat_name}' created!")
                    ui_logger.info(f"KB category created: {new_cat_name}")
                    st.rerun()
            else:
                st.warning(
                    "Category management is not available on the current backend."
                )


def _render_health_status(kb_manager, stats: dict) -> None:
    """Renders the knowledge base health status indicators.

    Args:
        kb_manager: The active KnowledgeBaseManager instance.
        stats (dict): A dictionary of pre-computed KB statistics.

    Returns:
        None
    """
    health_c1, health_c2, health_c3 = st.columns(3)

    total_docs = stats.get("total_documents", 0)
    total_chunks = stats.get("total_chunks", 0)
    categories_used = stats.get("categories_used", 0)

    with health_c1:
        # Document coverage
        if total_docs >= 20:
            st.success("**Document Coverage:** Excellent")
            st.caption(f"{total_docs} documents provide strong coverage")
        elif total_docs >= 5:
            st.info("**Document Coverage:** Good")
            st.caption(
                f"{total_docs} documents — consider adding more for comprehensive coverage"
            )
        elif total_docs > 0:
            st.warning("**Document Coverage:** Limited")
            st.caption(f"Only {total_docs} document(s) — add more for better results")
        else:
            st.error("**Document Coverage:** Empty")
            st.caption("No documents ingested. Use the Ingestion Hub to get started.")

    with health_c2:
        # Segment density
        if total_docs > 0:
            avg_chunks = total_chunks / total_docs
            if avg_chunks >= 5:
                st.success("**Segment Density:** Healthy")
            elif avg_chunks >= 2:
                st.info("**Segment Density:** Adequate")
            else:
                st.warning("**Segment Density:** Low")
            st.caption(f"Average {avg_chunks:.1f} segments per document")
        else:
            st.info("**Segment Density:** N/A")
            st.caption("Ingest documents to see segment metrics")

    with health_c3:
        # Category utilization
        total_available = len(Config.KB_DEFAULT_CATEGORIES)
        if categories_used >= total_available * 0.5:
            st.success("**Category Utilization:** Well Organized")
        elif categories_used >= 2:
            st.info("**Category Utilization:** Moderate")
        elif categories_used >= 1:
            st.warning("**Category Utilization:** Minimal")
        else:
            st.info("**Category Utilization:** N/A")
        st.caption(f"{categories_used} of {total_available}+ categories in use")
