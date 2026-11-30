"""
Tests for UI Flow and Streamlit integration.

This module verifies that the primary UI tabs (Ops and Director) render
correctly without errors. It uses extensive mocking of the Streamlit
library to simulate the UI rendering process in a headless environment,
allowing us to validate UI layout logic and data bindings without requiring
an actual browser or running Streamlit server.
"""

from unittest.mock import MagicMock, patch

import pandas as pd

from modules.reporting.database import DirectorMetrics
from ui.tabs import director, ops


def test_ops_tab_render(mock_ai_engine, mock_streamlit):
    """Test that the Ops tab renders without error.

    Mocks various Streamlit functions and provides mock session state
    to simulate a user viewing the Ops tab with loaded scan data.
    This ensures that all UI components (buttons, tables, expanders)
    can be initialized and displayed using the provided mock data.

    Setup/Mocking Strategy:
        Uses `mock_ai_engine` and `mock_streamlit` fixtures to inject mock state.
        Extensively patches Streamlit's UI rendering functions (e.g., `st.header`,
        `st.columns`, `st.file_uploader`) to prevent actual headless rendering.
        Provides a synthetic `pandas.DataFrame` in `session_state` to simulate scan data.

    Expected Assertions:
        - Asserts implicitly that calling `ops.render_ops_tab()` does not raise
          any unexpected exceptions (such as `KeyError` or layout errors).
    """
    engine, _, _ = mock_ai_engine

    # Mock streamlit functions used in ops.py to prevent actual UI rendering
    # and to simulate standard Streamlit component behavior.
    with (
        patch("streamlit.header"),
        patch("streamlit.columns"),
        patch("streamlit.subheader"),
        patch("streamlit.file_uploader") as mock_file_uploader,
        patch("streamlit.markdown"),
        patch("streamlit.button"),
        patch("streamlit.multiselect"),
        patch("streamlit.progress"),
        patch("streamlit.empty"),
        patch("streamlit.toast"),
        patch("streamlit.success"),
        patch("streamlit.warning"),
        patch("streamlit.error"),
        patch("streamlit.spinner"),
        patch("streamlit.data_editor"),
        patch("streamlit.plotly_chart"),
        patch("streamlit.toggle"),
        patch("streamlit.status"),
    ):
        # Setup mock file to simulate a user uploading an Nmap XML scan
        mock_file = MagicMock()
        mock_file.size = 1024
        mock_file.name = "test.xml"
        mock_file.getvalue.return_value = b"<nmaprun></nmaprun>"
        mock_file_uploader.return_value = mock_file

        # Dynamic columns mock: st.columns() can take an integer or sequence.
        # This wrapper handles both and returns context managers representing columns.
        def mock_columns_func(spec, **kwargs):
            mock_col = MagicMock()
            mock_col.__enter__ = MagicMock(return_value=mock_col)
            mock_col.__exit__ = MagicMock(return_value=False)
            if isinstance(spec, int):
                # Return the exact number of mocked columns requested
                return [mock_col for _ in range(spec)]
            if isinstance(spec, (list, tuple)):
                return [mock_col for _ in spec]
            return [mock_col]

        with patch("streamlit.columns", side_effect=mock_columns_func):
            # Inject engine into session state if needed, simulating the cache
            with patch("ui.tabs.ops.st.session_state", mock_streamlit):
                mock_streamlit["ai_engine"] = engine
                # Provide a synthetic dataset to populate the DataFrames and charts
                mock_streamlit["scan_data"] = pd.DataFrame(
                    {
                        "Host": ["127.0.0.1"],
                        "Finding": ["Test Finding"],
                        "Severity": ["High"],
                        "Status": ["Tested"],
                        "Details": ["Details"],
                        "Service": ["http"],
                    }
                )

                # Run the UI rendering function (should not raise exceptions)
                ops.render_ops_tab()


def test_director_tab_render(mock_streamlit):
    """Test that the Director tab renders without error.

    Mocks reporting functions and metrics to simulate a populated
    Director dashboard. Ensures that `generate_director_dashboard`
    is called correctly, verifying the integration between the UI
    components and the reporting backend.

    Setup/Mocking Strategy:
        Uses `mock_streamlit` fixture to inject mock state.
        Patches `ui.tabs.director.reporting` to provide mock `DirectorMetrics`
        and prevent real database queries.
        Patches Streamlit layout and charting functions (`st.header`, `st.columns`, etc.)
        to intercept UI calls.
        Injects a mock `program_name` into the `session_state`.

    Expected Assertions:
        - Asserts that `ops.render_director_tab()` (or equivalent) does not raise exceptions.
        - Asserts that `mock_reporting.generate_director_dashboard` is called exactly once.
    """

    # Mock reporting module to prevent database connections and
    # supply predictable metrics for the charts and KPI cards.
    with patch("ui.tabs.director.reporting") as mock_reporting:
        mock_reporting.generate_director_dashboard.return_value = True
        mock_reporting.get_metrics.return_value = DirectorMetrics(
            total_saved=1000.0,
            report_count=10,
            history_df=pd.DataFrame(
                {
                    "id": [1],
                    "cost_saved": [100],
                    "saved_hours": [1],
                    "contract_id": ["Test"],
                    "date": ["2023-01-01"],
                    "severity": ["High"],
                }
            ),
        )

        # Dynamic columns mock that returns the right number of mock columns
        # regardless of how many st.columns() calls the UI makes.
        def mock_columns_func(spec, **kwargs):
            mock_col = MagicMock()
            mock_col.__enter__ = MagicMock(return_value=mock_col)
            mock_col.__exit__ = MagicMock(return_value=False)
            # number_input might be called inside a column
            mock_col.number_input = MagicMock(return_value=100.0)
            if isinstance(spec, int):
                return [mock_col for _ in range(spec)]
            if isinstance(spec, (list, tuple)):
                return [mock_col for _ in spec]
            return [mock_col]

        # Mock the expander context manager (e.g., st.expander("Details"))
        mock_expander = MagicMock()
        mock_expander.__enter__ = MagicMock(return_value=mock_expander)
        mock_expander.__exit__ = MagicMock(return_value=False)

        with (
            patch("streamlit.header"),
            patch("streamlit.columns", side_effect=mock_columns_func),
            patch("streamlit.metric"),
            patch("streamlit.divider"),
            patch("streamlit.markdown"),
            patch("streamlit.subheader"),
            patch("streamlit.plotly_chart"),
            patch("streamlit.info"),
            patch("streamlit.error"),
            patch("streamlit.caption"),
            patch("streamlit.expander", return_value=mock_expander),
            patch("streamlit.fragment", lambda **kwargs: lambda f: f),
        ):
            # Simulate an active session with a selected program
            with patch("ui.tabs.director.st.session_state", mock_streamlit):
                mock_streamlit["program_name"] = "Test Program"

                # Render the tab
                director.render_director_tab()

        # Verify that the core dashboard generation function was triggered
        mock_reporting.generate_director_dashboard.assert_called_once()
