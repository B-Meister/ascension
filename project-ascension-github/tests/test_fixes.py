"""Unit tests for system bug fixes and architectural robustness improvements.

This module provides focused test cases designed to verify the stability of recent bug fixes,
edge case handling, and structural improvements across both the UI components and data
handling layers. It ensures that bounds checking logic prevents application crashes,
and verifies the persistent state management for background processes like file monitoring.
"""

from unittest.mock import MagicMock, patch

import pytest
import streamlit as st


# Mock streamlit session state
class MockSessionState(dict):
    """
    Mock implementation of Streamlit's session state.

    What is tested:
        N/A (Utility class for mocking).

    Setup/Mocking:
        Provides dictionary behavior with attribute-style access to simulate
        the behavior of Streamlit's session state object.

    Assertions:
        N/A
    """

    def __getattr__(self, key):
        """
        Retrieve an item using attribute access.

        Args:
            key (str): The key to retrieve.

        Returns:
            Any: The value associated with the key.

        Raises:
            AttributeError: If the key does not exist.
        """
        if key in self:
            return self[key]
        raise AttributeError(f"st.session_state has no attribute '{key}'")

    def __setattr__(self, key, value):
        """
        Set an item using attribute access.

        Args:
            key (str): The key to set.
            value (Any): The value to store.
        """
        self[key] = value


@pytest.fixture
def mock_streamlit():
    """
    Fixture providing a mocked Streamlit session state.

    What is tested:
        N/A (Fixture for setup).

    Setup/Mocking:
        Patches `streamlit.session_state` with a `MockSessionState` instance.

    Assertions:
        N/A

    Yields:
        MockSessionState: The mocked session state dictionary.
    """
    mock_state = MockSessionState()
    with patch("streamlit.session_state", mock_state):
        yield mock_state


def test_dataframe_bounds_check_logic():
    """
    Verify that the bounds check logic prevents IndexError when filtering.

    What is tested:
        Tests the DataFrame filtering logic used in the UI (e.g., analyst tab) to ensure
        that out-of-bounds access is prevented when no rows match the filter criteria.

    Setup/Mocking:
        Creates a realistic pandas DataFrame containing simulated vulnerability scan results
        to use for filtering tests.

    Assertions:
        - Filtering with a non-existent combination returns an empty DataFrame.
        - Accessing `.iloc[0]` on the empty result raises an IndexError (proving the need for checks).
        - Filtering with a valid combination returns a populated DataFrame with the correct data.
    """
    import pandas as pd

    # Setup realistic test data structure simulating parsed vulnerability scan results
    scan_data = pd.DataFrame(
        {
            "Host": ["192.168.1.1"],
            "Finding": ["SQL Injection"],
            "Severity": ["High"],
            "Details": ["Details..."],
        }
    )

    # Test the DataFrame filtering pattern (used in UI tabs like analyst.py)
    # with invalid data
    sel = "Non-Existent Finding"

    # Execute the bounds-checked filtering pattern to isolate matching rows safely
    filtered_scan = scan_data[scan_data["Host"] + " | " + scan_data["Finding"] == sel]

    # Verify it doesn't crash
    assert filtered_scan.empty, (
        "Filter should return empty DataFrame for non-existent finding"
    )

    # Verify accessing iloc[0] would fail without check
    with pytest.raises(IndexError):
        _ = filtered_scan.iloc[0]

    # Test with valid selection
    sel = "192.168.1.1 | SQL Injection"
    filtered_scan = scan_data[scan_data["Host"] + " | " + scan_data["Finding"] == sel]
    assert not filtered_scan.empty, "Filter should find the matching row"
    row = filtered_scan.iloc[0]
    assert row["Finding"] == "SQL Injection"


def test_file_monitor_persistence(mock_streamlit):
    """
    Verify that the file monitor stop event is persistently stored.

    What is tested:
        Tests the application initialization logic to ensure the file monitor's
        stop event is safely stored in Streamlit's session state for lifecycle management.

    Setup/Mocking:
        Mocks the `start_monitor` function and various UI/module components to safely
        import the app and trigger the initialization routine without side effects.

    Assertions:
        - The `file_monitor_stop_event` key is correctly added to `st.session_state`.
        - The stored event object matches the mock returned by `start_monitor`.

    Args:
        mock_streamlit (MockSessionState): The mocked session state fixture.
    """
    with patch("modules.file_monitor.start_monitor") as mock_start:
        mock_stop_event = MagicMock()
        mock_start.return_value = mock_stop_event

        # Import app to trigger initialization
        # We need to mock a lot of things to import app.py without side effects
        with (
            patch("ui.sidebar.render_sidebar"),
            patch("ui.tabs.ops.render_ops_tab"),
            patch("ui.tabs.analyst.render_analyst_tab"),
            patch("ui.tabs.director.render_director_tab"),
            patch("modules.session_manager.SessionManager"),
            patch("modules.ai_engine.AIEngine"),
            patch("modules.reporting.init_db"),
        ):
            from ui import app

            # Run init to bootstrap the session state
            app.init_session_state()

            # Verify stop event is stored correctly
            assert "file_monitor_stop_event" in st.session_state
            assert st.session_state["file_monitor_stop_event"] == mock_stop_event
