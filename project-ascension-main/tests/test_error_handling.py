"""Robust Error Handling and Context Management Test Suite.

This module provides focused unit tests that verify the structural integrity and
correctness of the global error handling context manager. It ensures that exceptions
are properly intercepted, classified, and elegantly presented to the user via the
Streamlit UI, maintaining application stability during unexpected fault conditions.
"""

from unittest.mock import MagicMock, patch

from modules.error_handling import UserFacingError, handle_errors


def test_handle_errors_context_manager():
    """Test the `handle_errors` context manager for various execution paths.

    What is tested:
        This test checks three scenarios:
        1. Successful execution (no errors raised or shown).
        2. UserFacingError (displays a friendly, specific error message).
        3. Generic Exception (displays a generic message and logs the stack trace).

    Setup/Mocking:
        The `streamlit.error` and `modules.error_handling.logger` are patched to
        intercept and verify calls rather than rendering to a real UI or log file.

    Assertions:
        - On success, `mock_error` is not called.
        - On UserFacingError, `mock_error` is called with the specific message.
        - On a generic Exception, `mock_error` is called with a generic message and
          the logger records the exception stack trace.
    """

    # Scenario 1: Validate the 'happy path' where no exceptions occur.
    # The error display function should remain strictly uncalled.
    with patch("streamlit.error") as mock_error:
        with handle_errors("test operation"):
            pass
        mock_error.assert_not_called()

    # Scenario 2: Validate expected, user-facing domain errors.
    # The application should trap these and emit a sanitized, friendly warning.
    with patch("streamlit.error") as mock_error:
        with handle_errors("test operation"):
            raise UserFacingError("User error occurred")
        mock_error.assert_called_with("Error test operation: User error occurred")

    # Scenario 3: Validate unexpected technical faults.
    # The application should emit a generic warning while logging the detailed
    # stack trace.
    with (
        patch("streamlit.error") as mock_error,
        patch("modules.error_handling.logger") as mock_logger,
    ):
        with handle_errors("test operation"):
            raise ValueError("System error")

        # Should show generic message
        assert "Unexpected error while test operation" in mock_error.call_args[0][0]
        # Should log the actual error
        mock_logger.exception.assert_called()


def test_handle_errors_with_technical_details():
    """Test `handle_errors` when configured to show technical details.

    What is tested:
        This test ensures that when `show_technical` is True, unexpected errors
        trigger a Streamlit expander containing the technical stack trace or
        error details displayed as a code block.

    Setup/Mocking:
        `streamlit.error`, `streamlit.expander`, and `streamlit.code` are patched.
        A mock is provided for the expander's context manager to capture its usage.

    Assertions:
        - `mock_expander` is called to create the UI container.
        - `mock_code` is called inside the context to render the technical detail block.
    """

    with (
        patch("streamlit.error"),
        patch("streamlit.expander") as mock_expander,
        patch("streamlit.code") as mock_code,
    ):
        mock_exp = MagicMock()
        mock_expander.return_value.__enter__.return_value = mock_exp

        with handle_errors("test operation", show_technical=True):
            raise ValueError("Technical detail")

        # Validation: Verify that the technical traceback is safely contained
        # within an interactive expander widget rather than cluttering the UI.
        mock_expander.assert_called()
        # st.code is called inside the context
        mock_code.assert_called()
