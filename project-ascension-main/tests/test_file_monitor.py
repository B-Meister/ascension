"""Unit tests for the FileMonitorHandler.

This module provides extensive test cases to verify the robust event handling, precise parsing,
and resilient error handling capabilities of the FileMonitorHandler component.
It ensures the system correctly identifies and processes newly added or modified scan files,
integrates seamlessly with backend parsers, handles transient filesystem conditions (like race conditions),
and silently ignores unsupported file formats without raising exceptions.
"""

from unittest.mock import MagicMock, Mock, patch

import pytest

from modules.file_monitor import FileMonitorHandler


class TestFileMonitor:
    """
    Test suite for the FileMonitorHandler.

    What is tested:
        Verifies the functionality related to processing file system events,
        parsing newly added or modified scan files, and interacting with
        the backend parsers and bridge.

    Setup/Mocking:
        Utilizes pytest fixtures to provide initialized handler instances and mock
        file system events for the tests.

    Assertions:
        N/A (Specific assertions are handled in the individual test methods).
    """

    @pytest.fixture
    def handler(self):
        """
        Fixture providing an initialized FileMonitorHandler instance.

        What is tested:
            N/A (Fixture for setup).

        Setup/Mocking:
            Instantiates the FileMonitorHandler.

        Assertions:
            N/A

        Returns:
            FileMonitorHandler: The handler to be tested.
        """
        return FileMonitorHandler()

    @pytest.fixture
    def mock_event(self):
        """
        Fixture providing a mock file system event.

        What is tested:
            N/A (Fixture for setup).

        Setup/Mocking:
            Creates a mock object simulating a file system event with
            directory flag set to False and a dummy source path.

        Assertions:
            N/A

        Returns:
            Mock: A mock event simulating a file modification.
        """
        event = Mock()
        event.is_directory = False
        event.src_path = "/tmp/test_scan.xml"
        return event

    @patch("modules.file_monitor.parsers")
    @patch("modules.file_monitor.bridge")
    def test_parse_nmap_scan_success(self, mock_bridge, mock_parsers, handler):
        """
        Verify the successful parsing and dispatch of an Nmap scan file.

        What is tested:
            Tests the handler's ability to successfully parse a valid Nmap scan
            file and dispatch the parsed events to the backend bridge.

        Setup/Mocking:
            Mocks the backend `parsers` module and `bridge` module. Also mocks
            filesystem functions (`os.path.exists`, `os.path.getsize`) and
            `builtins.open` to simulate a valid file read.

        Assertions:
            - The nmap parser is called exactly once.
            - The parsed events are sent to the bridge as a batch exactly once.

        Args:
            mock_bridge (MagicMock): The mocked backend bridge module.
            mock_parsers (MagicMock): The mocked parsers module.
            handler (FileMonitorHandler): The test handler fixture.
        """
        # Construct a comprehensive mock DataFrame for the result
        df_mock = MagicMock()
        df_mock.empty = False
        df_mock.to_dict.return_value = [
            {"Finding": "Test", "Severity": "High", "Host": "1.1.1.1"}
        ]

        # Mock filtering and iteration operations that the handler performs on the
        # parsed DataFrame
        df_mock.__getitem__.return_value = (
            df_mock  # Simplified for testing bounds checks
        )
        df_mock.iterrows.return_value = []

        # Mock route_and_parse to return the mocked DataFrame
        mock_parsers.route_and_parse.return_value = (df_mock, "Nmap", [], {})

        with patch("builtins.open", new_callable=MagicMock) as mock_open:
            mock_file = MagicMock()
            mock_file.read.return_value = "nmap scan result"
            mock_open.return_value.__enter__.return_value = mock_file

            # Patch filesystem checks to pretend the file is ready to read
            with (
                patch("os.path.exists", return_value=True),
                patch("os.path.getsize", return_value=100),
            ):
                # We trigger the internal parse method directly to test logic
                handler._parse_scan_file("/tmp/scan.xml")

        # Verify parsers.route_and_parse was called
        mock_parsers.route_and_parse.assert_called_once()
        # Verify batch events added
        mock_bridge.add_events_batch.assert_called_once()

    def test_ignore_non_scan_files(self, handler):
        """
        Verify that unsupported file types are silently ignored.

        What is tested:
            Tests that the handler silently ignores files with unsupported extensions
            (e.g., .png) during the file parsing process.

        Setup/Mocking:
            Mocks the logger to ensure no error messages are logged.

        Assertions:
            - The file parsing process exits early and no error logs are generated.

        Args:
            handler (FileMonitorHandler): The test handler fixture.
        """
        with patch("modules.file_monitor.logger") as mock_logger:
            handler._parse_scan_file("/tmp/image.png")
            # Should return early, no logging of parse errors
            mock_logger.error.assert_not_called()

    def test_handle_file_not_found(self, handler):
        """
        Verify handling of race conditions where a file disappears.

        What is tested:
            Tests the handler's robustness against race conditions where a file
            is deleted or moved before it can be processed.

        Setup/Mocking:
            Mocks `os.path.getsize` to raise a `FileNotFoundError` and mocks the logger
            to capture the logged debug messages.

        Assertions:
            - A debug log is generated indicating the file disappeared before parsing.

        Args:
            handler (FileMonitorHandler): The test handler fixture.
        """
        with patch(
            "os.path.getsize",
            side_effect=FileNotFoundError("[Errno 2] No such file or directory"),
        ):
            with patch("modules.file_monitor.logger") as mock_logger:
                handler._parse_scan_file("/tmp/ghost_file.xml")
                assert mock_logger.debug.call_count >= 1
                args, _ = mock_logger.debug.call_args
                assert "File disappeared before parsing" in args[0]
                # Note: Exact message match might depend on exception str, verifying
                # call exists is enough
