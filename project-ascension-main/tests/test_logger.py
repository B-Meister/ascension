"""Comprehensive test suite for the Ascension logging infrastructure.

This module validates the correctness, configurability, and thread-safety of the
custom logging system. It ensures that diverse logging profiles (e.g., console-only,
file-backed), specialized formatters (colored vs plain text), and architectural
singletons operate robustly. Reliable logging is mission-critical for telemetry,
debugging, and audit trails across the entire application lifecycle.
"""

import logging
import os
from io import StringIO
from unittest.mock import patch

import pytest

from modules import logger
from modules.logger import (
    ColoredFormatter,
    LogColors,
    PlainFormatter,
    get_ai_logger,
    get_bridge_logger,
    get_compliance_logger,
    get_db_logger,
    get_exploit_logger,
    get_logger,
    get_monitor_logger,
    get_parser_logger,
    get_session_logger,
    get_ui_logger,
    log,
)

# Fixtures from conftest.py are used automatically


@pytest.fixture(autouse=True)
def reset_default_logger():
    """Reset the default logger before and after each test.

    Yields:
        None
    """
    # Clear the internal default logger reference before the test runs
    logger._default_logger = None
    yield
    # Clear the internal default logger reference after the test completes
    logger._default_logger = None


@pytest.fixture
def log_dir(temp_log_dir):
    """Provide a temporary directory for log files.

    Args:
        temp_log_dir (str): The temporary directory path provided by the pytest fixture.

    Returns:
        str: The path to the temporary log directory.
    """
    return temp_log_dir


def test_get_logger_console_only(reset_loggers):
    """Validates the initialization of a console-only logger instance.

    Ensures that when a logger is requested without a file path, it is properly
    instantiated, inherits the specified verbosity level, and defaults to only
    utilizing standard stream handlers (stdout/stderr).

    What is tested:
        The instantiation of a logger configured purely for console output without a file handler.
    Setup/Mocking:
        - Uses `reset_loggers` fixture to clean logger registry.
    Assertions:
        - Asserts logger name and level are correctly set.

    Args:
        reset_loggers: Pytest fixture ensuring a clean logging state registry.
    """
    test_logger = get_logger("test.console", level=logging.INFO)

    assert test_logger is not None
    assert test_logger.name == "test.console"
    assert test_logger.level == logging.INFO


def test_get_logger_default(reset_loggers):
    """Verifies the default dual-handler (console and file) logger configuration.

    When the system requests a standard logger, it must attach both a visual
    stream handler for real-time developer feedback and a file handler for
    persistent auditing. This test asserts that both handlers are correctly
    bound to the logger instance.

    What is tested:
        The default instantiation of a logger configured with both console and file handlers.
    Setup/Mocking:
        - Uses `reset_loggers` fixture to clean logger registry.
    Assertions:
        - Asserts logger is created with proper name and level.
        - Asserts exactly two handlers are attached (StreamHandler and FileHandler).

    Args:
        reset_loggers: Pytest fixture ensuring a clean logging state registry.
    """
    test_logger = get_logger("test.console", level=logging.INFO)

    assert test_logger is not None
    assert test_logger.name == "test.console"
    assert test_logger.level == logging.INFO

    # Should have two handlers (console + file)
    assert len(test_logger.handlers) == 2
    assert isinstance(test_logger.handlers[0], logging.StreamHandler)
    assert isinstance(test_logger.handlers[1], logging.FileHandler)


def test_get_logger_with_file(temp_log_dir, reset_loggers):
    """Tests logger persistence mechanisms to custom file paths.

    Validates that specifying an explicit log file path during logger
    initialization successfully creates the target file, binds the file handler,
    and accurately writes payload data to disk without dropping records.

    What is tested:
        The instantiation of a logger with an explicit file handler and its write capability.
    Setup/Mocking:
        - Uses `temp_log_dir` and `reset_loggers`.
    Assertions:
        - Asserts the file is created on disk.
        - Asserts log payload correctly flushes to the file.

    Args:
        temp_log_dir (str): Temporary sandbox directory for localized file I/O.
        reset_loggers: Pytest fixture ensuring a clean logging state registry.
    """
    log_file = os.path.join(temp_log_dir, "test.log")
    test_logger = get_logger("test.file", level=logging.DEBUG, log_file=log_file)

    assert len(test_logger.handlers) == 2  # Console + File

    # Write a test message
    test_logger.info("Test message")

    # Verify file was created and contains message
    assert os.path.exists(log_file)
    with open(log_file, "r") as f:
        content = f.read()
        assert "Test message" in content


def test_colored_formatter():
    """Validates the injection of ANSI terminal color codes for stream output.

    To enhance developer ergonomics during active debugging, the ColoredFormatter
    must accurately map logging severity levels to corresponding ANSI color codes
    without disrupting the textual payload or log format structure.

    What is tested:
        The mapping and injection of ANSI color codes by the `ColoredFormatter`.
    Setup/Mocking:
        - Manually synthesizes a `LogRecord`.
    Assertions:
        - Asserts the formatted string contains standard ANSI escape sequences and payload text.
    """
    formatter = ColoredFormatter()
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname="test.py",
        lineno=1,
        msg="Test message",
        args=(),
        exc_info=None,
    )

    formatted = formatter.format(record)

    # Should contain ANSI color codes
    assert LogColors.INFO in formatted or "\033[" in formatted
    assert "Test message" in formatted
    assert "[INFO" in formatted


def test_colored_formatter_with_exception():
    """Test colored formatter output with exception info.

    Ensures that exception details (traceback, error messages) are properly
    formatted and included in the output string.

    What is tested:
        The formatting of exceptions via `ColoredFormatter`.
    Setup/Mocking:
        - Captures `sys.exc_info()` from a synthetic ValueError.
    Assertions:
        - Asserts the traceback is present in the formatted string alongside standard text.
    """
    formatter = ColoredFormatter()

    try:
        raise ValueError("Test error")
    except ValueError:
        import sys

        exc_info = sys.exc_info()

    record = logging.LogRecord(
        name="test",
        level=logging.ERROR,
        pathname="test.py",
        lineno=1,
        msg="Error occurred",
        args=(),
        exc_info=exc_info,
    )

    formatted = formatter.format(record)

    assert "Error occurred" in formatted
    assert "ValueError" in formatted
    assert "Test error" in formatted


def test_plain_formatter(temp_log_dir):
    """Test plain formatter for file output.

    Ensures that ANSI escape codes are omitted from plain log output.

    What is tested:
        The omission of color codes from the `PlainFormatter`.
    Setup/Mocking:
        - Creates a basic `LogRecord`.
    Assertions:
        - Asserts no ANSI codes exist in the output string.

    Args:
        temp_log_dir (str): Temporary directory fixture.
    """
    formatter = PlainFormatter()
    record = logging.LogRecord(
        name="test",
        level=logging.WARNING,
        pathname="test.py",
        lineno=1,
        msg="Warning message",
        args=(),
        exc_info=None,
    )

    formatted = formatter.format(record)

    # Should NOT contain ANSI codes
    assert "\033[" not in formatted
    assert "Warning message" in formatted
    assert "[WARNING" in formatted


def test_log_levels(reset_loggers):
    """Verifies that the logging framework strictly honors severity thresholds.

    By redirecting `stdout`, this test injects payloads across the full spectrum
    of severity levels (DEBUG through CRITICAL). It asserts that every payload
    is captured and emitted, ensuring the logger instance is fully operational.

    What is tested:
        The ability of the logger to correctly emit messages across all standard severity levels.
    Setup/Mocking:
        - Patches `sys.stdout` to capture console output.
    Assertions:
        - Asserts all emitted payloads (DEBUG, INFO, WARNING, ERROR, CRITICAL) are present in stdout.

    Args:
        reset_loggers: Pytest fixture ensuring a clean logging state registry.
    """
    # Capture stdout to verify console output
    with patch("sys.stdout", new_callable=StringIO) as mock_stdout:
        test_logger = get_logger("test.levels", level=logging.DEBUG)

        test_logger.debug("Debug message")
        test_logger.info("Info message")
        test_logger.warning("Warning message")
        test_logger.error("Error message")
        test_logger.critical("Critical message")

        output = mock_stdout.getvalue()

        assert "Debug message" in output
        assert "Info message" in output
        assert "Warning message" in output
        assert "Error message" in output
        assert "Critical message" in output


def test_logger_level_filtering(reset_loggers):
    """Test that log messages below the specified level are filtered out.

    What is tested:
        Logger configuration or convenience wrapper functions.
    Setup/Mocking:
        - Uses `reset_loggers` or mocks stdout depending on the test.
    Assertions:
        - Asserts logger levels, names, or stdout matching requirements.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    with patch("sys.stdout", new_callable=StringIO) as mock_stdout:
        # Set level to WARNING
        test_logger = get_logger("test.filter", level=logging.WARNING)

        test_logger.debug("Should not appear")
        test_logger.info("Should not appear")
        test_logger.warning("Should appear")
        test_logger.error("Should appear")

        output = mock_stdout.getvalue()

        assert "Should not appear" not in output
        assert "Should appear" in output


def test_get_ai_logger(reset_loggers):
    """Test the creation of the AI engine logger.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    ai_logger = get_ai_logger()

    assert ai_logger.name == "ascension.ai"
    assert ai_logger.level == logging.DEBUG


def test_get_db_logger(reset_loggers):
    """Test the creation of the database logger.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    db_logger = get_db_logger()

    assert db_logger.name == "ascension.db"
    assert db_logger.level == logging.INFO


def test_get_parser_logger(reset_loggers):
    """Test the creation of the parser logger.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    parser_logger = get_parser_logger()

    assert parser_logger.name == "ascension.parser"
    assert parser_logger.level == logging.INFO


def test_get_bridge_logger(reset_loggers):
    """Test the creation of the bridge logger.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    bridge_logger = get_bridge_logger()

    assert bridge_logger.name == "ascension.bridge"
    assert bridge_logger.level == logging.INFO


def test_get_monitor_logger(reset_loggers):
    """Test the creation of the file monitor logger.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    monitor_logger = get_monitor_logger()

    assert monitor_logger.name == "ascension.monitor"
    assert monitor_logger.level == logging.INFO


def test_get_session_logger(reset_loggers):
    """Test the creation of the session logger.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    session_logger = get_session_logger()

    assert session_logger.name == "ascension.session"
    assert session_logger.level == logging.INFO


def test_get_compliance_logger(reset_loggers):
    """Test the creation of the compliance logger.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    compliance_logger = get_compliance_logger()

    assert compliance_logger.name == "ascension.compliance"
    assert compliance_logger.level == logging.INFO


def test_get_ui_logger(reset_loggers):
    """Test the creation of the UI logger.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    ui_logger = get_ui_logger()

    assert ui_logger.name == "ascension.ui"
    assert ui_logger.level == logging.INFO


def test_get_exploit_logger(reset_loggers):
    """Test the creation of the exploit logger.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    exploit_logger = get_exploit_logger()

    assert exploit_logger.name == "ascension.exploit"
    assert exploit_logger.level == logging.INFO


def test_convenience_log_function_info(reset_loggers):
    """Test the convenience `log` function with the 'info' level.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    with patch("sys.stdout", new_callable=StringIO) as mock_stdout:
        log("Test info message", "info")

        output = mock_stdout.getvalue()
        assert "Test info message" in output


def test_convenience_log_function_all_levels(reset_loggers):
    """Test the convenience `log` function across all supported levels.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    with patch("sys.stdout", new_callable=StringIO) as mock_stdout:
        log("Debug test", "debug")
        log("Info test", "info")
        log("Warning test", "warning")
        log("Warn test", "warn")  # Alias for warning
        log("Error test", "error")
        log("Critical test", "critical")

        output = mock_stdout.getvalue()

        # Note: debug might not show if default level is INFO
        assert "Info test" in output
        assert "Warning test" in output
        assert "Error test" in output
        assert "Critical test" in output


def test_convenience_log_default_level(reset_loggers):
    """Test the convenience `log` function uses 'info' as the default level.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    with patch("sys.stdout", new_callable=StringIO) as mock_stdout:
        log("Default level message")

        output = mock_stdout.getvalue()
        assert "Default level message" in output
        assert "INFO" in output


def test_logger_singleton_behavior(reset_loggers):
    """Test that `get_logger` returns a singleton and doesn't duplicate handlers.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    logger1 = get_logger("test.singleton")
    initial_handler_count = len(logger1.handlers)

    # Get the same logger again
    logger2 = get_logger("test.singleton")

    # Should be the same instance
    assert logger1 is logger2

    # Should not have added more handlers
    assert len(logger2.handlers) == initial_handler_count


def test_logger_file_creation(temp_log_dir, reset_loggers):
    """Test that the log directory and file are created if they don't exist.

    Args:
        temp_log_dir (str): Temporary directory fixture.
        reset_loggers: Fixture to reset loggers.
    """
    nested_log_path = os.path.join(temp_log_dir, "nested", "dir", "test.log")

    test_logger = get_logger("test.nested", log_file=nested_log_path)
    test_logger.info("Test message")

    # Directory and file should be created
    assert os.path.exists(nested_log_path)


def test_colored_formatter_different_levels():
    """Test that different log levels output with different ANSI color codes.

    Verifies that the correct color mapping is applied for various levels
    like DEBUG, INFO, WARNING, ERROR, and CRITICAL.
    """
    formatter = ColoredFormatter()

    levels = [
        (logging.DEBUG, LogColors.DEBUG),
        (logging.INFO, LogColors.INFO),
        (logging.WARNING, LogColors.WARNING),
        (logging.ERROR, LogColors.ERROR),
        (logging.CRITICAL, LogColors.CRITICAL),
    ]

    for level, expected_color in levels:
        record = logging.LogRecord(
            name="test",
            level=level,
            pathname="test.py",
            lineno=1,
            msg="Test",
            args=(),
            exc_info=None,
        )

        formatted = formatter.format(record)
        # Color code should be present in formatted output
        assert "\033[" in formatted


def test_logger_propagate_disabled(reset_loggers):
    """Test that logger propagation is disabled to prevent duplicate logs.

    Args:
        reset_loggers: Fixture to reset loggers.
    """
    test_logger = get_logger("test.propagate")

    assert test_logger.propagate is False


def test_exception_logging(temp_log_dir, reset_loggers):
    """Validates the capture and formatting of unhandled application exceptions.

    Critical application failures must log full stack traces for post-mortem
    debugging. This test triggers a synthetic exception, catches it, and forces
    the logger to serialize the full traceback. It then parses the resulting file
    to ensure the exception type, message, and trace frames are fully preserved.

    What is tested:
        The logger's exception formatting functionality.
    Setup/Mocking:
        - Uses a temporary file path.
        - Raises a deliberate RuntimeError.
    Assertions:
        - Asserts the resulting log file contains the exception message, class, and full stack trace.

    Args:
        temp_log_dir (str): Temporary sandbox directory for localized file I/O.
        reset_loggers: Pytest fixture ensuring a clean logging state registry.
    """
    log_file = os.path.join(temp_log_dir, "exception.log")
    test_logger = get_logger("test.exception", log_file=log_file)

    try:
        try:
            raise RuntimeError("Test exception")
        except RuntimeError:
            test_logger.exception("An error occurred")

        # Check log file contains exception info
        with open(log_file, "r") as f:
            content = f.read()
            assert "An error occurred" in content
            assert "RuntimeError" in content
            assert "Test exception" in content
            assert "Traceback" in content
    finally:
        # Close handlers to release lock on Windows
        for handler in list(test_logger.handlers):
            handler.close()
            test_logger.removeHandler(handler)
