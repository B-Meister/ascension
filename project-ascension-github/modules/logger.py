"""
ASCENSION Centralized Logging Module.

This module provides a highly consistent and thread-safe logging mechanism across the
entire Ascension platform architecture. It features console output with ANSI color-coded
severity levels for easy readability during development, and optionally supports
safe rotating file logs for robust production auditing and debugging. It exposes
module-specific logger retrieval functions to maintain organized namespaces.
"""

import logging
import os
import sys
import threading
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from typing import Optional

# Thread lock for logger initialization
_logger_lock = threading.Lock()

# ANSI color codes for console output


class LogColors:
    """ANSI color codes for terminal output."""

    RESET = "\033[0m"
    DEBUG = "\033[36m"  # Cyan
    INFO = "\033[32m"  # Green
    WARNING = "\033[33m"  # Yellow
    ERROR = "\033[31m"  # Red
    CRITICAL = "\033[35m"  # Magenta
    TIMESTAMP = "\033[90m"  # Gray


class ColoredFormatter(logging.Formatter):
    """Custom formatter with color support for console output."""

    COLORS = {
        logging.DEBUG: LogColors.DEBUG,
        logging.INFO: LogColors.INFO,
        logging.WARNING: LogColors.WARNING,
        logging.ERROR: LogColors.ERROR,
        logging.CRITICAL: LogColors.CRITICAL,
    }

    def format(self, record: logging.LogRecord) -> str:
        """
        Formats a log record into a colored string based on its severity level.

        Args:
            record (logging.LogRecord): The log record containing the message,
                severity level, and other metadata to be formatted.

        Returns:
            str: The formatted log string with ANSI color codes applied.
        """
        # Add color based on log level using the pre-defined mapping
        color = self.COLORS.get(record.levelno, LogColors.RESET)

        # Format timestamp securely in UTC to avoid timezone ambiguities
        timestamp = datetime.fromtimestamp(record.created, timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        # Build colored message combining the timestamp, log level, module name,
        # and message
        formatted = (
            f"{LogColors.TIMESTAMP}[{timestamp}]{LogColors.RESET} "
            f"{color}[{record.levelname:8}]{LogColors.RESET} "
            f"{color}{record.name}{LogColors.RESET}: "
            f"{record.getMessage()}"
        )

        # Append formatted exception stack traces if they are included in the record
        if record.exc_info:
            formatted += f"\n{self.formatException(record.exc_info)}"

        return formatted


class PlainFormatter(logging.Formatter):
    """Plain formatter for file output (no colors)."""

    def format(self, record: logging.LogRecord) -> str:
        """
        Formats a log record into a plain text string suitable for file storage.

        Args:
            record (logging.LogRecord): The log record containing the message,
                severity level, and other metadata to be formatted.

        Returns:
            str: The plain text formatted log string without ANSI color codes.
        """
        timestamp = datetime.fromtimestamp(record.created, timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        formatted = (
            f"[{timestamp}] [{record.levelname:8}] {record.name}: {record.getMessage()}"
        )

        if record.exc_info:
            formatted += f"\n{self.formatException(record.exc_info)}"

        return formatted


class SafeRotatingFileHandler(RotatingFileHandler):
    """A RotatingFileHandler that silently ignores PermissionError during rotation.
    This prevents crashes on Windows when multiple processes attempt to write or
    rotate the log file simultaneously.
    """

    def doRollover(self) -> None:
        """Performs log rotation, ignoring PermissionErrors on Windows.

        This overrides the default behavior to prevent the application from
        crashing if another process holds a lock on the log file during rotation.
        """
        try:
            super().doRollover()
        except PermissionError:
            pass


def get_logger(
    name: str, level: int = logging.INFO, log_file: Optional[str] = None
) -> logging.Logger:
    """
    Get a configured logger instance.

    Sets up a logger with a console handler (colored) and optionally a file handler
    (plain text). Prevents duplicate handlers by ensuring thread-safety during setup.

    Args:
        name (str): Logger name (typically module name).
        level (int, optional): Logging level. Defaults to logging.INFO.
        log_file (Optional[str], optional): Path to the log file. If None,
            defaults to an 'ascension.log' file in the project's 'logs' directory.

    Returns:
        logging.Logger: The configured logger instance.
    """
    logger = logging.getLogger(name)

    logger.setLevel(level)
    logger.propagate = False  # Prevent messages from being passed to ancestor loggers

    # Ensure thread safety when adding handlers
    with _logger_lock:
        # Only add handlers if they haven't been added yet for this logger
        if not logger.handlers:
            # Console Handler
            console_handler = logging.StreamHandler(sys.stdout)
            # Set level for the handler
            console_handler.setLevel(level)
            console_handler.setFormatter(ColoredFormatter())
            logger.addHandler(console_handler)

            # File Handler
            if log_file:
                log_path = log_file
                # Ensure parent directory exists
                log_dir = os.path.dirname(log_path)
                if log_dir and not os.path.exists(log_dir):
                    os.makedirs(log_dir, exist_ok=True)
            else:
                # Determine log directory relative to the script's parent directory
                script_dir = os.path.dirname(os.path.abspath(__file__))
                project_root = os.path.dirname(
                    script_dir
                )  # Go up one level from the script's directory
                log_dir = os.path.join(project_root, "logs")

                if not os.path.exists(log_dir):
                    os.makedirs(log_dir, exist_ok=True)
                log_path = os.path.join(log_dir, "ascension.log")

            file_handler = SafeRotatingFileHandler(
                log_path,
                maxBytes=10 * 1024 * 1024,
                backupCount=5,
                encoding="utf-8",
            )
            # Set level for the handler
            file_handler.setLevel(level)
            file_handler.setFormatter(PlainFormatter())
            logger.addHandler(file_handler)

    return logger


# Module-level loggers for common use
def get_ai_logger() -> logging.Logger:
    """
    Get logger for AI engine module.

    Returns:
        logging.Logger: A logger specifically for AI operations with DEBUG level.
    """
    return get_logger("ascension.ai", logging.DEBUG)


def get_db_logger() -> logging.Logger:
    """
    Get logger for database operations.

    Returns:
        logging.Logger: A logger specifically for DB operations with INFO level.
    """
    return get_logger("ascension.db", logging.INFO)


def get_parser_logger() -> logging.Logger:
    """
    Get logger for parser operations.

    Returns:
        logging.Logger: A logger specifically for parser operations with INFO level.
    """
    return get_logger("ascension.parser", logging.INFO)


def get_bridge_logger() -> logging.Logger:
    """
    Get logger for bridge/CLIO operations.

    Returns:
        logging.Logger: A logger specifically for bridge operations with INFO level.
    """
    return get_logger("ascension.bridge", logging.INFO)


def get_monitor_logger() -> logging.Logger:
    """
    Get logger for file monitor operations.

    Returns:
        logging.Logger: A logger specifically for file monitor operations with INFO level.
    """
    return get_logger("ascension.monitor", logging.INFO)


def get_session_logger() -> logging.Logger:
    """
    Get logger for session management.

    Returns:
        logging.Logger: A logger specifically for session operations with INFO level.
    """
    return get_logger("ascension.session", logging.INFO)


def get_compliance_logger() -> logging.Logger:
    """
    Get logger for compliance engine.

    Returns:
        logging.Logger: A logger specifically for compliance operations with INFO level.
    """
    return get_logger("ascension.compliance", logging.INFO)


def get_ui_logger() -> logging.Logger:
    """
    Get logger for UI/Streamlit operations.

    Returns:
        logging.Logger: A logger specifically for UI operations with INFO level.
    """
    return get_logger("ascension.ui", logging.INFO)


def get_exploit_logger() -> logging.Logger:
    """
    Get logger for exploit runner operations.

    Returns:
        logging.Logger: A logger specifically for exploit operations with INFO level.
    """
    return get_logger("ascension.exploit", logging.INFO)


# Convenience function for quick logging
_default_logger: Optional[logging.Logger] = None


def log(message: str, level: str = "info") -> None:
    """
    Quick logging function for simple use cases without instantiating a logger manually.

    Args:
        message (str): Message to log.
        level (str, optional): Log level ('debug', 'info', 'warning', 'warn', 'error', 'critical'). Defaults to "info".
    """
    global _default_logger
    if _default_logger is None:
        _default_logger = get_logger("ascension")

    level_map = {
        "debug": _default_logger.debug,
        "info": _default_logger.info,
        "warning": _default_logger.warning,
        "warn": _default_logger.warning,
        "error": _default_logger.error,
        "critical": _default_logger.critical,
    }

    log_func = level_map.get(level.lower(), _default_logger.info)
    log_func(message)
