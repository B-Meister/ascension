"""Provides core utility functions for the ASCENSION system.

This module includes various utility functions utilized throughout the application,
such as timestamp generation and formatting. Crucially, it provides robust HTML and
input sanitization mechanisms to prevent common vulnerabilities including Cross-Site
Scripting (XSS), SQL injection (SQLi), and path traversal. Additionally, it contains
safe wrapper functions for Pandas DataFrame operations to guarantee robust execution
and comprehensive error handling during data manipulation.
"""

import re
from datetime import datetime, timezone
from typing import Any, List, Optional

import pandas as pd

from modules.config import Config

# Lazy logger initialization to avoid circular imports
_logger = None


def _get_logger():
    """Retrieves or initializes the global logger instance lazily.

    This prevents circular import dependencies during module initialization.

    Returns:
        logging.Logger: The configured logger instance for ascension.utils.

    Raises:
        None.
    """
    global _logger
    if _logger is None:
        from modules.logger import get_logger

        _logger = get_logger("ascension.utils")
    return _logger


def get_current_timestamp() -> str:
    """Gets the current UTC timestamp as a formatted string.

    Returns:
        str: The current UTC timestamp in 'YYYY-MM-DD HH:MM:SS' format.

    Raises:
        None.
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_current_date() -> str:
    """Gets the current UTC date as a formatted string.

    Returns:
        str: The current UTC date in 'YYYY-MM-DD' format.

    Raises:
        None.
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def format_timestamp(timestamp: float) -> str:
    """Formats a Unix timestamp into a standard UTC datetime string.

    Args:
        timestamp (float): The Unix timestamp to format.

    Returns:
        str: The formatted datetime string in 'YYYY-MM-DD HH:MM:SS' format,
            or 'Invalid timestamp' if the value is out of range.

    Raises:
        TypeError: If the timestamp is not a number.
    """
    try:
        # Convert from Unix timestamp to UTC datetime and format
        return datetime.fromtimestamp(timestamp, timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    except (OSError, OverflowError, ValueError, TypeError):
        # Out-of-range timestamps (negative on Windows, > 32-bit max, etc.)
        # TypeError handles None or non-numeric input
        return "Invalid timestamp"


def sanitize_html(html_content: str) -> str:
    """Sanitizes HTML content to prevent XSS attacks from LLM-generated output.

    Step 9: Phase 2 - HTML sanitization for security

    This function:
    - Whitelists safe HTML tags for formatting.
    - Strips all script tags and event handlers.
    - Removes dangerous attributes.

    Args:
        html_content (str): Raw HTML content (potentially unsafe).

    Returns:
        str: Sanitized HTML content safe for rendering.

    Raises:
        None: Exceptions are handled gracefully by falling back to regex.
    """
    if not html_content:
        return ""

    try:
        import nh3

        # Pre-clean script tags to remove their content entirely
        html_content = re.sub(
            r"<script[^>]*>.*?</script>",
            "",
            html_content,
            flags=re.DOTALL | re.IGNORECASE,
        )

        # Whitelist of safe HTML tags for report formatting
        allowed_tags = set(Config.HTML_ALLOWED_TAGS)

        # Whitelist of safe attributes (nh3 expects dict of tag -> set of attrs)
        allowed_attributes = {
            tag: set(attrs) for tag, attrs in Config.HTML_ALLOWED_ATTRIBUTES.items()
        }

        # Sanitize using nh3 (Rust-based, ~20x faster than deprecated bleach)
        sanitized = nh3.clean(
            html_content,
            tags=allowed_tags,
            attributes=allowed_attributes,
            strip_comments=True,
        )

        return sanitized

    except ImportError:
        # Fallback: regex-based sanitization if nh3 not available
        _get_logger().critical(
            "nh3 library not installed - using fallback regex sanitization. "
            "This is LESS SECURE and may not protect against all XSS attacks. "
            "Install with: pip install 'nh3>=0.2.0'"
        )

        # Remove script tags and their content
        sanitized = re.sub(
            r"<script[^>]*>.*?</script>",
            "",
            html_content,
            flags=re.DOTALL | re.IGNORECASE,
        )

        # Remove event handler attributes
        sanitized = re.sub(
            r'\s+on\w+\s*=\s*["\'][^"\']*["\']',
            "",
            sanitized,
            flags=re.IGNORECASE,
        )
        sanitized = re.sub(r"\s+on\w+\s*=\s*\S+", "", sanitized)

        # Remove javascript: protocol in links
        sanitized = re.sub(
            r'href\s*=\s*["\']javascript:[^"\']*["\']',
            'href="#"',
            sanitized,
            flags=re.IGNORECASE,
        )

        # Remove style tags that could contain malicious CSS
        sanitized = re.sub(
            r"<style[^>]*>.*?</style>",
            "",
            sanitized,
            flags=re.DOTALL | re.IGNORECASE,
        )

        # Remove iframe tags
        sanitized = re.sub(
            r"<iframe[^>]*>.*?</iframe>",
            "",
            sanitized,
            flags=re.DOTALL | re.IGNORECASE,
        )

        return sanitized


def sanitize_input(text: str, max_length: int = 100) -> str:
    """Sanitizes user input to prevent path traversal, SQL injection, and XSS.

    Args:
        text (str): Input text to sanitize.
        max_length (int, optional): Maximum allowed length. Defaults to 100.

    Returns:
        str: Sanitized text truncated to max_length.

    Raises:
        TypeError: If the input text is not a string.
    """
    if not text:
        return ""

    # Remove null bytes and control characters to prevent memory
    # corruption/string truncation issues
    text = re.sub(r"[\x00-\x1f\x7f-\x9f]", "", text)

    # Remove common path traversal sequences to protect filesystem operations
    text = text.replace("..", "").replace("/", "").replace("\\", "")

    # Remove dangerous SQL characters to prevent injection (though
    # parameterized queries should also be used)
    text = re.sub(r'[;\'"\\`]', "", text)

    # Remove rudimentary HTML/script tags as a fallback XSS protection
    text = re.sub(r"<[^>]*>", "", text)

    # Truncate to max length to prevent Denial of Service (DoS) via huge inputs
    return text[:max_length].strip()


def safe_iloc(
    df: pd.DataFrame, index: int, default: Optional[Any] = None
) -> Optional[pd.Series]:
    """Safely accesses a DataFrame row by integer position with bounds checking.

    Step 10: Phase 2 - Safe DataFrame operations.

    Args:
        df (pd.DataFrame): The DataFrame to access.
        index (int): Integer position (can be negative for reverse indexing).
        default (Optional[Any], optional): Value to return if index is out of
            bounds. Defaults to None.

    Returns:
        Optional[pd.Series]: Series at the specified position, or default value
            if out of bounds or on error.

    Raises:
        None: Indexing exceptions are caught and the default is returned.
    """
    try:
        if df is None or df.empty:
            _get_logger().debug("safe_iloc: DataFrame is None or empty")
            return default

        # Check bounds: support both positive (0 to len-1) and negative (-len to -1) indexing
        # This explicit check prevents pandas from throwing hard-to-catch generic
        # exceptions
        if index < -len(df) or index >= len(df):
            _get_logger().warning(
                f"safe_iloc: Index {index} out of bounds for DataFrame with {len(df)} rows"
            )
            return default

        return df.iloc[index]
    except (IndexError, KeyError, AttributeError) as e:
        _get_logger().error(f"safe_iloc: Error accessing index {index}: {e}")
        return default


def safe_loc(
    df: pd.DataFrame, key: Any, default: Optional[Any] = None
) -> Optional[pd.Series]:
    """Safely accesses a DataFrame row by label with key validation.

    Step 10: Phase 2 - Safe DataFrame operations.

    Args:
        df (pd.DataFrame): The DataFrame to access.
        key (Any): Label key to access.
        default (Optional[Any], optional): Value to return if key doesn't exist.
            Defaults to None.

    Returns:
        Optional[pd.Series]: Series at the specified label, or default value
            if not found or on error.

    Raises:
        None: Indexing exceptions are caught and the default is returned.
    """
    try:
        if df is None or df.empty:
            _get_logger().debug("safe_loc: DataFrame is None or empty")
            return default

        if key not in df.index:
            _get_logger().warning(f"safe_loc: Key '{key}' not found in DataFrame index")
            return default

        return df.loc[key]
    except (KeyError, AttributeError) as e:
        _get_logger().error(f"safe_loc: Error accessing key '{key}': {e}")
        return default


def safe_df_filter(
    df: pd.DataFrame,
    indices: List[int],
    default: Optional[pd.DataFrame] = None,
) -> pd.DataFrame:
    """Safely filters a DataFrame by a list of integer indices with bounds checking.

    Step 10: Phase 2 - Safe DataFrame operations.

    Args:
        df (pd.DataFrame): The DataFrame to filter.
        indices (List[int]): List of integer positions to select.
        default (Optional[pd.DataFrame], optional): Value to return on error.
            Defaults to None.

    Returns:
        pd.DataFrame: Filtered DataFrame with only valid indices, or the default
            value on error.

    Raises:
        None: Indexing exceptions are caught and the default is returned.
    """
    try:
        if df is None or df.empty:
            _get_logger().debug("safe_df_filter: DataFrame is None or empty")
            return default if default is not None else pd.DataFrame()

        # Filter out invalid indices
        valid_indices = [i for i in indices if -len(df) <= i < len(df)]

        if len(valid_indices) < len(indices):
            invalid_count = len(indices) - len(valid_indices)
            _get_logger().warning(
                f"safe_df_filter: Filtered out {invalid_count} invalid indices"
            )

        if not valid_indices:
            _get_logger().warning("safe_df_filter: No valid indices provided")
            return default if default is not None else pd.DataFrame(columns=df.columns)

        return df.iloc[valid_indices]
    except (IndexError, KeyError, AttributeError) as e:
        _get_logger().error(f"safe_df_filter: Error filtering DataFrame: {e}")
        return default if default is not None else pd.DataFrame()
