"""
Provide a bridge mechanism for ASCENSION live event feeds.

This module acts as a passive data store for live event feeds, handling
the reading and writing of event logs to a local JSON file. It also
provides a dual-dispatch mechanism to send events to an external CLIO client.
"""

import json
import os
import re
import threading
import time
from typing import Any, Dict, List, Optional

from modules.config import Config
from modules.logger import get_bridge_logger

# Module logger
logger = get_bridge_logger()

# Thread lock for file operations
_lock = threading.Lock()


def _sanitize_event_field(value: str, max_length: int, field_name: str) -> str:
    """Sanitize event field to prevent injection attacks.

    Args:
        value (str): The raw field value.
        max_length (int): Maximum allowed length.
        field_name (str): Name of the field (for logging).

    Returns:
        str: Sanitized string.
    """
    if not isinstance(value, str):
        value = str(value)

    # Remove null bytes and control characters
    value = re.sub(r"[\x00-\x1f\x7f-\x9f]", "", value)

    # Strip HTML/XML tags to prevent cross-site scripting (XSS) or similar
    # script injections
    value = re.sub(r"<[^>]*>", "", value)

    # Truncate to max length to prevent buffer overflow or excessive memory
    # usage in the UI
    if len(value) > max_length:
        logger.warning(
            f"Event field '{field_name}' truncated from {len(value)} to {max_length} chars"
        )
        value = value[:max_length]

    return value.strip()


def _create_sanitized_entry(
    event_type: str, detail: str, status: str, source: str
) -> Dict[str, Any]:
    """Create a sanitized event entry helper.

    Args:
        event_type (str): Type of event.
        detail (str): Event details.
        status (str): Event status.
        source (str): Event source identifier.

    Returns:
        Dict[str, Any]: A dictionary containing the sanitized event entry.
    """
    # Sanitize all input fields using live Config values
    sanitized_event_type = _sanitize_event_field(
        event_type, Config.BRIDGE_MAX_EVENT_TYPE_LEN, "event_type"
    )
    sanitized_detail = _sanitize_event_field(
        detail, Config.BRIDGE_MAX_DETAIL_LEN, "detail"
    )
    sanitized_status = _sanitize_event_field(
        status, Config.BRIDGE_MAX_STATUS_LEN, "status"
    )
    sanitized_source = _sanitize_event_field(
        source, Config.BRIDGE_MAX_SOURCE_LEN, "source"
    )

    # Validate status against allowed values (ensuring operational lifecycle statuses are valid)
    allowed_statuses = set(Config.BRIDGE_ALLOWED_STATUSES) | {"EXPLOITED", "TESTED"}
    if sanitized_status.upper() not in allowed_statuses:
        logger.warning(f"Invalid status '{sanitized_status}', defaulting to 'DETECTED'")
        sanitized_status = "DETECTED"
    else:
        sanitized_status = sanitized_status.upper()

    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": sanitized_event_type,
        "detail": sanitized_detail,
        "status": sanitized_status,
        "source": sanitized_source,
    }


# Lazy import of CLIO client to avoid circular dependencies
_clio_client = None
_clio_init_failed = False


def _get_clio_client() -> Any:
    """Initialize the CLIO client lazily.

    Returns:
        CLIOClient or None: The initialized CLIO client instance, or None if disabled or initialization failed.
    """
    global _clio_client, _clio_init_failed
    if _clio_client is None and not _clio_init_failed and Config.CLIO_ENABLED:
        try:
            # Lazy import to avoid import-time failures if clio_client has issues
            from modules.clio_client import get_clio_client

            _clio_client = get_clio_client()
            logger.info("CLIO client initialized for bridge")
        except Exception as e:
            logger.warning(f"Failed to initialize CLIO client: {e}", exc_info=True)
            _clio_init_failed = True  # Mark as failed to avoid repeated attempts
    return _clio_client


def read_live_feed() -> List[Dict[str, Any]]:
    """Read the current state of the live feed.

    Called by main.py to read the current state of the live feed.
    Uses robust error handling to avoid crashes during file lock contention.

    Returns:
        List[Dict[str, Any]]: A list of event entries from the live feed.
    """
    if not os.path.exists(Config.LIVE_FEED_PATH):
        return []

    try:
        with open(Config.LIVE_FEED_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, FileNotFoundError):
        # Gracefully handle empty or non-existent files during startup or log rotation
        return []
    except Exception as e:
        logger.error(f"Error reading live feed: {e}", exc_info=True)
        return []


def write_live_feed(logs: List[Dict[str, Any]]) -> None:
    """Write the live feed to disk with atomic write pattern.

    Args:
        logs (List[Dict[str, Any]]): The list of event entries to write to the live feed.

    Returns:
        None
    """
    # Directory creation is handled at startup by Config.ensure_dirs()

    temp_file = Config.LIVE_FEED_PATH + ".tmp"
    try:
        # Atomic Write Pattern: Write to a temporary file first, then atomically replace the
        # actual target file. This ensures that readers (e.g., Streamlit UI) never read a
        # partially written JSON file, preventing crashes due to incomplete data
        # parsing.
        with open(temp_file, "w", encoding="utf-8") as f:
            json.dump(logs, f)
        os.replace(temp_file, Config.LIVE_FEED_PATH)
    except Exception as e:
        logger.error(f"Bridge write error: {e}", exc_info=True)


def add_event(
    event_type: str,
    detail: str,
    status: str = "DETECTED",
    source: str = "CLIO",
) -> Dict[str, Any]:
    """Add a single event to the live feed and optionally to CLIO.

    Thread-safe operation with dual dispatch.
    All input fields are sanitized to prevent injection attacks.

    Args:
        event_type (str): Type of event.
        detail (str): Event details.
        status (str, optional): Event status (DETECTED, ALERT, BYPASSED, BLOCKED, PENDING). Defaults to "DETECTED".
        source (str, optional): Event source identifier. Defaults to "CLIO".

    Returns:
        Dict[str, Any]: The created event entry (sanitized).
    """
    entry = _create_sanitized_entry(event_type, detail, status, source)

    # Always write to local feed (primary)
    # Uses a thread lock to ensure sequential writing and avoid race conditions
    # when multiple components (e.g., file monitors, user inputs) submit
    # events concurrently.
    with _lock:
        logs = read_live_feed()
        logs.insert(0, entry)
        logs = logs[: Config.LIVE_FEED_MAX_ENTRIES]
        write_live_feed(logs)

    # Dispatch to CLIO if enabled (secondary, non-blocking)
    if Config.CLIO_ENABLED:
        try:
            clio = _get_clio_client()
            if clio:
                # Send to CLIO asynchronously (buffered)
                clio.send_event(entry, immediate=False)
        except Exception as e:
            # CLIO failure should not break local logging
            logger.debug(f"CLIO dispatch failed: {e}", exc_info=True)

    return entry


def add_events_batch(events: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    """Add multiple events to the live feed in a single batch operation.

    Significantly reduces I/O operations compared to calling add_event() repeatedly.
    Step 7: Phase 2 - Batch event logging optimization.

    Args:
        events (List[Dict[str, str]]): List of event dictionaries, each containing:
            - event_type (str): Type of event.
            - detail (str): Event details.
            - status (str, optional): Event status (DETECTED, ALERT, BYPASSED, BLOCKED, PENDING).
            - source (str, optional): Event source identifier.

    Returns:
        List[Dict[str, Any]]: List of created event entries (sanitized).
    """
    if not events:
        return []

    sanitized_entries = []
    # Removed unused Config.BRIDGE_ALLOWED_STATUSES evaluation

    # Sanitize all events first
    for event in events:
        # Extract fields with defaults
        event_type = event.get("event_type", "")
        detail = event.get("detail", "")
        status = event.get("status", "DETECTED")
        source = event.get("source", "CLIO")

        entry = _create_sanitized_entry(event_type, detail, status, source)
        sanitized_entries.append(entry)

    # Single atomic write operation for ALL events (major I/O reduction)
    with _lock:
        logs = read_live_feed()

        # Prepend all new events at once using list concatenation
        # New events are at the start of the list (newest first)
        # sanitized_entries is already in chronological order (oldest first) from the input list
        # We want the newest events at the top of the log list.
        # So we reverse sanitized_entries to get newest first, then prepend.

        # Optimization: Use list slicing/concatenation instead of repeated insert(0)
        # This is O(k + n) instead of O(k * n) where k is batch size and n is
        # current log size
        new_entries = list(reversed(sanitized_entries))
        logs = new_entries + logs

        logs = logs[: Config.LIVE_FEED_MAX_ENTRIES]
        write_live_feed(logs)

    # Dispatch to CLIO if enabled (batch send)
    if Config.CLIO_ENABLED and sanitized_entries:
        try:
            clio = _get_clio_client()
            if clio:
                # Send all events to CLIO as a batch
                for entry in sanitized_entries:
                    clio.send_event(entry, immediate=False)
        except Exception as e:
            # CLIO failure should not break local logging
            logger.debug(f"CLIO batch dispatch failed: {e}", exc_info=True)

    return sanitized_entries


def get_clio_stats() -> Optional[Dict[str, Any]]:
    """Get CLIO client statistics if available.

    Returns:
        Optional[Dict[str, Any]]: Dictionary with CLIO stats or None if not enabled.
    """
    if not Config.CLIO_ENABLED:
        return None

    try:
        clio = _get_clio_client()
        if clio:
            return clio.get_stats()
    except Exception as e:
        logger.error(f"Failed to get CLIO stats: {e}", exc_info=True)

    return None


if __name__ == "__main__":
    logger.info("Bridge module is a passive data store for live event feeds.")
    logger.info(
        "Run modules/file_monitor.py to generate events from scan file monitoring."
    )
