"""
File Monitor Module.

Implements a real-time directory watcher using `watchfiles` to detect new vulnerability
scan reports dropped into a target directory. Supports all tool types handled by
`parsers.route_and_parse()` (25+ tools). Automatically parses files on creation,
batches the findings, and pushes them to the live event bridge for UI consumption.

Architectural Summary:
This module functions as the real-time data ingestion layer of the system. Operating
within its own daemon thread, it isolates file I/O monitoring from the main application
loop. Parsed data is safely relayed to the core UI via a thread-safe event bridge,
ensuring responsive frontend updates without blocking execution.
"""

import os
import threading
import time
import typing

from modules import bridge, parsers
from modules.config import Config
from modules.logger import get_monitor_logger

# Module logger
logger = get_monitor_logger()

# Supported file extensions for scan parsing (matches parsers.route_and_parse)
_SUPPORTED_EXTENSIONS = (".xml", ".json", ".jsonl", ".txt", ".log", ".pot", ".csv")

# Global storage for parsed scan data (accessible by main app)
# Encapsulated to ensure thread safety
_parsed_scans: list[dict[str, typing.Any]] = []
_parsed_scans_lock = threading.Lock()

# Process-level monitor singleton state
_active_monitor_thread: typing.Optional[threading.Thread] = None
_active_stop_event: typing.Optional[threading.Event] = None
_monitor_lock = threading.Lock()


def is_monitor_running() -> bool:
    """Check if the process-level file monitor thread is alive."""
    with _monitor_lock:
        return (
            _active_monitor_thread is not None
            and _active_monitor_thread.is_alive()
            and _active_stop_event is not None
            and not _active_stop_event.is_set()
        )


def stop_monitor() -> None:
    """Stop the process-level file monitor cleanly."""
    global _active_monitor_thread, _active_stop_event
    with _monitor_lock:
        if _active_stop_event is not None and not _active_stop_event.is_set():
            _active_stop_event.set()
            logger.info("File monitor stop event signaled.")
        _active_stop_event = None
        _active_monitor_thread = None

# Use Config for system limits (MAX_PARSED_SCANS)


class FileMonitorHandler:
    """
    Handles file system events, updates the live feed, and auto-parses scan files.

    Receives ``(change_type, path)`` tuples from the watchfiles watcher thread
    and dispatches them to the appropriate handler method.
    """

    # watchfiles change type constants
    _CHANGE_ADDED = 1
    _CHANGE_MODIFIED = 2
    _CHANGE_DELETED = 3

    def dispatch(self, change_type: int, path: str) -> None:
        """Route a watchfiles change event to the correct handler.

        Acts as a central event router. It filters out directory events
        and maps file-level operations to their respective handler methods
        (`on_created`, `on_modified`, `on_deleted`).

        Args:
            change_type (int): The type of file change (1 for added, 2 for modified, 3 for deleted).
            path (str): The absolute file path that was changed.
        """
        if os.path.isdir(path):
            return
        if change_type == self._CHANGE_ADDED:
            self.on_created(path)
        elif change_type == self._CHANGE_MODIFIED:
            self.on_modified(path)
        elif change_type == self._CHANGE_DELETED:
            self.on_deleted(path)

    def on_created(self, file_path: str) -> None:
        """
        Executes the on_created operation.

        Logs the event and triggers automatic parsing of supported scan files.

        Args:
            file_path (str): The path to the created file.
        """
        self._log_event("File Created", file_path)
        # Auto-parse scan files
        self._parse_scan_file(file_path)

    def on_modified(self, file_path: str) -> None:
        """
        Executes the on_modified operation.

        Logs the file modification event.

        Args:
            file_path (str): The path to the modified file.
        """
        self._log_event("File Modified", file_path)

    def on_deleted(self, file_path: str) -> None:
        """
        Executes the on_deleted operation.

        Logs the file deletion event.

        Args:
            file_path (str): The path to the deleted file.
        """
        self._log_event("File Deleted", file_path)

    def _parse_scan_file(self, file_path: str):
        """
        Detects file type and parses scan data using the appropriate parser.
        Pushes parsed findings to the live feed.

        This method includes safety checks (e.g., file size limits, stabilization delays)
        before reading. It dynamically identifies the tool type from file contents
        and routes it to the specific parser. Extracted findings are then batched
        and injected into the global live feed stream.

        Args:
            file_path (str): The absolute path to the newly created scan file.
        """
        try:
            # The 'file created' event fires when the file handle is opened,
            # meaning the OS might still be writing data. We pause briefly to allow
            # external tools (like Nmap) to finish writing their outputs to disk.
            time.sleep(Config.FILE_MONITOR_STABILIZATION_DELAY)

            # Only process supported file extensions
            fname_lower = file_path.lower()
            if not fname_lower.endswith(_SUPPORTED_EXTENSIONS):
                return

            # Check file size to prevent memory exhaustion
            file_size = os.path.getsize(file_path)
            max_size = getattr(
                Config, "MAX_SCAN_FILE_SIZE", 50 * 1024 * 1024
            )  # Default 50MB
            if file_size > max_size:
                logger.warning(
                    f"Skipping oversized file ({file_size / (1024 * 1024):.1f}MB): {file_path}"
                )
                return

            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()

            # Use the centralized routing engine to detect tool type and parse
            filename = os.path.basename(file_path)
            df, scan_type, parse_warnings, _ = parsers.route_and_parse(
                filename, content
            )
            for warn in parse_warnings:
                logger.warning(f"Parse warning for {filename}: {warn}")

            if df is not None and not df.empty:
                # Store parsed data globally with automatic cleanup
                add_parsed_scan(
                    {
                        "file": os.path.basename(file_path),
                        "type": scan_type,
                        "data": df.to_dict(orient="records"),
                        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    }
                )

                # Log each finding to the live feed
                findings_count = len(df)
                high_crit_count = len(df[df["Severity"].isin(["High", "Critical"])])

                # Step 7: Phase 2 - Batch event logging to reduce I/O from N+1 to 1
                batch_events = []

                # Log summary event
                batch_events.append(
                    {
                        "event_type": f"SCAN PARSED: {scan_type}",
                        "detail": f"{findings_count} findings ({high_crit_count} High/Critical)",
                        "status": ("ALERT" if high_crit_count > 0 else "DETECTED"),
                        "source": "Auto-Parser",
                    }
                )

                # Log individual critical/high findings
                for _, row in (
                    df[df["Severity"].isin(["Critical", "High"])].head(5).iterrows()
                ):
                    status = "BYPASSED" if row["Severity"] == "Critical" else "ALERT"
                    batch_events.append(
                        {
                            "event_type": f"{row['Severity'].upper()}: {row['Finding'][:50]}",
                            "detail": f"Host: {row['Host']}",
                            "status": status,
                            "source": "Auto-Parser",
                        }
                    )

                # Atomic batch write optimization. Instead of holding the file lock
                # N+1 times, we submit all generated events in a single array payload
                # to the bridge, drastically reducing I/O contention.
                bridge.add_events_batch(batch_events)

                logger.info(f"Parsed {scan_type} scan: {findings_count} findings")

        except FileNotFoundError as e:
            logger.debug(f"File disappeared before parsing: {file_path} ({e})")
        except (OSError, IOError) as e:
            if getattr(e, "winerror", None) == 3 or getattr(e, "errno", None) == 2:
                logger.debug(f"File disappeared before parsing: {file_path} ({e})")
            else:
                logger.error(f"File access error for {file_path}: {e}")
        except Exception as e:
            logger.error(f"Unexpected parse error for {file_path}: {e}")

    def _log_event(self, event_type: str, file_path: str):
        """
        Writes the event to the live feed JSON using centralized bridge function.

        Args:
            event_type (str): The type of file operation (e.g., 'File Created').
            file_path (str): The path to the file.
        """
        # Ignore changes to the feed itself to prevent infinite loops
        if "live_feed.json" in file_path:
            return

        event_name = f"{event_type}: {os.path.basename(file_path)}"
        logger.debug(event_name)

        # Use bridge.add_event for thread-safe, atomic writes to live_feed.json
        bridge.add_event(
            event_type=event_name,
            detail="",
            status="DETECTED",
            source="File Monitor",
        )


def add_parsed_scan(scan_data: dict):
    """Thread-safe addition of a parsed scan.

    Appends the fully parsed dictionary to a globally accessible buffer `_parsed_scans`.
    Uses a threading lock to prevent race conditions when the watcher thread
    pushes data while the main UI thread pulls it. Limits the buffer size to
    `MAX_PARSED_SCANS` to prevent unbounded memory growth.

    Args:
        scan_data (dict): The dictionary containing parsed scan data and metadata.
    """
    with _parsed_scans_lock:
        _parsed_scans.append(scan_data)
        # Trim oldest entries if over limit to prevent memory growth
        if len(_parsed_scans) > Config.MAX_PARSED_SCANS:
            # Keep only the last N entries
            _parsed_scans[:] = _parsed_scans[-Config.MAX_PARSED_SCANS :]


def get_parsed_scans() -> list:
    """Returns the list of parsed scans and clears the buffer.

    Returns:
        list: A copy of the parsed scans buffer.
    """
    with _parsed_scans_lock:
        scans = list(_parsed_scans)  # Create a copy
        _parsed_scans.clear()
        return scans


def start_monitor(path_to_watch: typing.Optional[str] = None) -> threading.Event:
    """
    Starts the watchfiles-based file monitor in a background thread.

    Args:
        path_to_watch (str, optional): The directory path to monitor. Defaults to Config.MONITORED_DIR.

    Returns:
        threading.Event: An event that can be set to stop the monitor thread.

    Raises:
        ImportError: If watchfiles is not installed.
    """
    try:
        import watchfiles
    except ImportError:
        raise ImportError(
            "watchfiles is not installed. Install with: pip install watchfiles"
        )

    # Evaluate at runtime to avoid baking in import-time config values
    if path_to_watch is None:
        path_to_watch = Config.MONITORED_DIR

    import os
    # Safeguard against empty string paths
    if not path_to_watch or str(path_to_watch).strip() == "":
        from modules.config import _DATA_DIR
        path_to_watch = os.path.join(_DATA_DIR, "monitored")

    # Ensure the monitored directory exists
    if path_to_watch and not os.path.exists(path_to_watch):
        os.makedirs(path_to_watch, exist_ok=True)

    # Ensure the live feed file exists (or at least the directory)
    Config.ensure_dirs()

    global _active_monitor_thread, _active_stop_event
    with _monitor_lock:
        if (
            _active_monitor_thread is not None
            and _active_monitor_thread.is_alive()
            and _active_stop_event is not None
            and not _active_stop_event.is_set()
        ):
            logger.info("File monitor already running at process level. Reusing existing monitor.")
            return _active_stop_event

        stop_event = threading.Event()
        handler = FileMonitorHandler()

        def _watch_loop():
            """Blocking watcher loop that runs in a daemon thread."""
            try:
                for changes in watchfiles.watch(
                    path_to_watch,
                    recursive=False,
                    stop_event=stop_event,
                ):
                    for change_type, path in changes:
                        try:
                            handler.dispatch(change_type, path)
                        except Exception as exc:
                            logger.error(f"Error handling change {path}: {exc}")
            except Exception as exc:
                if not stop_event.is_set():
                    logger.error(f"Watcher loop error: {exc}")

        watcher_thread = threading.Thread(target=_watch_loop, daemon=True)
        watcher_thread.start()
        _active_monitor_thread = watcher_thread
        _active_stop_event = stop_event
        logger.info(f"WATCHFILES ACTIVE: Monitoring {path_to_watch}")

        # Return stop_event so caller can signal shutdown
        return stop_event


if __name__ == "__main__":
    stop = start_monitor()
    try:
        # Keep running until interrupted
        while not stop.is_set():
            stop.wait(1)
    except KeyboardInterrupt:
        stop.set()
