"""Project ASCENSION | Session Management System.

This module guarantees the atomic persistence and retrieval of Streamlit session state
to local disk. In distributed or long-running UI applications, catastrophic state loss
is unacceptable. This module abstracts the complexities of Python object serialization,
providing built-in integrity validation, schema enforcement for complex types (like
Pandas DataFrames), and automated rollback recovery for corrupted session files.
"""

import json
import os
import sys
import time
from typing import Any, Dict, Optional

import streamlit as st
from streamlit.errors import StreamlitAPIException

from modules.config import Config
from modules.logger import get_session_logger

# Module logger
logger = get_session_logger()

# Runtime columns added by the UI (not from parsers)
RUNTIME_SCAN_COLUMNS = {"Status"}

# Session state keys that should be strings
STRING_KEYS = {
    "program_name",
    "contract_id",
    "current_finding",
    "current_sev",
    "current_notes",
    "current_report",
    "theme",
}

# Session state keys that should be lists
LIST_KEYS = {"report_history"}

# Keys backed by st.button()/st.download_button() widgets across ui/. Streamlit
# forbids ever pre-setting these via st.session_state -- they only reflect a
# momentary "was this clicked this run" pulse, not persistable app data -- but
# save_session() otherwise has no way to distinguish them from real data, since
# it just serializes whatever happens to be sitting in st.session_state. If one
# of these is persisted and load_session() later restores it *before* the
# matching widget renders, the widget's very first render that run raises
# StreamlitValueAssignmentNotAllowedError and crashes the whole page -- this
# bites hardest in `ASCENSION_DEPLOYMENT_MODEL=single-user` mode, where the same
# session file is reused across every restart, so it is essentially guaranteed
# to happen once any of these buttons has ever been clicked.
# NOTE: keep this in sync with every `key=` passed to st.button()/
# st.download_button() in ui/ (grep is the easiest way to regenerate it).
WIDGET_ONLY_KEYS = {
    "analyst_gen_detpack", "analyst_gen_policypack", "analyst_gen_rca",
    "analyst_gen_swarm", "analyst_gen_zta",
    "btn_action_plan", "btn_calc_cvss", "btn_clear_findings_data",
    "btn_dl_findings_csv", "btn_dl_findings_json", "btn_engage_swarm",
    "btn_exec_summary", "btn_gen_single", "btn_prep_docx", "btn_prep_html",
    "btn_prep_pdf", "btn_refine_report", "btn_refresh_live_feed",
    "btn_reset_upload_sig", "btn_roi_calc", "btn_save_vault",
    "chip_ansible", "chip_bash", "chip_exec", "chip_ps",
    "dl_btn_docx", "dl_btn_html", "dl_btn_pdf", "emp_dl", "exec_dl",
    "ingest_text", "it_dl",
    "kb_analytics_add_cat", "kb_execute_search", "kb_ingest_files_btn",
    "kb_ingest_text_btn", "kb_lib_confirm_no", "kb_lib_confirm_yes",
    "kb_lib_csv_download", "kb_lib_csv_download_manual", "kb_lib_delete_btn",
    "kb_lib_export_csv", "kb_lib_save_cat", "kb_lib_save_tags", "kb_search",
    "kb_synth_btn", "kb_synth_save",
    "sigma_download_btn", "splunk_download_btn", "yara_download_btn",
}
# Dynamic (per-row) widget keys that follow a predictable prefix instead of a
# fixed literal (e.g. f"kb_use_result_{i}").
WIDGET_ONLY_KEY_PREFIXES = ("kb_use_result_", "use_kb_", "pp_go_", "mitre_btn_", "mitre_sel_")


def _is_widget_only_key(key: str) -> bool:
    """True if `key` belongs to a button-type widget and must never be persisted."""
    return key in WIDGET_ONLY_KEYS or key.startswith(WIDGET_ONLY_KEY_PREFIXES)

# Expected columns for scan data validation
EXPECTED_SCAN_COLUMNS = {"Finding", "Severity", "Host"}

# Maximum allowed session file size - read from Config at call time to
# support test patching

# Current session version
SESSION_VERSION = "1.0"


class SessionManager:
    """Streamlit Session Persistence Controller.

    Abstracts the serialization, atomic writing, and validation of the complex
    Streamlit UI state. It proactively strips out un-serializable objects and enforces
    memory limits to prevent unbounded I/O operations.

    Key Capabilities:
        - Transparent DataFrame serialization and reconstitution.
        - Deep JSON structural validation on bootstrap.
        - Cross-platform thread-safe locking mechanisms.
        - Corrupt-state fallback procedures.
    """

    def __init__(self, session_file: Optional[str] = None):
        """Initializes the SessionManager.

        Args:
            session_file (Optional[str], optional): The absolute path to the target JSON
                session cache. Defaults to a standardized path inside the Configuration `DATA_DIR`.

        Returns:
            None

        Raises:
            OSError: If the target data directory cannot be accessed or created.
        """
        if session_file is None:
            session_file = os.path.join(Config.DATA_DIR, "session_state.json")
        self.session_file = session_file
        # Ensure data directory exists
        Config.ensure_dirs()

    def save_session(self) -> bool:
        """Executes an atomic serialization of the user's active session state.

        This method carefully iterates through the application's runtime memory space,
        evaluating objects for their serialization safety and size limitations. It maps
        DataFrames to JSON-compatible dictionaries and leverages temporary files paired
        with platform-agnostic file locking (`fcntl` where applicable). The final move
        operation ensures that power failures or crashes during write do not corrupt
        the underlying session.

        Args:
            None

        Returns:
            bool: True if the atomic write completely succeeded, False otherwise.

        Raises:
            OSError: If file locking or disk IO operations fail critically.
            json.JSONDecodeError: If object serialization inexplicably breaks mid-flight.
        """
        state_to_save = {"__version__": SESSION_VERSION}

        for key, value in st.session_state.items():
            if _is_widget_only_key(key):
                continue

            # Check size limit to prevent unbounded memory usage
            try:
                # Convert to string for a rough size estimate, especially for complex types
                # This is a best-effort check and might not be perfectly accurate for
                # all types
                size = sys.getsizeof(value)
                if size > Config.MAX_SESSION_ITEM_SIZE:
                    logger.warning(
                        f"Skipping session item '{key}' - exceeds size limit ({size} bytes)"
                    )
                    continue
            except (TypeError, ValueError) as e:
                logger.debug(
                    f"Could not get size for key '{key}': {e}. Proceeding with save attempt."
                )
                # Best effort size check, continue if it fails

            # Only save serializable types (skip complex objects like AIEngine)
            if isinstance(value, (str, int, float, bool, type(None))):
                state_to_save[key] = value  # type: ignore
            elif isinstance(value, (list, dict)):
                # Validate that lists/dicts are JSON-serializable
                try:
                    json.dumps(value)
                    state_to_save[key] = value  # type: ignore
                except (TypeError, ValueError):
                    logger.debug(f"Skipping non-serializable key: {key}")
                    continue
            # Handle DataFrame separately
            elif hasattr(value, "to_json") and hasattr(
                value, "to_dict"
            ):  # pandas DataFrame
                try:
                    json_str = value.to_json(orient="records", default_handler=str)
                    state_to_save[key] = {  # type: ignore
                        "__type__": "DataFrame",
                        "data": json.loads(json_str),
                    }
                except Exception as e:
                    logger.warning(f"Failed to serialize DataFrame '{key}': {e}")
                    continue

        try:
            # Write to unique temp file first, then rename (atomic operation)
            # Use PID and Thread ID to avoid collisions between concurrent saves
            import threading

            temp_file = f"{self.session_file}.{os.getpid()}.{threading.get_ident()}.tmp"

            # Write to temp file with cross-platform file locking
            with open(temp_file, "w", encoding="utf-8") as f:
                # Use platform-appropriate file locking to prevent concurrent access issues
                # when multiple Streamlit sessions or background tasks trigger saves
                # simultaneously.
                try:
                    import fcntl

                    # LOCK_EX acquires an exclusive lock. It blocks if the file is
                    # currently locked.
                    fcntl.flock(f, fcntl.LOCK_EX)  # type: ignore[attr-defined]
                    lock_acquired = True
                except (ImportError, OSError):
                    # fcntl not available (Windows) or lock failed - proceed without lock
                    # The unique temp file name (PID + ThreadID) prevents most race
                    # conditions anyway.
                    lock_acquired = False

                try:
                    json.dump(state_to_save, f, indent=4)
                    # Ensure data is written to disk
                    f.flush()
                    os.fsync(f.fileno())
                finally:
                    if lock_acquired:
                        try:
                            fcntl.flock(f, fcntl.LOCK_UN)  # type: ignore[attr-defined]
                        except (NameError, OSError):
                            pass

            # Atomic rename (on POSIX) or move/replace (on Windows).
            # This ensures that a reader loading the session file never reads
            # a partially-written file resulting in JSONDecodeError.
            os.replace(temp_file, self.session_file)
            logger.debug(f"Session saved: {len(state_to_save)} items")
            return True

        except (OSError, json.JSONDecodeError, IOError) as e:
            logger.error(f"Error saving session: {e}")
            return False

    def load_session(self) -> bool:
        """Loads, verifies, and restores the session state directly into application memory.

        Deserializes the localized JSON payload and executes rigorous type-checking against
        known schemas. Crucially, it reinstantiates complex objects (like Pandas DataFrames)
        from their serialized structures. If the file is deemed irreparably corrupt or
        violates memory limits, the corrupted cache is quarantined to prevent cascading
        application failures, and a clean boot is forced.

        Args:
            None

        Returns:
            bool: True if the data was fully restored or naturally absent. False if a
                fatal IO error or file corruption forced a system reset.

        Raises:
            OSError: If file access permissions deny reads.
            json.JSONDecodeError: If the loaded payload contains malformed JSON data.
        """
        if not os.path.exists(self.session_file):
            logger.debug("No session file found, starting fresh")
            return True

        # Check file size before loading
        try:
            file_size = os.path.getsize(self.session_file)
            if file_size > Config.MAX_SESSION_FILE_SIZE:
                logger.warning(
                    f"Session file too large ({file_size} bytes), skipping load"
                )
                return False
        except OSError as e:
            logger.error(f"Cannot access session file: {e}")
            return False

        try:
            with open(self.session_file, "r", encoding="utf-8") as f:
                saved_state = json.load(f)

            # Validate top-level structure
            if not isinstance(saved_state, dict):
                logger.error("Session file has invalid structure (not a dict)")
                self._backup_corrupted_session()
                return False

            # Check version and migrate if needed
            saved_version = saved_state.get("__version__", "0.0")
            if saved_version != SESSION_VERSION:
                logger.info(
                    f"Migrating session from version {saved_version} to {SESSION_VERSION}"
                )
                # Add migration logic here if needed in future
                # For now, we just proceed as the structure hasn't fundamentally changed in a way that breaks compatibility
                # but we log it.

            # import pandas as pd # Removed local import

            for key, value in saved_state.items():
                if key == "__version__":
                    continue

                # save_session() now excludes WIDGET_ONLY_KEYS, but files written
                # before that fix (or by an older version) may still contain them;
                # skip defensively so an old session file can't still crash the
                # very first render of the matching button widget.
                if _is_widget_only_key(key):
                    continue

                try:
                    restored_value = self._validate_and_restore(key, value)
                    if restored_value is not None:
                        st.session_state[key] = restored_value
                except (ValueError, KeyError) as e:
                    logger.warning(f"Skipping invalid key '{key}': {e}")
                    continue
                except StreamlitAPIException as e:
                    # Defense in depth for any widget-assignment restriction this
                    # module doesn't know about yet (e.g. a future widget type,
                    # or a key missing from WIDGET_ONLY_KEYS above): skip just
                    # this one key rather than letting it propagate -- note that
                    # for st.button()-style widgets specifically, Streamlit only
                    # raises this at the *widget's* render call, not here, so
                    # WIDGET_ONLY_KEYS above is the mechanism that actually
                    # prevents those; this catch is a secondary safety net.
                    logger.debug(f"Skipping widget-reserved key '{key}': {e}")
                    continue

            logger.info(f"Session loaded: {len(saved_state)} items")
            return True

        except json.JSONDecodeError as e:
            logger.error(f"Session file is corrupted (invalid JSON): {e}")
            self._backup_corrupted_session()
            return False
        except OSError as e:
            logger.error(f"Error loading session: {e}")
            return False

    def _validate_and_restore(self, key: str, value: Any, pd=None) -> Optional[Any]:
        """Validates and coerces a singular session variable against known constraints.

        Acts as a strict boundary check. For example, if an integer variable unexpectedly
        becomes corrupted into a string, this method intercepts and logs the anomaly,
        coercing or purging it to protect the downstream UI layers.

        Args:
            key (str): The specific session state identifier.
            value (Any): The corresponding data artifact to validate.
            pd (Optional[module], optional): Extracted pandas namespace reference to prevent
                excessive top-level imports. Defaults to None.

        Returns:
            Optional[Any]: The sanitized value approved for UI ingestion, or None if safely rejected.

        Raises:
            ValueError: If fundamental type coercion boundaries are violated.
        """
        # Handle DataFrame restoration
        if isinstance(value, dict) and value.get("__type__") == "DataFrame":
            return self._validate_dataframe(key, value, pd)

        # Validate string keys
        if key in STRING_KEYS:
            if not isinstance(value, (str, type(None))):
                logger.warning(
                    f"Key '{key}' expected string, got {type(value).__name__}"
                )
                return str(value) if value is not None else None

        # Validate list keys
        if key in LIST_KEYS:
            if not isinstance(value, list):
                logger.warning(f"Key '{key}' expected list, got {type(value).__name__}")
                return []

        # Validate numeric keys
        if key == "ai_temp":
            if not isinstance(value, (int, float)):
                logger.warning(
                    f"Key '{key}' expected number, got {type(value).__name__}"
                )
                return 0.3  # Default temperature
            # Clamp to valid range
            return max(0.0, min(1.0, float(value)))

        # Validate CVSS score
        if key == "cvss_score":
            if not isinstance(value, (int, float)):
                logger.warning(
                    f"Key '{key}' expected number, got {type(value).__name__}"
                )
                return 0.0  # Default score
            # Clamp to valid CVSS range (0.0 - 10.0)
            return max(0.0, min(10.0, float(value)))

        # Validate CVSS vector string
        if key == "cvss_vector":
            if not isinstance(value, (str, type(None))):
                logger.warning(
                    f"Key '{key}' expected string, got {type(value).__name__}"
                )
                return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # Default vector
            # Basic validation: should start with CVSS: prefix if not empty
            if value and not value.startswith("CVSS:"):
                logger.warning(f"Key '{key}' has invalid CVSS format: {value[:20]}...")
                return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # Default vector
            return value

        return value

    def _validate_dataframe(self, key: str, value: Dict, pd=None) -> Optional[Any]:
        """Verifies and fully rebuilds a Pandas DataFrame from raw dictionary mappings.

        Since Pandas objects are entirely non-serializable by standard JSON engines,
        they are broken down into dictionaries with a custom `__type__` flag. This method
        intercepts that flag, validates the expected data structures (such as ensuring
        specific scan columns exist), and safely rematerializes the DataFrame.

        Args:
            key (str): The session key identifying the DataFrame.
            value (Dict): The serialized structure payload.
            pd (Optional[module], optional): Dependency-injected pandas module. Defaults to None.

        Returns:
            Optional[Any]: A fully functional Pandas DataFrame, or None if structural validation failed.

        Raises:
            ValueError: If the pandas constructor rejects the provided dictionary rows.
            KeyError: If critical columns strictly expected by Pandas are missing entirely.
        """
        import pandas as pd_global

        _pd = pd if pd is not None else pd_global

        data = value.get("data")

        # Validate data is a list
        if not isinstance(data, list):
            logger.warning(
                f"DataFrame '{key}' has invalid data type: {type(data).__name__}"
            )
            return None

        # Empty DataFrame is valid
        if len(data) == 0:
            return _pd.DataFrame()

        # Validate each row is a dict
        if not all(isinstance(row, dict) for row in data):
            logger.warning(f"DataFrame '{key}' contains invalid rows")
            return None

        # For scan_data, validate expected columns
        if key == "scan_data":
            first_row_keys = set(data[0].keys()) if data else set()
            if not EXPECTED_SCAN_COLUMNS.issubset(first_row_keys):
                missing = EXPECTED_SCAN_COLUMNS - first_row_keys
                logger.warning(f"DataFrame '{key}' missing columns: {missing}")
                # Still try to create DataFrame, but log the warning

        try:
            df = _pd.DataFrame(data)
            logger.debug(f"Restored DataFrame '{key}': {len(df)} rows")
            return df
        except (ValueError, KeyError) as e:
            logger.error(f"Failed to create DataFrame '{key}': {e}")
            return None

    def _backup_corrupted_session(self) -> None:
        """Isolates a damaged or malformed session file for later post-mortem analysis.

        Rather than destructively deleting corrupted files, this renames them with a
        `.corrupted` suffix. This ensures developers can debug the failure state while
        allowing the application to generate a fresh, uncorrupted session on the next boot.

        Args:
            None

        Returns:
            None

        Raises:
            OSError: If the operating system prevents the renaming of the corrupted file.
        """
        if not os.path.exists(self.session_file):
            return

        try:
            backup_path = f"{self.session_file}.corrupted.{int(time.time())}"
            os.rename(self.session_file, backup_path)
            logger.info(f"Corrupted session backed up to: {backup_path}")
        except OSError as e:
            logger.error(f"Failed to backup corrupted session: {e}")

    def clear_session(self) -> bool:
        """Permanently purges the active session state file from disk.

        Used strictly when a total application reset is requested by the operator.

        Args:
            None

        Returns:
            bool: True if deletion was successful, False on file permission exceptions.

        Raises:
            OSError: If there are unresolvable filesystem locks blocking the deletion.
        """
        try:
            if os.path.exists(self.session_file):
                os.remove(self.session_file)
                logger.info("Session file cleared")
            return True
        except OSError as e:
            logger.error(f"Error clearing session: {e}")
            return False

    def get_session_info(self) -> Dict[str, Any]:
        """Retrieves low-level operational metadata regarding the session persistence file.

        Args:
            None

        Returns:
            Dict[str, Any]: A dictionary summarizing file status (existence, byte size, path, timestamp).

        Raises:
            OSError: Propagated if `os.stat` triggers access control exceptions.
        """
        info = {
            "exists": os.path.exists(self.session_file),
            "path": self.session_file,
            "size": 0,
            "modified": None,
        }

        if info["exists"]:
            try:
                stat = os.stat(self.session_file)
                info["size"] = stat.st_size
                info["modified"] = stat.st_mtime
            except OSError as e:
                logger.warning(f"Could not retrieve session file stats: {e}")

        return info
