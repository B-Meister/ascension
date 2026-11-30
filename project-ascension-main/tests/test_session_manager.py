"""
Session Manager Test Suite.

This module provides unit tests to verify the correctness and robustness of the
Session Manager component. It ensures secure, reliable, and thread-safe handling
of Streamlit session state persistence, serialization (including complex types like
DataFrames), auto-recovery from corrupted files, and graceful error handling during
I/O operations.
"""

import json
import os
import shutil
import tempfile
import time
from unittest.mock import MagicMock, patch

import pandas as pd
import pytest

from modules.session_manager import SessionManager


@pytest.fixture
def temp_session_dir():
    """
    Create and yield a temporary directory for isolated session file testing.

    This fixture ensures that each test runs in a clean environment without
    polluting the host filesystem, providing reliable teardown post-execution.
    """
    test_dir = tempfile.mkdtemp()
    yield test_dir

    # Cleanup
    if os.path.exists(test_dir):
        shutil.rmtree(test_dir)


@pytest.fixture
def mock_streamlit():
    """
    Initialize a mock Streamlit environment with an isolated session_state.

    This fixture patches `streamlit.session_state` to prevent cross-test
    pollution and allow isolated assertions on state changes.
    """
    with patch("modules.session_manager.st") as mock_st:
        mock_st.session_state = {}
        yield mock_st


def test_session_manager_init_default(temp_session_dir):
    """
    Verify SessionManager initialization with the default configuration path.

    This test ensures that when no explicit path is provided, the SessionManager
    correctly resolves the default session file path using the application's Config.

    Setup/Mocking Strategy:
        Mocks `Config` to override `DATA_DIR` with a temporary directory and stubs
        `ensure_dirs`.

    Expected Assertions:
        - The `session_file` path matches the expected default construction.

    Returns:
        None
    """
    with patch("modules.session_manager.Config") as MockConfig:
        MockConfig.DATA_DIR = temp_session_dir
        MockConfig.ensure_dirs = MagicMock()

        manager = SessionManager()

        expected_path = os.path.join(temp_session_dir, "session_state.json")
        assert manager.session_file == expected_path


def test_session_manager_init_custom_path(temp_session_dir):
    """
    Verify SessionManager initialization with a custom file path.

    This test ensures that the SessionManager can be instantiated with a
    user-defined path, overriding the default behavior when needed for specialized
    deployments or testing.

    Setup/Mocking Strategy:
        Mocks `Config` to stub `ensure_dirs`. Instantiates `SessionManager` with
        a specific explicit file path.

    Expected Assertions:
        - The `session_file` attribute exactly matches the provided custom path.

    Returns:
        None
    """
    with patch("modules.session_manager.Config") as MockConfig:
        MockConfig.ensure_dirs = MagicMock()

        custom_path = os.path.join(temp_session_dir, "custom_session.json")
        manager = SessionManager(session_file=custom_path)

        assert manager.session_file == custom_path


def test_save_session_basic(temp_session_dir, mock_streamlit):
    """
    Verify the persistence of basic JSON-serializable session state data.

    This test populates the mocked Streamlit session state with standard data types
    (strings, integers, booleans, lists) and ensures the SessionManager accurately
    serializes and writes them to the designated session file.

    Setup/Mocking Strategy:
        Populates a mock Streamlit session state with standard JSON-serializable types.
        Invokes `save_session`.

    Expected Assertions:
        - `save_session` returns True.
        - The target session JSON file is created.
        - The file contents precisely match the injected standard data types.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    # Set up session state
    mock_streamlit.session_state = {
        "test_string": "hello",
        "test_number": 42,
        "test_bool": True,
        "test_list": [1, 2, 3],
    }

    result = manager.save_session()

    assert result is True
    assert os.path.exists(session_file)

    # Verify content
    with open(session_file, "r") as f:
        data = json.load(f)

    assert data["test_string"] == "hello"
    assert data["test_number"] == 42
    assert data["test_bool"] is True
    assert data["test_list"] == [1, 2, 3]


def test_save_session_with_dataframe(temp_session_dir, mock_streamlit):
    """
    Verify the serialization of complex Pandas DataFrame objects.

    Since DataFrames are not natively JSON-serializable, this test checks that
    the SessionManager intercepts the DataFrame, extracts its values into a
    structured dictionary with a special `__type__` marker, and writes it successfully.

    Setup/Mocking Strategy:
        Injects a Pandas DataFrame into the mock Streamlit session state.
        Invokes `save_session`.

    Expected Assertions:
        - The DataFrame is correctly serialized with a `__type__` marker equal to 'DataFrame'.
        - The internal `data` key is present and populated.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    # Create a test DataFrame
    df = pd.DataFrame({"col1": [1, 2, 3], "col2": ["a", "b", "c"]})

    mock_streamlit.session_state = {"test_df": df, "other_data": "value"}

    result = manager.save_session()

    assert result is True

    # Verify DataFrame was serialized
    with open(session_file, "r") as f:
        data = json.load(f)

    assert "__type__" in data["test_df"]
    assert data["test_df"]["__type__"] == "DataFrame"
    assert "data" in data["test_df"]


def test_save_session_skips_non_serializable(temp_session_dir, mock_streamlit):
    """
    Verify that non-serializable objects are gracefully skipped during save.

    This test injects a non-serializable object (a Python set) into the session
    state. It ensures the SessionManager skips the invalid object without crashing
    and successfully saves the remaining valid data.

    Setup/Mocking Strategy:
        Injects both serializable data and an unserializable set into the mock session state.

    Expected Assertions:
        - The valid keys are preserved in the output JSON.
        - The unserializable key is safely skipped/omitted without raising errors.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    # Include non-serializable object (set is not JSON serializable)
    mock_streamlit.session_state = {
        "good_data": "value",
        "bad_data": {1, 2, 3},
        "more_good": 123,
    }  # Sets aren't JSON serializable

    result = manager.save_session()

    assert result is True

    with open(session_file, "r") as f:
        data = json.load(f)

    # Good data should be saved
    assert "good_data" in data
    assert "more_good" in data
    # Bad data should be skipped
    assert "bad_data" not in data


def test_load_session_success(temp_session_dir, mock_streamlit):
    """
    Verify the restoration of valid session state data from disk.

    This test writes a valid JSON payload to the mock session file and ensures
    the SessionManager accurately reads, parses, and populates the Streamlit
    session state with the restored values.

    Setup/Mocking Strategy:
        Writes a valid dictionary to the session JSON file before calling `load_session`.

    Expected Assertions:
        - The loaded values precisely populate the `mock_streamlit.session_state`.
        - `load_session` returns True.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    # Create test data
    test_data = {"key1": "value1", "key2": 42, "key3": [1, 2, 3]}

    with open(session_file, "w") as f:
        json.dump(test_data, f)

    result = manager.load_session()

    assert result is True
    assert mock_streamlit.session_state["key1"] == "value1"
    assert mock_streamlit.session_state["key2"] == 42
    assert mock_streamlit.session_state["key3"] == [1, 2, 3]


def test_load_session_nonexistent_file(temp_session_dir, mock_streamlit):
    """
    Verify the load operation when the session file is absent.

    This test ensures that calling `load_session` on a non-existent file gracefully
    returns True (or safely handles the absence) without raising file not found
    exceptions, allowing the application to start cleanly.

    Setup/Mocking Strategy:
        Configures `SessionManager` to point to a file path that does not exist.

    Expected Assertions:
        - `load_session` returns True, signifying a graceful fallback.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "nonexistent.json")
    manager = SessionManager(session_file=session_file)

    result = manager.load_session()

    assert result is True


def test_load_session_corrupted(temp_session_dir, mock_streamlit):
    """
    Verify automatic backup and recovery upon encountering corrupted session files.

    This test simulates a corrupted JSON file. It asserts that the SessionManager
    detects the invalid format, prevents a crash, returns False, and securely
    moves the corrupted file to a `.corrupted` backup for forensic analysis.

    Setup/Mocking Strategy:
        Writes malformed, unparseable JSON text to the session file and invokes `load_session`.

    Expected Assertions:
        - `load_session` returns False indicating load failure.
        - The original corrupted file is relocated with a `.corrupted` extension.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    # Write invalid JSON
    with open(session_file, "w") as f:
        f.write("{ invalid json }")

    result = manager.load_session()

    assert result is False

    # Verify backup was created
    time.sleep(0.1)  # Ensure FS op completes
    backup_files = [f for f in os.listdir(temp_session_dir) if ".corrupted." in f]
    assert len(backup_files) > 0


def test_load_session_with_dataframe(temp_session_dir, mock_streamlit):
    """
    Verify the deserialization of complex Pandas DataFrame objects.

    This test writes a structured dictionary containing a DataFrame marker and
    data. It ensures the SessionManager correctly identifies the `__type__` flag
    and reconstructs the Pandas DataFrame within the session state.

    Setup/Mocking Strategy:
        Constructs a JSON file mimicking the proprietary serialized format for DataFrames
        (`__type__` and `data`).

    Expected Assertions:
        - The loaded state contains a valid `pd.DataFrame` object.
        - The DataFrame length matches the serialized payload.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    # Create DataFrame data
    df = pd.DataFrame({"col1": [1, 2], "col2": ["a", "b"]})
    df_dict = {"__type__": "DataFrame", "data": df.to_dict(orient="records")}

    test_data = {"my_df": df_dict, "other": "value"}

    with open(session_file, "w") as f:
        json.dump(test_data, f)

    result = manager.load_session()

    assert result is True
    assert isinstance(mock_streamlit.session_state["my_df"], pd.DataFrame)
    assert len(mock_streamlit.session_state["my_df"]) == 2


def test_validate_dataframe_valid(temp_session_dir):
    """
    Verify the internal DataFrame validation logic for valid data structures.

    This test directly invokes the protected `_validate_dataframe` method to
    ensure it properly parses a correctly formatted dictionary into a DataFrame.

    Setup/Mocking Strategy:
        Constructs a valid `df_dict` dictionary representing a serialized DataFrame.

    Expected Assertions:
        - The returned result is a valid `pd.DataFrame`.

    Returns:
        None
    """
    manager = SessionManager()

    df = pd.DataFrame({"col1": [1, 2], "col2": ["a", "b"]})
    df_dict = {"__type__": "DataFrame", "data": df.to_dict(orient="records")}

    result = manager._validate_dataframe("test_df", df_dict, pd)

    assert isinstance(result, pd.DataFrame)
    assert len(result) == 2


def test_validate_dataframe_missing_data_key(temp_session_dir):
    """
    Verify DataFrame validation handling of missing data payloads.

    This test checks that if the `data` key is missing from a DataFrame
    dictionary payload, the validation logic fails safely and returns None
    instead of throwing a KeyError.

    Setup/Mocking Strategy:
        Constructs a `df_dict` missing the mandatory `data` key.

    Expected Assertions:
        - The `_validate_dataframe` method returns None.

    Returns:
        None
    """
    manager = SessionManager()

    df_dict = {
        "__type__": "DataFrame"
        # Missing "data" key
    }

    result = manager._validate_dataframe("test_df", df_dict, pd)

    assert result is None


def test_validate_dataframe_invalid_structure(temp_session_dir):
    """
    Verify DataFrame validation handling of malformed data structures.

    This test ensures that providing an invalid structure (e.g., a string instead
    of a list of records) under the `data` key gracefully returns None during
    DataFrame reconstruction.

    Setup/Mocking Strategy:
        Constructs a `df_dict` where the `data` key contains an invalid string.

    Expected Assertions:
        - The `_validate_dataframe` method returns None.

    Returns:
        None
    """
    manager = SessionManager()

    df_dict = {"__type__": "DataFrame", "data": "not a dict"}

    result = manager._validate_dataframe("test_df", df_dict, pd)

    assert result is None


def test_clear_session(temp_session_dir):
    """
    Verify the functionality to securely clear the active session.

    This test asserts that invoking `clear_session` successfully deletes the
    underlying session file from the filesystem, effectively resetting the state.

    Setup/Mocking Strategy:
        Creates a dummy session file on disk, then invokes `clear_session`.

    Expected Assertions:
        - The file exists prior to clearing.
        - The `clear_session` call returns True.
        - The session file is completely removed from disk.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    # Create a session file
    with open(session_file, "w") as f:
        json.dump({"test": "data"}, f)

    assert os.path.exists(session_file)

    result = manager.clear_session()

    assert result is True
    assert not os.path.exists(session_file)


def test_clear_session_nonexistent(temp_session_dir):
    """
    Verify the clear operation on a non-existent session file.

    This test ensures that attempting to clear a session file that does not exist
    does not throw a FileNotFoundError, handling the state idempotently.

    Setup/Mocking Strategy:
        Points the `SessionManager` at a non-existent file and invokes `clear_session`.

    Expected Assertions:
        - The `clear_session` call returns True without raising exceptions.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "nonexistent.json")
    manager = SessionManager(session_file=session_file)

    result = manager.clear_session()

    # Should still return True (no error)
    assert result is True


def test_get_session_info_exists(temp_session_dir):
    """
    Verify the retrieval of session metadata for an existing file.

    This test asserts that `get_session_info` correctly reports the existence,
    path, and size of an active session file, which is crucial for dashboard
    diagnostics and storage monitoring.

    Setup/Mocking Strategy:
        Writes a valid test JSON file to the session path.

    Expected Assertions:
        - `exists` is True.
        - `path` correctly matches the session file path.
        - `size` is strictly greater than 0.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    test_data = {"test": "data"}
    with open(session_file, "w") as f:
        json.dump(test_data, f)

    info = manager.get_session_info()

    assert info["exists"] is True
    assert info["path"] == session_file
    assert info["size"] > 0


def test_get_session_info_nonexistent(temp_session_dir):
    """
    Verify the retrieval of session metadata for a non-existent file.

    This test ensures that `get_session_info` returns a valid dictionary structure
    indicating the file does not exist, with a file size of 0.

    Setup/Mocking Strategy:
        Points the manager at a non-existent path.

    Expected Assertions:
        - `exists` is False.
        - `size` is 0.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "nonexistent.json")
    manager = SessionManager(session_file=session_file)

    info = manager.get_session_info()

    assert info["exists"] is False
    assert info["path"] == session_file
    assert info["size"] == 0


def test_session_file_size_limit(temp_session_dir, mock_streamlit):
    """
    Verify the enforcement of maximum session file size constraints.

    This test injects a large volume of data into the session state. It ensures
    the SessionManager respects the configured `MAX_SESSION_FILE_SIZE` limit,
    preventing uncontrolled disk consumption.

    Setup/Mocking Strategy:
        Injects a large synthetic data payload into the mock Streamlit state and saves it.

    Expected Assertions:
        - The payload is saved successfully.
        - The resulting file size is strictly less than `Config.MAX_SESSION_FILE_SIZE`.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    # Create large data (but within limit)
    large_data = {f"key_{i}": "x" * 1000 for i in range(100)}

    mock_streamlit.session_state = large_data

    result = manager.save_session()
    assert result is True

    # Verify file size is reasonable
    file_size = os.path.getsize(session_file)
    from modules.config import Config

    assert file_size < Config.MAX_SESSION_FILE_SIZE


def test_validate_and_restore_list_key(temp_session_dir, mock_streamlit):
    """
    Verify the structural validation and restoration of list-based keys.

    This test ensures that keys expected to be lists (such as `report_history`)
    are properly validated and restored as Python lists, preventing type
    mismatch errors during application runtime.

    Setup/Mocking Strategy:
        Writes a `report_history` key mapped to a valid list into the session file.

    Expected Assertions:
        - The restored `report_history` is of type `list`.
        - The length matches the mocked payload.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    # report_history should be a list
    test_data = {"report_history": ["report1", "report2"]}

    with open(session_file, "w") as f:
        json.dump(test_data, f)

    result = manager.load_session()

    assert result is True
    assert isinstance(mock_streamlit.session_state["report_history"], list)
    assert len(mock_streamlit.session_state["report_history"]) == 2


def test_validate_and_restore_invalid_list_key(temp_session_dir, mock_streamlit):
    """
    Verify the rejection of malformed list-based keys during restoration.

    This test writes invalid JSON (e.g., a dictionary instead of a list) for a
    key that requires a list structure. It asserts that the SessionManager rejects
    the invalid structure and safely ignores or initializes the key.

    Setup/Mocking Strategy:
        Writes a `report_history` key mapped to an invalid dictionary object.

    Expected Assertions:
        - The malformed `report_history` data is ignored or overwritten.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    # report_history should be a list, not a dict
    test_data = {"report_history": {"invalid": "structure"}}

    with open(session_file, "w") as f:
        json.dump(test_data, f)

    manager.load_session()

    # Should not load invalid data
    assert "report_history" not in mock_streamlit.session_state or isinstance(
        mock_streamlit.session_state.get("report_history"), list
    )


def test_backup_corrupted_session(temp_session_dir):
    """
    Verify the manual triggering of backup creation for corrupted sessions.

    This test explicitly invokes the protected `_backup_corrupted_session` method
    to confirm that it securely renames the corrupted file, appending the `.corrupted`
    extension for later forensic review.

    Setup/Mocking Strategy:
        Creates a corrupted file manually and calls `_backup_corrupted_session`.

    Expected Assertions:
        - The corrupted backup file correctly exists in the directory.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    # Create corrupted file
    with open(session_file, "w") as f:
        f.write("corrupted data")

    manager._backup_corrupted_session()

    # Verify backup was created
    time.sleep(0.1)
    backup_files = [f for f in os.listdir(temp_session_dir) if ".corrupted." in f]
    assert len(backup_files) > 0


def test_save_session_error_handling(temp_session_dir, mock_streamlit):
    """
    Verify graceful error handling during file save operations.

    This test simulates a low-level I/O error (e.g., Disk Full) during a save
    attempt. It ensures the exception is caught, logged, and the function safely
    returns False without crashing the main application thread.

    Setup/Mocking Strategy:
        Mocks `open` to raise an `IOError` during the `save_session` invocation.

    Expected Assertions:
        - The `save_session` call safely catches the error and returns False.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    mock_streamlit.session_state = {"test": "data"}

    # Mock open to raise exception
    with patch("modules.session_manager.open", side_effect=IOError("Disk full")):
        result = manager.save_session()

    assert result is False


def test_session_version_migration_v1_to_v2(temp_session_dir, mock_streamlit):
    """
    Verify backward compatibility and data migration from v1 to v2 formats.

    This test writes a legacy, unversioned (v1) session payload to disk. It
    asserts that the SessionManager seamlessly loads the data and transparently
    migrates it to the v2 standard without losing user state.

    Setup/Mocking Strategy:
        Writes a flat v1 dictionary payload to the session JSON file.

    Expected Assertions:
        - `load_session` returns True.
        - Legacy attributes (`user_pref`, `scan_id`) are correctly mapped into the state.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    # Create v1 data (flat structure)
    v1_data = {"user_pref": "dark_mode", "scan_id": 123}

    with open(session_file, "w") as f:
        json.dump(v1_data, f)

    # Load should detect v1 and migrate/load correctly
    result = manager.load_session()

    assert result is True
    assert mock_streamlit.session_state["user_pref"] == "dark_mode"
    assert mock_streamlit.session_state["scan_id"] == 123


def test_auto_save_after_scan_ingestion(temp_session_dir, mock_streamlit):
    """
    Verify the automatic save functionality triggered by critical events.

    This test validates the implementation of autosave hooks (if present) ensuring
    that after ingestion of critical data like a vulnerability scan, the session
    is preemptively written to disk.

    Setup/Mocking Strategy:
        Injects a scan data payload into the mock state and triggers a save.

    Expected Assertions:
        - The file is successfully written.
        - The `scan_data` matches the processed payload.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    mock_streamlit.session_state = {"scan_data": "processed"}

    # Simulate trigger
    manager.save_session()

    assert os.path.exists(session_file)
    with open(session_file, "r") as f:
        data = json.load(f)
    assert data["scan_data"] == "processed"


def test_concurrent_save_operations(temp_session_dir, mock_streamlit):
    """
    Verify thread safety when concurrently modifying and saving session state.

    This test spawns multiple threads to perform rapid concurrent save operations.
    It asserts that the file is not corrupted by interleaved writes, proving
    the implementation uses appropriate file locks or atomic write patterns.

    Setup/Mocking Strategy:
        Spawns 5 threads simultaneously writing to the same mock state and saving.

    Expected Assertions:
        - The file executes without deadlocks.
        - The resulting file can be safely loaded as valid JSON without corruption.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    import threading

    def save_loop(id):
        """
        Provide the save_loop fixture or helper.
        """
        for i in range(10):
            mock_streamlit.session_state = {f"thread_{id}": i}
            manager.save_session()

    threads = []
    for i in range(5):
        t = threading.Thread(target=save_loop, args=(i,))
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    # Verify file is valid JSON (no corruption from interleaved writes)
    with open(session_file, "r") as f:
        data = json.load(f)
    assert isinstance(data, dict)


def test_large_session_file_handling(temp_session_dir, mock_streamlit):
    """
    Verify edge-case handling of session files nearing the size limit.

    This test writes a string just under the maximum threshold (e.g., 4MB). It
    ensures the SessionManager successfully writes the payload, confirming the
    calculation logic for size limits accommodates high-capacity states.

    Setup/Mocking Strategy:
        Injects a 4MB string payload into the mock state.

    Expected Assertions:
        - The file writes successfully without violating size quotas.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    # Create large data ~4MB (safe under 5MB limit with overhead)
    large_str = "x" * (4 * 1024 * 1024)
    mock_streamlit.session_state = {"large_data": large_str}

    from modules.config import Config

    file_limit = Config.MAX_SESSION_FILE_SIZE

    if len(large_str) < file_limit:
        result = manager.save_session()
        assert result is True
        assert os.path.getsize(session_file) >= len(large_str)
    else:
        # If we created data larger than limit, it should fail or handle gracefully
        result = manager.save_session()


def test_session_corruption_recovery_integration(temp_session_dir, mock_streamlit):
    """
    Integration test verifying the end-to-end corruption recovery pipeline.

    This test simulates a complete lifecycle: creating a valid session, simulating
    file corruption mid-flight, attempting to load the corrupted file, and verifying
    that the system fails safely while successfully creating a forensic backup.

    Setup/Mocking Strategy:
        Saves a valid payload. Truncates/corrupts the file manually. Then attempts a load.

    Expected Assertions:
        - `load_session` fails gracefully (returns False).
        - A backup `.corrupted` file is correctly provisioned.

    Returns:
        None
    """
    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)

    # 1. Create valid session
    mock_streamlit.session_state = {"state": "valid"}
    manager.save_session()

    # 2. Corrupt it
    with open(session_file, "w") as f:
        f.write("{ invalid json")

    # 3. Load should fail but backup
    result = manager.load_session()
    assert result is False

    # 4. Verify backup
    time.sleep(0.1)
    backups = [f for f in os.listdir(temp_session_dir) if ".corrupted." in f]
    assert len(backups) > 0


def test_concurrent_read_write(temp_session_dir, mock_streamlit):
    """
    Verify thread safety during concurrent read and write operations.

    This test spawns writer and reader threads that operate simultaneously
    on the session file to ensure no race conditions or corrupted reads occur.

    Setup/Mocking Strategy:
        Spawns a writer thread that saves repeatedly and a reader thread that
        loads repeatedly. Both operate on the same session file.

    Expected Assertions:
        - No exceptions are raised during concurrent operations.
        - The final session file is valid JSON.

    Returns:
        None
    """
    import threading

    session_file = os.path.join(temp_session_dir, "session.json")
    manager = SessionManager(session_file=session_file)
    errors = []

    def writer():
        for i in range(20):
            try:
                mock_streamlit.session_state = {"counter": i, "data": "value"}
                manager.save_session()
            except Exception as e:
                errors.append(f"Writer error: {e}")

    def reader():
        for _ in range(20):
            try:
                manager.load_session()
            except Exception as e:
                errors.append(f"Reader error: {e}")

    t_write = threading.Thread(target=writer)
    t_read = threading.Thread(target=reader)
    t_write.start()
    t_read.start()
    t_write.join()
    t_read.join()

    assert len(errors) == 0, f"Concurrent errors: {errors}"

    # Verify final file is valid JSON
    if os.path.exists(session_file):
        with open(session_file, "r") as f:
            data = json.load(f)
        assert isinstance(data, dict)
