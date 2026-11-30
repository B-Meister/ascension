"""
Telemetry and Bridge Systems Unit Test Suite.

This module contains comprehensive unit tests verifying the robustness, concurrency,
and failover capabilities of the telemetry bridge. It strictly validates live feed
event management, multi-threaded log insertions, seamless dispatching to external
CLIO endpoints, and resilient fallback mechanisms under network or filesystem duress.
"""

import json
import os
import shutil
import tempfile
import threading
import time
from unittest.mock import MagicMock, patch

import pytest

from modules import bridge
from modules.config import Config


@pytest.fixture
def temp_data_dir():
    """Create a temporary directory for test data.

    What is tested:
        Provides a clean, isolated environment for file-based tests.

    Setup/Mocking:
        Mocks `Config.LIVE_FEED_PATH` to point to the temporary directory.
        Disables CLIO integration by mocking `Config.CLIO_ENABLED` to False.

    Assertions:
        None directly.

    Yields:
        str: Path to the temporary directory used for isolating test artifacts
             like the LIVE_FEED JSON file.
    """
    test_dir = tempfile.mkdtemp()

    bridge._clio_client = None
    with (
        patch.object(
            Config, "LIVE_FEED_PATH", os.path.join(test_dir, "live_feed.json")
        ),
        patch.object(Config, "CLIO_ENABLED", False),
    ):
        yield test_dir

    bridge._clio_client = None
    # Cleanup
    if os.path.exists(test_dir):
        shutil.rmtree(test_dir)


def test_read_live_feed_success(temp_data_dir):
    """Verify successful ingestion of standard JSON live feed data.

    What is tested:
        Confirms that a well-formed JSON structure representing telemetry events
        is accurately parsed and loaded into memory without data truncation.

    Setup/Mocking:
        Writes a single well-formed JSON object to the mocked live feed file path.

    Assertions:
        Asserts the loaded result matches the input test data.
        Asserts the event list contains exactly 1 item.
        Asserts the event property 'event' is 'Test Event'.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    test_data = [
        {
            "timestamp": "12:00:00",
            "event": "Test Event",
            "status": "DETECTED",
            "source": "CLIO",
        }
    ]

    with open(Config.LIVE_FEED_PATH, "w") as f:
        json.dump(test_data, f)

    result = bridge.read_live_feed()

    assert result == test_data
    assert len(result) == 1
    assert result[0]["event"] == "Test Event"


def test_read_live_feed_empty(temp_data_dir):
    """Verify system resilience when the live feed file is absent.

    What is tested:
        Ensures that a missing initial feed file does not cause runtime exceptions
        but cleanly initializes and returns an empty list, allowing for seamless
        first-run operations.

    Setup/Mocking:
        Uses an empty temporary directory with no live feed file created.

    Assertions:
        Asserts result is an empty list.
        Asserts result type is specifically a list.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    result = bridge.read_live_feed()

    assert result == []
    assert isinstance(result, list)


def test_read_live_feed_corrupted_json(temp_data_dir):
    """Verify fault tolerance against corrupted JSON telemetry feeds.

    What is tested:
        Simulates an interrupted or maliciously modified JSON file. The system
        must catch the `json.JSONDecodeError`, log the corruption, and return
        a clean slate (empty list) rather than propagating the crash.

    Setup/Mocking:
        Writes invalid, unparseable JSON string content to the live feed file.

    Assertions:
        Asserts the result falls back safely to an empty list.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    # Write invalid JSON
    with open(Config.LIVE_FEED_PATH, "w") as f:
        f.write("{ invalid json content }")

    result = bridge.read_live_feed()

    assert result == []


def test_read_live_feed_generic_error(temp_data_dir):
    """Verify robust handling of underlying OS or hardware I/O exceptions.

    What is tested:
        Validates that generic read failures (e.g., permission denied, bad sectors)
        are gracefully caught, averting a full system panic during telemetry reads.

    Setup/Mocking:
        Mocks `modules.bridge.open` to raise an `IOError` simulating a permission denial.

    Assertions:
        Asserts the result cleanly falls back to an empty list without bubbling the error.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    # Create a file with permission issues (simulate error)
    with open(Config.LIVE_FEED_PATH, "w") as f:
        json.dump([], f)

    # Mock open to raise an exception
    with patch("modules.bridge.open", side_effect=IOError("Permission denied")):
        result = bridge.read_live_feed()
        assert result == []


def test_write_live_feed(temp_data_dir):
    """Verify atomic write consistency for live feed telemetry.

    What is tested:
        Ensures the logging system employs atomic rename patterns (writing to a
        temporary file, then renaming) to prevent data corruption if the system
        crashes mid-write, guaranteeing that the live feed is always syntactically valid.

    Setup/Mocking:
        Provides a mock list of two telemetry events.

    Assertions:
        Asserts the main live feed file is created on disk.
        Asserts the temporary file (`.tmp`) is properly cleaned up.
        Asserts the final file contents match the provided test logs perfectly.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    test_logs = [
        {
            "timestamp": "12:00:00",
            "event": "Event 1",
            "status": "BLOCKED",
            "source": "CLIO",
        },
        {
            "timestamp": "12:00:01",
            "event": "Event 2",
            "status": "DETECTED",
            "source": "CLIO",
        },
    ]

    bridge.write_live_feed(test_logs)

    # Verify file was written
    assert os.path.exists(Config.LIVE_FEED_PATH)

    # Verify temp file was cleaned up
    temp_file = Config.LIVE_FEED_PATH + ".tmp"
    assert not os.path.exists(temp_file)

    # Verify content
    with open(Config.LIVE_FEED_PATH, "r") as f:
        content = json.load(f)

    assert content == test_logs


def test_write_live_feed_error_handling(temp_data_dir):
    """Verify system stability during telemetry write failures.

    What is tested:
        Simulates catastrophic write failures like a full disk (`IOError`).
        The system should emit an internal error log but must not crash the parent
        application relying on the bridge.

    Setup/Mocking:
        Mocks `modules.bridge.open` to simulate an `IOError` (Disk full).

    Assertions:
        Implicitly asserts the function must not raise any exceptions to the caller.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    test_logs = [{"event": "test"}]

    # Mock open to raise an exception
    with patch("modules.bridge.open", side_effect=IOError("Disk full")):
        # Should not raise exception, just log error
        bridge.write_live_feed(test_logs)


def test_add_event(temp_data_dir):
    """Verify end-to-end integration of single event insertion.

    What is tested:
        Confirms that pushing a new event formats the dictionary correctly,
        appends a timestamp, and successfully triggers an atomic flush to disk.

    Setup/Mocking:
        Invokes `bridge.add_event` with test telemetry parameters.

    Assertions:
        Asserts the returned dictionary contains exactly the assigned event, detail, status, and source.
        Asserts a 'timestamp' field was automatically appended.
        Asserts `bridge.read_live_feed` returns the event read back from disk.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    result = bridge.add_event(
        event_type="Test Event",
        detail="Test Detail",
        status="DETECTED",
        source="CLIO",
    )

    # Check returned entry
    assert result["event"] == "Test Event"
    assert result["detail"] == "Test Detail"
    assert result["status"] == "DETECTED"
    assert result["source"] == "CLIO"
    assert "timestamp" in result

    # Verify event was written to file
    logs = bridge.read_live_feed()
    assert len(logs) == 1
    assert logs[0]["event"] == "Test Event"


def test_add_event_max_entries_enforcement(temp_data_dir):
    """Verify strict memory and disk bounds via maximum entry enforcement.

    What is tested:
        Floods the telemetry log with synthetic events to validate that the
        truncation logic perfectly maintains the `MAX_LOG_ENTRIES` threshold,
        preventing infinite log growth and out-of-memory scenarios.

    Setup/Mocking:
        Loops and adds more events than the system's `MAX_LOG_ENTRIES`.

    Assertions:
        Asserts the final log length strictly equals `bridge.MAX_LOG_ENTRIES`.
        Asserts the first log (most recent) matches the last event inserted.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    # Add more than MAX_LOG_ENTRIES events
    for i in range(Config.LIVE_FEED_MAX_ENTRIES + 10):
        bridge.add_event(f"Event {i}", f"Detail {i}")

    logs = bridge.read_live_feed()

    # Should only keep LIVE_FEED_MAX_ENTRIES
    assert len(logs) == Config.LIVE_FEED_MAX_ENTRIES

    # Most recent event should be first
    assert logs[0]["event"] == f"Event {Config.LIVE_FEED_MAX_ENTRIES + 9}"


def test_add_event_default_parameters(temp_data_dir):
    """Verify correct assignment of default telemetry status and source values.

    What is tested:
        Ensures that when an event is logged minimally, standard default attributes
        ('DETECTED', 'CLIO') are appropriately injected for downstream compatibility.

    Setup/Mocking:
        Invokes `bridge.add_event` with minimal parameters.

    Assertions:
        Asserts the resultant status parameter defaults to 'DETECTED'.
        Asserts the resultant source parameter defaults to 'CLIO'.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    result = bridge.add_event("Test Event", "Test Detail")

    assert result["status"] == "DETECTED"
    assert result["source"] == "CLIO"


def test_add_event_thread_safety(temp_data_dir):
    """Verify thread-safety and race-condition immunity during concurrent logging.

    What is tested:
        Spawns multiple threads simultaneously writing to the telemetry bridge.
        This crucial test ensures underlying locks prevent data clobbering,
        guaranteeing no events are lost or corrupted during high-concurrency bursts.

    Setup/Mocking:
        Launches multiple simultaneous threads, each logging several events via `bridge.add_event`.

    Assertions:
        Asserts the final read from disk contains the exact number of events expected.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    num_threads = 10
    events_per_thread = 5
    threads = []

    def add_events(thread_id):
        """Adds a series of events for a given thread.

        What is tested:
            Internal helper for multi-threaded insertion.

        Setup/Mocking:
            None.

        Assertions:
            None directly.

        Args:
            thread_id (int): An identifier for the current thread used in the event message.
        """
        for i in range(events_per_thread):
            bridge.add_event(f"Thread {thread_id} Event {i}", f"Detail {i}")

    # Start multiple threads
    for i in range(num_threads):
        t = threading.Thread(target=add_events, args=(i,))
        threads.append(t)
        t.start()

    # Wait for all threads to complete
    for t in threads:
        t.join()

    # Verify total events (should be capped at MAX_LOG_ENTRIES)
    logs = bridge.read_live_feed()
    expected_count = min(num_threads * events_per_thread, Config.LIVE_FEED_MAX_ENTRIES)
    assert len(logs) == expected_count


def test_add_event_insertion_order(temp_data_dir):
    """Verify reverse-chronological ordering of the telemetry feed.

    What is tested:
        Validates that newer events are consistently prepended to the data structure
        (LIFO order), optimizing the UI and external consumers for real-time reads.

    Setup/Mocking:
        Adds three specific events sequentially with simulated micro-delays to ensure
        differing timestamps.

    Assertions:
        Asserts logs are returned in exactly reverse chronological order
        (Third, Second, First).

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    bridge.add_event("First Event", "Detail 1")
    time.sleep(0.01)  # Small delay to ensure different timestamps
    bridge.add_event("Second Event", "Detail 2")
    time.sleep(0.01)
    bridge.add_event("Third Event", "Detail 3")

    logs = bridge.read_live_feed()

    # Most recent should be first
    assert logs[0]["event"] == "Third Event"
    assert logs[1]["event"] == "Second Event"
    assert logs[2]["event"] == "First Event"


def test_clio_event_dispatch_integration(temp_data_dir):
    """Verify correct external API dispatch integration when CLIO is enabled.

    What is tested:
        Validates that local events bypass pure-local storage and actively
        invoke the remote CLIO network client for centralized telemetry aggregation.

    Setup/Mocking:
        Mocks `Config.CLIO_ENABLED` to True.
        Mocks the internal `_get_clio_client` to return a mock client object.
        Returns `None` from `fetch_events` to prevent it from propagating further.

    Assertions:
        Asserts the mock client's `send_event` method is invoked exactly once.
        Asserts the dispatch payload contains the correctly mapped event text and details.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    with patch.object(Config, "CLIO_ENABLED", True):
        with patch("modules.bridge._get_clio_client") as mock_get_client:
            mock_client = MagicMock()
            mock_client.enabled = True
            # Return None from fetch_events so read_live_feed falls back to local file
            # (prevents MagicMock from being written to JSON in the live feed)
            mock_client.fetch_events.return_value = None
            mock_get_client.return_value = mock_client

            bridge.add_event("CLIO Test", "Testing dispatch")

            # Should have called send_event
            mock_client.send_event.assert_called_once()
            args = mock_client.send_event.call_args[0]
            event = args[0]

            assert event["event"] == "CLIO Test"
            assert event["detail"] == "Testing dispatch"


def test_buffer_limit_stress_1000_events(temp_data_dir):
    """Verify high-volume stress resilience and performance boundaries.

    What is tested:
        Rapidly injects a large volume (1,000) of telemetry events in a batch operation.
        Validates both the strict enforcement of the log ceiling limit and that
        the I/O overhead remains within acceptable latency thresholds.

    Setup/Mocking:
        Constructs an array of 1000 events and calls `bridge.add_events_batch`.

    Assertions:
        Asserts the log array length matches `bridge.MAX_LOG_ENTRIES`.
        Asserts the most recent event is the very last index in the injected list.
        Asserts the operation strictly completes within a generous 20.0 seconds limit.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    # This ensures performance doesn't degrade and limit is strictly enforced

    start_time = time.time()

    # Add 1000 events
    events = [
        {
            "event_type": f"Stress {i}",
            "detail": f"Detail {i}",
            "status": "DETECTED",
            "source": "CLIO",
        }
        for i in range(1000)
    ]
    bridge.add_events_batch(events)

    end_time = time.time()
    duration = end_time - start_time

    logs = bridge.read_live_feed()

    # Strict limit check
    assert len(logs) == Config.LIVE_FEED_MAX_ENTRIES

    # Verify the LAST event added is at the top (index 0)
    assert logs[0]["event"] == "Stress 999"

    # Performance check (should be reasonably fast, but Windows filesystem can be slow)
    # 20 seconds is very loose, but prevents CI flakiness
    assert duration < 20.0


def test_concurrent_event_ordering_guarantee(temp_data_dir):
    """Verify temporal sorting consistency during highly concurrent ingestion.

    What is tested:
        Despite potential thread scheduling non-determinism, ensures that the resulting
        telemetry output maintains a strictly descending chronological sort order.

    Setup/Mocking:
        Dispatches 10 independent threads, immediately calling `add_event` concurrently.

    Assertions:
        Asserts all timestamp strings parsed from the output logs are perfectly sorted
        in reverse-chronological (descending) order.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    # It's hard to guarantee strict microsecond ordering with threads,
    # but we can check that timestamps are generally descending.

    threads = []
    for i in range(10):
        t = threading.Thread(target=bridge.add_event, args=(f"Thread {i}", "Detail"))
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    logs = bridge.read_live_feed()

    # Check timestamp monotonicity (descending)
    timestamps = [log["timestamp"] for log in logs]
    # Note: timestamps are HH:MM:SS string, so resolution is low.
    # We just ensure they are sorted reverse.
    sorted_timestamps = sorted(timestamps, reverse=True)
    assert timestamps == sorted_timestamps


def test_atomic_write_failure_recovery(temp_data_dir):
    """Verify atomic commit failure isolation and data preservation.

    What is tested:
        Mocks a catastrophic file rename failure during an atomic flush. The system
        must abort the corrupted write and guarantee the previous valid state of
        the log file remains completely intact.

    Setup/Mocking:
        Simulates an existing valid log. Mocks `os.replace` to throw an `OSError`.

    Assertions:
        Asserts attempting to add an event during `os.replace` failure does not throw.
        Asserts logs read back contain the original pre-failure log data.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """

    # 1. Create initial state
    bridge.add_event("Initial", "Event")

    # 2. Mock os.replace to fail
    with patch("os.replace", side_effect=OSError("Atomic rename failed")):
        # 3. Add new event
        bridge.add_event("New", "Event")

        # 4. Should log error but not crash
        # (Implicit assertion: no exception raised)

    # 5. Verify original file is intact (atomic property)
    logs = bridge.read_live_feed()
    assert len(logs) > 0
    # The new event might not be there (write failed), but file shouldn't be corrupted
    # or empty if it existed before.
    assert logs[0]["event"] == "Initial"


def test_clio_fallback_when_unavailable(temp_data_dir):
    """Verify intelligent local failover when the external CLIO API is unreachable.

    What is tested:
        Simulates severe network outages or CLIO API downtime. The system must
        seamlessly catch connection exceptions and reroute the telemetry directly
        into the local file buffer, ensuring zero data loss.

    Setup/Mocking:
        Mocks `Config.CLIO_ENABLED` to True but makes the mocked clio client's
        `send_event` and `fetch_events` methods raise connection exceptions.

    Assertions:
        Asserts a simulated network crash does not crash `add_event`.
        Asserts the event safely falls back and is logged to local storage successfully.

    Args:
        temp_data_dir (str): Fixture yielding the temporary test directory.
    """
    with patch.object(Config, "CLIO_ENABLED", True):
        with patch("modules.bridge._get_clio_client") as mock_get_client:
            # Simulate CLIO client init failure or method failure
            mock_client = MagicMock()
            mock_client.enabled = True
            mock_client.send_event.side_effect = Exception("Connection refused")
            mock_client.fetch_events.side_effect = Exception("Connection refused")
            mock_get_client.return_value = mock_client

            # Should not raise exception
            bridge.add_event("Fallback Test", "CLIO down")

            # Local log should still work
            logs = bridge.read_live_feed()
            assert logs[0]["event"] == "Fallback Test"
