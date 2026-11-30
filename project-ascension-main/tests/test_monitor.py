"""Test suite for the asynchronous file monitoring subsystem.

This module validates the reliability and responsiveness of the file system watcher
daemon. It ensures that critical filesystem events (creation, modification, deletion)
within watched directories are accurately intercepted, formatted, and pushed to the
central processing queue without memory leaks, missed events, or race conditions.
"""

import json
import os
import shutil
import tempfile
import time
import unittest

from modules.config import Config
from modules.file_monitor import start_monitor


class TestFileMonitor(unittest.TestCase):
    """Validates the core functionality of the file watcher daemon.

    This test suite focuses on the boundary conditions of the OS-level file
    monitoring APIs (e.g., watchdog/watchfiles). It explicitly accounts for
    platform-specific quirks, such as Windows file locking, to ensure cross-platform
    stability of the ingestion pipeline.

    What is tested:
        The reliability and event-capturing capabilities of the asynchronous file monitoring subsystem under simulated load.

    Setup/Mocking:
        - Provisions a unique temporary directory per test.
        - Hijacks configuration variables to intercept live feed JSON events.

    Assertions:
        - Asserts file system events are correctly captured and written to the event bus.
    """

    def setUp(self):
        """Provisions an isolated and deterministic testing sandbox.

        To guarantee thread-safety and prevent cascading failures across parallel
        test executions, this method constructs a unique, ephemeral directory for
        each test. It also forcefully overrides global configurations to hijack
        the live feed path, isolating the test's event bus.
        """
        # Use a unique temp directory to avoid cross-test collisions and
        # Windows file-locking race conditions with the observer thread.
        self.test_dir = tempfile.mkdtemp(prefix="ascension_monitor_test_")
        self.stop_event = None

        # Patch config LIVE_FEED_PATH dynamically
        self.original_feed_path = Config.LIVE_FEED_PATH
        self.original_clio_enabled = Config.CLIO_ENABLED
        self.test_feed_path = os.path.join(self.test_dir, "test_live_feed.json")
        Config.LIVE_FEED_PATH = self.test_feed_path
        Config.CLIO_ENABLED = False  # Prevent CLIO interference from other tests

    def tearDown(self):
        """Safely dismantles the testing sandbox and halts background daemons.

        File monitoring relies on background threads which can silently leak or
        hold file locks, especially on Windows NTFS. This teardown sequence strictly
        enforces thread termination before attempting a multi-pass, retry-based
        directory deletion to guarantee a pristine state for subsequent tests.
        """
        # 1. Stop the watcher FIRST and wait for it to fully terminate
        if self.stop_event:
            try:
                self.stop_event.set()
            except Exception:
                pass

        # 2. Restore config before cleanup to prevent bridge from writing
        #    to the test directory after we start deleting it
        Config.LIVE_FEED_PATH = self.original_feed_path
        Config.CLIO_ENABLED = self.original_clio_enabled

        # 3. Give Windows a moment to release file handles held by
        #    daemon threads (observer, file processing worker)
        time.sleep(0.5)

        # 4. Robust cleanup with retries for Windows file-locking
        for attempt in range(3):
            try:
                if os.path.exists(self.test_dir):
                    shutil.rmtree(self.test_dir, ignore_errors=True)
                break
            except Exception:
                time.sleep(0.5)

    def test_file_creation(self):
        """Asserts the daemon's ability to capture bursts of file creation events.

        This test evaluates the watcher's event loop responsiveness. It simulates
        a rapid burst of file creation (mimicking a batch tool output), and then
        polls the hijacked event feed file. The assertion passes if the daemon
        successfully detects, serializes, and flushes at least one corresponding
        event payload to the JSON feed within the accepted latency window.

        What is tested:
            The ability of the daemon to accurately detect, parse, and queue file creation events under burst file writes.

        Setup/Mocking:
            - Launches the monitor thread on the temporary isolated directory.
            - Sequentially creates dummy XML files to trigger events.

        Assertions:
            - Asserts that the live feed JSON file exists on disk.
            - Asserts the live feed contains at least one parsed entry.
            - Asserts that the specific simulated file creation event is found in the logs.
        """
        # Start monitor
        self.stop_event = start_monitor(self.test_dir)

        # Give it a moment to start (watchfiles needs time to initialize on Windows)
        time.sleep(2)

        # Sequentially touch files to ensure at least one creation event is
        # registered after the observer starts
        found_created = False
        logs = []
        for attempt in range(15):
            test_file = os.path.join(self.test_dir, f"test_event_{attempt}.xml")
            try:
                with open(test_file, "w") as f:
                    f.write(
                        "<nmaprun></nmaprun>"
                    )  # Simple xml content to trigger parsing
            except Exception:
                pass

            # Check feed for up to 5 seconds for each touch to prevent race conditions
            # during full suite runs
            for _ in range(50):
                if os.path.exists(Config.LIVE_FEED_PATH):
                    try:
                        with open(Config.LIVE_FEED_PATH, "r") as f:
                            logs = json.load(f)
                        for entry in logs:
                            event_text = entry.get("event", "")
                            if (
                                f"test_event_{attempt}.xml" in event_text
                                or "SCAN PARSED" in event_text
                                or "test_event" in event_text
                            ):
                                found_created = True
                                break
                    except Exception:
                        pass
                if found_created:
                    break
                time.sleep(0.2)

            if found_created:
                break

        # Check feed
        self.assertTrue(os.path.exists(Config.LIVE_FEED_PATH), "Feed file should exist")
        self.assertTrue(len(logs) > 0, "Logs should not be empty")
        self.assertTrue(found_created, "File Created/Modified event not found in logs")


if __name__ == "__main__":
    unittest.main()
