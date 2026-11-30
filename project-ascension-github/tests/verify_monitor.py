"""Test module for file monitor verification.

This module provides comprehensive testing capabilities for the file monitoring subsystem.
It is designed to ensure that the file monitoring component reliably detects
filesystem events (specifically file creation) and correctly records these events
to the designated live feed log. This is critical for the real-time alerting
functionality within the broader application architecture.

Attributes:
    None
"""

import json
import os
import shutil
import time

from modules import file_monitor
from modules.config import Config


def verify_monitor():
    """Verify the file monitoring detection and logging functionality.

    This test establishes an isolated temporary directory to serve as a sandbox
    for the file monitor. It clears any pre-existing live feed logs to establish
    a known baseline state. After launching the monitor in a background thread,
    it intentionally triggers a file creation event and subsequently validates
    that the event was captured, parsed, and logged accurately.

    Setup/Mocking Strategy:
        - Creates an isolated `test_monitor` sandbox directory.
        - Clears existing `LIVE_FEED_PATH` logs.
        - Starts the file monitor asynchronously using a background thread.
        - Triggers file creation in the sandbox.

    Expected Assertions:
        - Expected logs array contains at least one entry.
        - The created 'test_file.txt' filename is present within the event log data.

    Raises:
        AssertionError: Implied via print statements if verification conditions fail.
            (Note: Currently uses print-based assertion rather than strict raise).
    """
    print("Starting verification...")

    # Define an isolated sandbox directory for monitoring tests to avoid
    # polluting the host system
    monitor_dir = "./data/test_monitor"

    # Ensure a pristine environment by aggressively removing any lingering
    # sandbox from prior runs
    if os.path.exists(monitor_dir):
        shutil.rmtree(monitor_dir)
    os.makedirs(monitor_dir)

    # Initialize the core application directories required by the Config system
    Config.ensure_dirs()

    # Reset the live feed log to an empty JSON array to establish a clean
    # baseline for this test
    with open(Config.LIVE_FEED_PATH, "w") as f:
        json.dump([], f)

    # Instantiate and start the file monitor thread targeting our isolated sandbox
    stop_event = file_monitor.start_monitor(monitor_dir)

    try:
        # Introduce a brief delay to allow the monitor's background thread and OS
        # watchers to fully initialize
        time.sleep(2)

        # Trigger the actual filesystem event (file creation) that the monitor
        # should detect
        print(f"Creating file in {monitor_dir}...")
        with open(os.path.join(monitor_dir, "test_file.txt"), "w") as f:
            f.write("test")

        # Allow sufficient time for the monitor thread to detect the event,
        # process it, and write to the log
        time.sleep(2)

        # Read the live feed log back from disk to verify the monitor's output
        with open(Config.LIVE_FEED_PATH, "r") as f:
            logs = json.load(f)

        # Validate the contents of the log against our expected test conditions
        print(f"Logs found: {len(logs)}")
        if len(logs) > 0:
            print(f"Latest log: {logs[0]}")
            # Ensure the specific filename we created is referenced in the logged event
            if "test_file.txt" in logs[0]["event"]:
                print("SUCCESS: File creation detected.")
            else:
                print("FAILURE: File creation not detected in latest log.")
        else:
            print("FAILURE: No logs found.")

    finally:
        # Guarantee that the monitor thread is gracefully signaled to terminate
        stop_event.set()

        # Guarantee sandbox cleanup to maintain a clean environment for subsequent tests
        if os.path.exists(monitor_dir):
            shutil.rmtree(monitor_dir)


if __name__ == "__main__":
    verify_monitor()
