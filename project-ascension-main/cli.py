"""Command-line interface for the Ascension headless daemon.

This module provides the entry point for running the Ascension platform
in a headless, automated mode. It is designed to run as a background service
that monitors a specified directory for incoming security scan files (e.g.,
Tenable, SonarQube, etc.). When a new scan is detected, the daemon automatically
processes the findings, filters for High and Critical severity issues, and
utilizes the AI Engine to generate detailed Action Plans without requiring
any user interaction through the graphical interface.
"""

import argparse
import os
import time

from modules import file_monitor
from modules.logger import get_logger

logger = get_logger("ascension.cli")


def start_headless_daemon(watch_dir: str):
    """Starts the headless file monitor daemon and processing loop.

    This function initializes a directory watcher using the file_monitor module.
    It continuously polls for newly parsed scan files, filters the extracted
    findings for "High" and "Critical" severity levels, and uses the AI engine
    to automatically generate and save detailed Action Plans. The daemon runs
    until a KeyboardInterrupt (Ctrl+C) is received.

    Args:
        watch_dir (str): The absolute or relative path to the directory that
            should be monitored for incoming scan files.

    Returns:
        None

    Raises:
        PermissionError: If the application lacks sufficient permissions to
            create or read the specified monitoring directory.
        KeyboardInterrupt: If the user stops the process via Ctrl+C, the daemon
            will gracefully shut down.
        Exception: If the AI engine initialization or report generation fails
            due to misconfiguration or API errors.
    """
    logger.info("Initializing Ascension Headless Daemon...")
    logger.info(f"Monitoring directory: {watch_dir}")

    # Ensure the target directory exists before attaching the watchdog monitor,
    # otherwise the monitor will fail immediately.
    os.makedirs(watch_dir, exist_ok=True)

    # Start the watchdog monitor in a separate thread.
    # stop_event can be set to gracefully terminate the monitoring thread.
    stop_event = file_monitor.start_monitor(path_to_watch=watch_dir)

    # Run a background loop that processes any parsed scans from the monitor
    # and generates AI Action Plans without needing the UI.
    try:
        from modules import reporting
        from modules.ai_engine import AIEngine

        # Initialize the AI Engine to handle the processing of findings.
        ai_engine = AIEngine()
        logger.info("Headless Daemon is active. Press Ctrl+C to stop.")

        while not stop_event.is_set():
            # Retrieve any scans that have been detected and parsed by the file monitor
            scans = file_monitor.get_parsed_scans()
            for scan in scans:
                logger.info(
                    f"Processing new headless scan: {scan.get('file')} ({scan.get('type')})"
                )

                # In a real environment, you'd iterate over findings and process them.
                # For this PoC, we will simulate the ingestion process.
                findings = scan.get("data", [])

                # Filter to only process High and Critical severity findings.
                # This focuses the system's automated effort on the most impactful vulnerabilities
                # and saves processing time/AI API costs for low-priority issues.
                high_criticals = [
                    f for f in findings if f.get("Severity") in ["High", "Critical"]
                ]

                logger.info(
                    f"Found {len(high_criticals)} High/Critical findings to process."
                )

                for f in high_criticals:
                    # Fallback mechanisms ensure a missing "Finding" key won't crash the loop
                    finding_name = f.get("Finding") or f.get("Name", "Unknown")
                    severity = f.get("Severity", "High")

                    # Generate an automated Action Plan using the AI engine.
                    # By passing the finding context, the AI can synthesize remediation steps.
                    report = ai_engine.generate_report(
                        finding_name, severity, "Auto-ingested via CLI daemon."
                    )

                    if report:
                        # Save the generated report into the database using the reporting module
                        reporting.save_report(
                            program="Headless-Auto",
                            contract="AUTO-001",
                            finding=finding_name,
                            severity=severity,
                            content=report,
                        )
                        logger.info(
                            f"Successfully generated and saved Action Plan for: {finding_name}"
                        )

            # Sleep briefly to avoid maxing out a CPU core in the while loop
            time.sleep(5)

    except KeyboardInterrupt:
        # Handle graceful shutdown on Ctrl+C by signaling the background thread
        logger.info("Shutting down headless daemon...")
        stop_event.set()


if __name__ == "__main__":
    # Setup command-line argument parsing for configurable execution
    parser = argparse.ArgumentParser(description="Ascension Headless CLI Daemon")
    parser.add_argument(
        "--watch",
        type=str,
        default="auto_ingest_scans",
        help="Directory to monitor for incoming scans",
    )
    args = parser.parse_args()

    # Launch the daemon with the specified or default directory
    start_headless_daemon(args.watch)
