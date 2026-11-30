#!/usr/bin/env python3
"""Dashboard Population Verification Script.

This module provides critical end-to-end integration testing for the automated
reporting and dashboard generation subsystems. It ensures that the high-level
Director Dashboard and the operational Pentest Cycle Dashboard correctly ingest,
process, and render dynamic data sourced from the underlying SQLite databases
and simulated external scanner feeds.

Validating these dashboard outputs is essential, as these artifacts serve as the
primary data presentation layer for key stakeholders, reflecting program efficacy,
financial metrics, and tactical security postures.

Attributes:
    None
"""

from modules.reporting import (
    generate_director_dashboard,
    generate_pentest_dashboard,
    get_metrics,
    init_db,
)
from modules.config import Config
from modules import bridge
import os
import sys

import pandas as pd

# Dynamically prepend the project root to the system path to ensure reliable resolution
# of internal modules regardless of the current working directory from
# which the test is invoked.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def verify_director_dashboard():
    """Verify Director Dashboard generation and financial metric integration.

    This test validates the creation of the executive-level Director Dashboard.
    It exercises the database metric retrieval pipeline to ensure aggregate
    statistics (total reports, cost savings) are accessible. It then triggers
    the HTML dashboard generation process and performs static analysis on the
    resulting artifact to confirm that critical business metrics and structural
    elements have been properly templated into the final output.

    Setup/Mocking Strategy:
        - Utilizes `get_metrics()` to pull real or seeded database metrics.
        - Invokes the core HTML generation function (`generate_director_dashboard`).

    Expected Assertions:
        - Database metric retrieval is successful.
        - Quarterly report distribution calculations execute without error.
        - Output HTML file is successfully written to disk.
        - HTML content includes mandatory elements (Program Name, Cost Savings, etc.).

    Returns:
        bool: True if the dashboard generation and all content validations succeed, False otherwise.
    """
    print("\n" + "=" * 60)
    print("VERIFYING DIRECTOR DASHBOARD")
    print("=" * 60)

    # Validate the data retrieval pipeline from the central database
    metrics = get_metrics()
    print("\n[*] Database Metrics:")
    print(f"    - Total Reports: {metrics.count}")
    print(f"    - Total Cost Saved: ${metrics.total_saved:,.2f}")
    print(f"    - Report History DataFrame Shape: {metrics.history_df.shape}")

    # Guard clause: Ensure prerequisite seed data exists before attempting validation
    if metrics.count == 0:
        print(
            "\n[!] WARNING: No reports in database. Run seed_dashboard_data.py first."
        )
        return False

    # Extract the historical reporting dataframe and analyze temporal distribution
    df = metrics.history_df
    if "date" in df.columns:
        # Normalize date strings to datetime objects for reliable period extraction
        df["date_dt"] = pd.to_datetime(df["date"], errors="coerce")
        # Map specific dates to financial quarters for executive summary grouping
        df["quarter"] = df["date_dt"].dt.to_period("Q")
        quarterly_counts = df.groupby("quarter").size()
        print("\n[*] Quarterly Distribution:")
        for q, count in quarterly_counts.items():
            print(f"    - {q}: {count} reports")

    # Invoke the core templating engine to construct the dashboard HTML
    result = generate_director_dashboard("Test Program")

    if result and result is not False:
        output_path = os.path.join(Config.DATA_DIR, "director-dashboard.html")

        # Confirm the templating engine successfully serialized the artifact to
        # the filesystem
        if os.path.exists(output_path):
            size = os.path.getsize(output_path)
            print("\n[+] Director Dashboard Generated Successfully!")
            print(f"    - Output: {output_path}")
            print(f"    - Size: {size:,} bytes")

            # Load the generated artifact into memory for static content verification
            with open(output_path, "r") as f:
                content = f.read()

            # Define a suite of mandatory substrings that must be present in a valid
            # dashboard
            checks = {
                "Program Name": "Test Program" in content,
                "Quarterly Data": "Q" in content and "202" in content,
                "Cost Savings": "$" in content,
                "Efficiency Tools": "AI Report Generator" in content,
            }

            # Evaluate all static content assertions
            print("\n[*] Content Verification:")
            all_passed = True
            for check_name, passed in checks.items():
                status = "PASS" if passed else "FAIL"
                print(f"    - {check_name}: {status}")
                if not passed:
                    all_passed = False

            return all_passed
    else:
        print("\n[!] ERROR: Dashboard generation failed")
        return False


def verify_pentest_dashboard():
    """Verify Pentest Dashboard generation and security finding integration.

    This test validates the creation of the tactical Pentest Cycle Dashboard.
    It simulates data ingestion from external vulnerability scanners and the
    real-time event bridge. It then triggers the HTML generation and performs
    static analysis to ensure critical operational data (CVEs, severities,
    MITRE mappings) are accurately reflected in the final tactical view.

    Setup/Mocking Strategy:
        - Attempts to load baseline scan data or synthesizes an in-memory dataset.
        - Ingests real-time event logs from the system event bridge.
        - Passes both sets of data into the dashboard generator.

    Expected Assertions:
        - Simulated vulnerability scan data is ingested or synthesized correctly.
        - Live feed events are successfully pulled from the application bridge.
        - Output HTML file is successfully written to disk.
        - HTML content includes critical security metrics (CVE IDs, Severity Counts).

    Returns:
        bool: True if the dashboard generation and all content validations succeed, False otherwise.
    """
    print("\n" + "=" * 60)
    print("VERIFYING PENTEST DASHBOARD")
    print("=" * 60)

    # Attempt to load established baseline scan data from the data directory
    scan_data_path = os.path.join(Config.DATA_DIR, "seeded_scan_data.csv")
    if os.path.exists(scan_data_path):
        scan_df = pd.read_csv(scan_data_path)
        print("\n[*] Loaded Scan Data:")
        print(f"    - Total Findings: {len(scan_df)}")

        # Provide diagnostic output of the vulnerability landscape if severity
        # classifications exist
        if "Severity" in scan_df.columns:
            print("\n[*] Severity Distribution:")
            for sev, count in scan_df["Severity"].value_counts().items():
                print(f"    - {sev}: {count}")

        # Provide diagnostic output of finding statuses (e.g., Exploited, Tested)
        if "Status" in scan_df.columns:
            print("\n[*] Status Distribution:")
            for status, count in scan_df["Status"].value_counts().items():
                print(f"    - {status}: {count}")
    else:
        # Fallback: Synthesize a representative dataset in-memory if baseline data
        # is missing
        print("\n[*] Creating minimal test scan data...")
        scan_df = pd.DataFrame(
            {
                "Host": ["10.0.0.5", "10.0.0.10", "192.168.1.50"],
                "Port": ["445/tcp", "80/tcp", "22/tcp"],
                "Service": ["SMB", "HTTP", "SSH"],
                "Finding": [
                    "CVE-2024-1234 SMB RCE",
                    "CVE-2024-5678 SQL Injection T1190",
                    "CVE-2024-9012 SSH User Enumeration T1087.002",
                ],
                "Severity": ["Critical", "High", "Medium"],
                "CVSS": ["9.8", "7.5", "5.3"],
                "CVSS_v4": ["9.5", "7.2", "5.0"],
                "Details": [
                    "Remote code execution via SMB. MITRE: T1210",
                    "SQL injection in login form. MITRE: T1190",
                    "User enumeration possible. MITRE: T1087.002",
                ],
                "Status": ["Exploited", "Blocked", "Tested"],
            }
        )
        print(f"    - Created {len(scan_df)} test findings")

    # Ingest near real-time operational context from the system event bridge
    events = bridge.read_live_feed()
    print(f"\n[*] Live Feed Events: {len(events)}")

    # Invoke the core templating engine, fusing scan data and events into the
    # tactical dashboard
    result = generate_pentest_dashboard(
        scan_df,
        events,
        program_name="Acme Financial Corp",
        contract_id="PT-2024-047",
    )

    if result:
        output_path = os.path.join(Config.DATA_DIR, "pentest-cycle-dashboard.html")

        # Confirm the templating engine successfully serialized the artifact to
        # the filesystem
        if os.path.exists(output_path):
            size = os.path.getsize(output_path)
            print("\n[+] Pentest Dashboard Generated Successfully!")
            print(f"    - Output: {output_path}")
            print(f"    - Size: {size:,} bytes")

            # Load the generated artifact into memory for static content verification
            with open(output_path, "r") as f:
                content = f.read()

            # Define a suite of mandatory substrings critical for operational awareness
            checks = {
                "Program Name": "Acme Financial Corp" in content,
                "Contract ID": "PT-2024-047" in content,
                "CVE IDs": "CVE-" in content,
                "Severity Counts": ("Critical" in content or "High" in content),
                "MITRE Techniques": "T1" in content,
                "Events Section": "Activity" in content or "event" in content.lower(),
            }

            # Evaluate all static content assertions to ensure the data fusion was
            # successful
            print("\n[*] Content Verification:")
            all_passed = True
            for check_name, passed in checks.items():
                status = "PASS" if passed else "FAIL"
                print(f"    - {check_name}: {status}")
                if not passed:
                    all_passed = False

            return all_passed
    else:
        print("\n[!] ERROR: Dashboard generation failed")
        return False


def main():
    """Execute the dashboard verification test suite.

    Serves as the primary entry point for the dashboard validation process.
    It orchestrates the initialization of prerequisite systems (e.g., database)
    and sequentially executes the individual dashboard verifications. It then
    aggregates the results and provides a consolidated execution summary.

    Returns:
        int: Exit status code (0 for complete success, 1 if any verification failed).
    """
    print("=" * 60)
    print("PROJECT ASCENSION - DASHBOARD VERIFICATION")
    print("=" * 60)

    # Ensure the foundational database schema is present before executing
    # data-dependent tests
    init_db()

    # Execute the individual dashboard validation routines
    director_ok = verify_director_dashboard()
    pentest_ok = verify_pentest_dashboard()

    # Aggregate and present the final validation results
    print("\n" + "=" * 60)
    print("VERIFICATION SUMMARY")
    print("=" * 60)
    print(f"  Director Dashboard: {'PASS' if director_ok else 'FAIL'}")
    print(f"  Pentest Dashboard:  {'PASS' if pentest_ok else 'FAIL'}")

    # Determine standard exit code based on cumulative success
    if director_ok and pentest_ok:
        print("\n[+] All dashboards verified successfully!")
        return 0
    else:
        print("\n[!] Some verifications failed. Review output above.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
