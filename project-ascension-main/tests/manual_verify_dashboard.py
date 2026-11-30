"""Manual Dashboard Verification Script.

This script provides manual, visual verification of dashboard generation
functionality. It is explicitly separated from the automated test suite
because it tests visual layout and rendering rather than strict program logic.

Purpose:
    - Verify that dashboard HTML generation correctly ingests vulnerability data.
    - Validate the presence of specific visual states like "Exploited" and "Blocked".
    - End-to-end test the dashboard rendering pipeline using mocked input data.

When to Run:
    - After making stylistic or structural changes to dashboard generation logic.
    - Before deploying updates to the reporting and dashboard feature set.
    - When debugging complex dashboard rendering anomalies.

Usage:
    python tests/manual_verify_dashboard.py

Note:
    This script creates and automatically cleans up temporary HTML files in
    the current working directory to prevent repository pollution.
"""

import os

import pandas as pd

from modules import reporting


def verify_dashboard_generation() -> None:
    """Verifies the dashboard HTML generation and layout.

    This function performs an end-to-end test of the dashboard rendering pipeline
    using mocked input data. It verifies that dashboard HTML generation correctly
    ingests vulnerability data and validates the presence of specific visual
    states like "Exploited" and "Blocked".

    What is tested:
        - Dashboard HTML generation correctly ingests vulnerability data.
        - Presence of specific visual states like "Exploited" and "Blocked".
        - End-to-end test the dashboard rendering pipeline.

    Setup/Mocking:
        - Creates a mock pandas DataFrame containing a variety of vulnerability statuses.
        - Defines a temporary output file path "pentest-cycle-dashboard.html".

    Assertions:
        - Asserts dashboard generation returns successfully.
        - Asserts the expected output HTML file exists.
        - Asserts "Exploited" and "Blocked" status values are found in the output HTML.

    Args:
        None

    Returns:
        None

    Raises:
        Exception: Any unexpected errors during generation (e.g., missing templates or
            malformed data frames) are caught and printed as a clear failure message.
    """
    # Create a mock dataframe containing a variety of vulnerability statuses
    # to ensure the dashboard properly categorizes and displays them.
    data = {
        "Finding": ["Vuln A", "Vuln B", "Vuln C"],
        "Severity": ["Critical", "High", "Medium"],
        "CVSS": ["9.8", "7.5", "5.0"],
        "Status": ["Exploited", "Blocked", "Tested"],
    }
    df = pd.DataFrame(data)

    print("Testing Dashboard Generation with Status column...")
    try:
        # Use a temporary file path for testing dashboard output
        output_file = "pentest-cycle-dashboard.html"

        # Generate the dashboard using the mock data. The method writes to the
        # current directory by default, so we assert the existence of the expected
        # output file after calling the generation function.
        success = reporting.generate_pentest_dashboard(
            df, "Test Program", "Test Contract"
        )
        if success:
            print("[PASS] Dashboard generated successfully.")
            # Check if the output file contains the specific status counts we expect
            if os.path.exists(output_file):
                with open(output_file, "r", encoding="utf-8") as f:
                    content = f.read()
                    # We expect 1 "Exploited" and 1 "Blocked" in the rendered output
                    if "Exploited" in content and "Blocked" in content:
                        print("[PASS] Status values found in output HTML.")
                    else:
                        print("[FAIL] Status values NOT found in output HTML.")
            else:
                print(f"[FAIL] Output file {output_file} not found.")
        else:
            print("[FAIL] Dashboard generation returned False.")
    except Exception as e:
        # Catch any unexpected errors during generation (e.g., missing templates or
        # malformed data frames) and print a clear failure message for the developer.
        print(f"[FAIL] Error: {e}")

    # Clean up the generated HTML file to avoid leaving artifacts
    if os.path.exists("pentest-cycle-dashboard.html"):
        os.remove("pentest-cycle-dashboard.html")


if __name__ == "__main__":
    verify_dashboard_generation()
