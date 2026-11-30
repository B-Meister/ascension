"""
Test module for HTML dashboard generation verification.

This module contains unit tests validating the rendering engines for both
the Director and Pentest dashboards. It ensures that the generated static
HTML reports successfully integrate the necessary operational data points,
including program nomenclature, structured security findings, and contract
identifiers.
"""

import os
import sys

import pandas as pd

from modules import reporting
from modules.config import Config


def test_director_dashboard():
    """Verify the accurate generation and population of the Director Dashboard.

    This test provisions an in-memory test database, triggers the generation
    of the high-level director reporting dashboard, and statically analyzes
    the resulting HTML artifact to guarantee the targeted program name is
    embedded within the report payload.

    Setup/Mocking Strategy:
        - Initializes an isolated database via `reporting.init_db()`.
        - Invokes `generate_director_dashboard("Test Program")` to mock dashboard generation.

    Expected Assertions:
        - The `generate_director_dashboard` routine signals success.
        - The physical HTML artifact is properly written to the configured output directory.
        - The document body includes the targeted program name.
    """
    print("Testing Director Dashboard Generation...")

    import logging

    logging.basicConfig(level=logging.DEBUG)

    # Provision an isolated database schema required for the reporting queries
    reporting.init_db()

    # Trigger generation for a mock target program
    success = reporting.generate_director_dashboard("Test Program")

    # Define expected file destination and validate output structure
    dashboard_path = os.path.join(Config.DATA_DIR, "director-dashboard.html")
    if success and os.path.exists(dashboard_path):
        with open(dashboard_path, "r") as f:
            content = f.read()
            # Confirm that template variables were accurately injected
            if "Test Program" in content:
                print("PASS: Director Dashboard generated with correct program name.")
            else:
                print("FAIL: Director Dashboard missing program name.")
    else:
        print(
            f"FAIL: Director Dashboard generation failed. Success={success}, Path={dashboard_path}, Exists={os.path.exists(dashboard_path)}"
        )


def test_pentest_dashboard():
    """Verify the precise generation and layout of the Pentest Dashboard.

    This test constructs a synthetic Pandas DataFrame populated with mock
    security findings. It simulates the generation of a technical pentest
    cycle dashboard and parses the resulting HTML artifact to verify that
    critical vulnerability data (CVE IDs, CVSS metrics) and tracking metadata
    (Contract IDs) are accurately propagated into the template.

    Setup/Mocking Strategy:
        - Creates a synthetic Pandas DataFrame detailing mock vulnerability findings.
        - Calls `generate_pentest_dashboard` using the mocked dataframe and metadata.

    Expected Assertions:
        - The `generate_pentest_dashboard` routine signals success.
        - The resulting artifact exists within the designated filesystem location.
        - Specific vulnerability strings (e.g., CVE IDs) are found in the content.
        - Administrative identifiers (Contract ID) are correctly rendered.
    """
    print("\nTesting Pentest Dashboard Generation...")

    # Construct a synthetic DataFrame simulating the data structure produced by scanners
    data = {
        "Severity": ["Critical", "High", "Medium", "Low", "Critical"],
        "Finding": [
            "CVE-2024-0001 Vuln A",
            "CVE-2024-0002 Vuln B",
            "Vuln C",
            "Vuln D",
            "Vuln E",
        ],
        "CVSS": ["9.8", "8.5", "5.4", "3.2", "9.9"],
        "Host": ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"],
    }
    df = pd.DataFrame(data)

    # Initiate dashboard generation utilizing the synthetic data and mock parameters
    success = reporting.generate_pentest_dashboard(df, [], "Test Program", "CTR-TEST")

    # Validate output path constraints and artifact existence
    dashboard_path = os.path.join(Config.DATA_DIR, "pentest-cycle-dashboard.html")
    if success and os.path.exists(dashboard_path):
        with open(dashboard_path, "r") as f:
            content = f.read()
            # Verify the template engine correctly iterated and injected finding strings
            if "CVE-2024-0001" in content and "9.8" in content:
                print("PASS: Pentest Dashboard generated with finding data.")
            else:
                print("FAIL: Pentest Dashboard missing finding data.")

            # Validate header/metadata injection
            if "CTR-TEST" in content:
                print("PASS: Pentest Dashboard generated with contract ID.")
            else:
                print("FAIL: Pentest Dashboard missing contract ID.")
    else:
        print(
            f"FAIL: Pentest Dashboard generation failed. Success={success}, Path={dashboard_path}, Exists={os.path.exists(dashboard_path)}"
        )


if __name__ == "__main__":
    # Conduct preliminary environment check to ensure Jinja2 templates are accessible
    if not os.path.exists("templates"):
        print("FAIL: templates directory missing.")
        sys.exit(1)

    # Execute unit tests sequentially
    test_director_dashboard()
    test_pentest_dashboard()
