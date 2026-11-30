#!/usr/bin/env python3
"""
Dashboard Data Seeding Utility for Project ASCENSION.

This administrative script automates the population of the application's core databases
and live feeds with high-fidelity, simulated threat intelligence and operational data.
It is primarily designed to facilitate comprehensive testing and demonstration of the
Director and Pentest Dashboards by generating realistic historical penetration testing
reports, mock vulnerability scan data streams, and active event feeds mimicking common
adversary behaviors mapped to the MITRE ATT&CK framework.

The generation logic employs randomized distributions to ensure realistic variances
in vulnerability severity, execution timelines, and mitigation statuses. It provides
command-line controls to tailor the volume of data generated or perform a clean
reset of existing schemas prior to seeding.

Usage Example:
    Seed the database with the default number of reports:
        $ python seed_dashboard_data.py

    Clear existing database records and generate 250 historical reports:
        $ python seed_dashboard_data.py --reports 250 --reset
"""

import os
import sys
import random
import argparse
from datetime import datetime, timedelta

# Add project root to path for module resolution
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from modules.config import Config
from modules.reporting import init_db, save_report
from modules import bridge
from modules.logger import get_logger
import pandas as pd

logger = get_logger("ascension.seed")

# --- REALISTIC FINDING DATA ---

CRITICAL_FINDINGS = [
    "CVE-2024-1234 Remote Code Execution in Apache Struts",
    "CVE-2024-2345 Log4Shell Variant Detected",
    "CVE-2023-9876 SQL Injection with Admin Access",
    "CVE-2024-3456 Authentication Bypass in SSH Service",
    "CVE-2024-4567 Unauthenticated RCE in Tomcat",
    "CVE-2023-8765 Privilege Escalation via Kernel Exploit",
    "CVE-2024-5678 Buffer Overflow in SMB Service",
    "CVE-2024-6789 Deserialization RCE in Java Application",
]

HIGH_FINDINGS = [
    "CVE-2024-7890 SQL Injection in Login Form",
    "CVE-2024-8901 Cross-Site Scripting (Stored XSS)",
    "CVE-2023-2345 LDAP Injection Vulnerability",
    "CVE-2024-9012 Directory Traversal in File Upload",
    "CVE-2024-0123 XML External Entity (XXE) Injection",
    "CVE-2023-3456 Server-Side Request Forgery (SSRF)",
    "CVE-2024-1235 Insecure Direct Object Reference",
    "CVE-2024-2346 Missing Authorization Controls",
    "CVE-2023-4567 Weak Cryptographic Implementation",
    "CVE-2024-3457 Credential Exposure in API Response",
]

MEDIUM_FINDINGS = [
    "CVE-2024-5679 Information Disclosure in Error Pages",
    "CVE-2023-6780 Missing Security Headers",
    "CVE-2024-7891 Session Fixation Vulnerability",
    "CVE-2024-8902 Clickjacking Vulnerability",
    "CVE-2023-9013 CORS Misconfiguration",
    "CVE-2024-0234 Weak Password Policy",
    "CVE-2024-1346 Verbose Error Messages",
    "CVE-2023-2457 Outdated TLS Configuration",
]

LOW_FINDINGS = [
    "CVE-2024-3568 Missing X-Content-Type-Options Header",
    "CVE-2023-4679 Banner Disclosure in HTTP Response",
    "CVE-2024-5780 Cookie Without Secure Flag",
    "CVE-2024-6891 Missing HSTS Header",
    "CVE-2023-7902 Autocomplete Enabled on Sensitive Fields",
]

# --- MITRE ATT&CK TECHNIQUES ---
MITRE_TECHNIQUES = {
    "Initial Access": [
        ("T1566.001", "Spearphishing Attachment"),
        ("T1566.002", "Spearphishing Link"),
        ("T1190", "Exploit Public-Facing Application"),
        ("T1133", "External Remote Services"),
    ],
    "Execution": [
        ("T1059.001", "PowerShell"),
        ("T1059.003", "Windows Command Shell"),
        ("T1059.004", "Unix Shell"),
        ("T1203", "Exploitation for Client Execution"),
    ],
    "Persistence": [
        ("T1053.005", "Scheduled Task"),
        ("T1547.001", "Registry Run Keys"),
        ("T1136.001", "Local Account"),
    ],
    "Privilege Escalation": [
        ("T1068", "Exploitation for Privilege Escalation"),
        ("T1548.002", "Bypass UAC"),
        ("T1134.001", "Token Impersonation"),
    ],
    "Defense Evasion": [
        ("T1562.001", "Disable Security Tools"),
        ("T1070.004", "File Deletion"),
        ("T1027", "Obfuscated Files"),
    ],
    "Credential Access": [
        ("T1003.001", "LSASS Memory"),
        ("T1558.003", "Kerberoasting"),
        ("T1110.001", "Password Guessing"),
    ],
    "Discovery": [
        ("T1087.002", "Domain Account Discovery"),
        ("T1083", "File and Directory Discovery"),
        ("T1046", "Network Service Discovery"),
    ],
    "Lateral Movement": [
        ("T1021.002", "SMB/Windows Admin Shares"),
        ("T1021.001", "Remote Desktop Protocol"),
        ("T1550.002", "Pass the Hash"),
    ],
    "Collection": [
        ("T1005", "Data from Local System"),
        ("T1114.001", "Local Email Collection"),
    ],
    "Exfiltration": [
        ("T1041", "Exfiltration Over C2 Channel"),
        ("T1048.003", "Exfiltration Over Unencrypted Protocol"),
    ],
}

# --- REALISTIC HOST DATA ---
HOSTS = [
    "10.0.0.5",
    "10.0.0.10",
    "10.0.0.15",
    "10.0.0.20",
    "10.0.0.25",
    "192.168.1.50",
    "192.168.1.100",
    "192.168.1.150",
    "172.16.0.10",
    "172.16.0.20",
    "172.16.0.30",
    "DC01.corp.local",
    "WS-PC042",
    "SQLDB01",
    "FILESVR01",
    "WS-647",
]

SERVICES = [
    "Apache/2.4.49",
    "nginx/1.21.0",
    "Microsoft IIS/10.0",
    "OpenSSH 8.4",
    "Microsoft SMB",
    "MySQL 5.7",
    "PostgreSQL 13.0",
    "Tomcat/9.0.50",
    "Microsoft RDP",
]

USERS = ["admin", "jsmith", "svc_backup", "domain_admin", "webapp_svc"]

PROGRAMS = [
    "Acme Financial Corp",
    "Red Team Operations Program",
    "Cyber Storm 2025",
    "Healthcare Provider Security Assessment",
    "Retail Chain PCI Audit",
]

CONTRACTS = [
    "PT-2024-047",
    "PT-2024-048",
    "PT-2024-049",
    "PT-2024-050",
    "PT-2024-051",
    "PT-2024-052",
    "PT-2024-053",
    "PT-2024-054",
    "CTR-25-001",
    "CTR-25-002",
    "CTR-25-003",
    "CTR-25-004",
]


def generate_report_content(finding: str, severity: str) -> str:
    """Generates realistic report content for a finding.

    Constructs a detailed markdown-formatted executive summary and technical
    details section for a vulnerability. The content includes dynamic insertion
    of MITRE ATT&CK tactics, NIST mappings, and remediation recommendations
    based on the severity level.

    Args:
        finding: A description or title of the vulnerability finding.
        severity: The severity level (e.g., "Critical", "High", "Medium").

    Raises:
        KeyError: If an invalid tactic key is unexpectedly accessed.

    Returns:
        str: A multi-line string containing the formatted report content.
    """
    # Select a random MITRE ATT&CK tactic and one of its associated techniques
    # to add realism and actionable threat intelligence data to the mock report.
    mitre_tactic = random.choice(list(MITRE_TECHNIQUES.keys()))
    mitre_tech = random.choice(MITRE_TECHNIQUES[mitre_tactic])

    content = f"""## Executive Summary

A {severity.lower()}-severity vulnerability ({finding}) was identified during the penetration testing engagement. This finding requires {"immediate attention" if severity in ["Critical", "High"] else "remediation according to standard procedures"}.

## Technical Details

**Finding:** {finding}
**Severity:** {severity}
**MITRE ATT&CK:** {mitre_tech[0]} - {mitre_tech[1]}
**Tactic:** {mitre_tactic}

### Impact Analysis
{"This vulnerability could allow an attacker to execute arbitrary code on the affected system, potentially leading to complete system compromise." if severity == "Critical" else ""}
{"This vulnerability poses a significant risk to the confidentiality and integrity of the affected systems." if severity == "High" else ""}
{"This vulnerability may allow limited information disclosure or service disruption." if severity == "Medium" else ""}
{"This is an informational finding that represents a deviation from security best practices." if severity in ["Low", "Info"] else ""}

## Remediation Recommendations

1. Apply vendor-provided security patches immediately
2. Implement network segmentation to limit exposure
3. Enable enhanced monitoring and logging
4. Review access controls and authentication mechanisms

## NIST 800-53 Mapping

- AC-2: Account Management
- SI-4: Information System Monitoring
- SC-7: Boundary Protection

## References

- NIST SP 800-53 Rev. 5
- MITRE ATT&CK Framework v12
- CWE-{random.randint(20, 500)}
"""
    return content


def seed_reports(num_reports: int = 100, reset: bool = False) -> int:
    """Seeds the database with historical report data.

    Initializes the database and optionally clears existing data. It then
    generates a specified number of simulated past reports, assigning random
    severities, programs, and execution dates distributed over a recent time range.

    Args:
        num_reports: The number of reports to generate. Defaults to 100.
        reset: If True, drops existing records before seeding. Defaults to False.

    Raises:
        sqlite3.Error: If a database connection or execution error occurs during reset
            or seeding operations.

    Returns:
        int: The number of reports successfully generated and saved.
    """
    logger.info(f"Seeding {num_reports} historical reports...")

    # Always initialize the database first to ensure tables exist
    # This avoids 'no such table' errors when attempting to clear or insert.
    init_db()

    # Clear existing database schema records if the reset flag is provided
    if reset:
        import sqlite3

        conn = sqlite3.connect(Config.DB_PATH)
        try:
            conn.execute("DELETE FROM reports")
            conn.execute("DELETE FROM contracts")
            conn.execute("DELETE FROM programs")
            conn.commit()
            logger.info("Cleared existing report data")
        except sqlite3.OperationalError as e:
            logger.warning(f"Could not clear some tables: {e}")
        finally:
            conn.close()

    # Generate reports spread across the last 8 quarters (Q1 2023 - Q4 2024)
    start_date = datetime(2023, 1, 1)
    end_date = datetime(2024, 12, 31)
    date_range = (end_date - start_date).days

    success_count = 0

    for i in range(num_reports):
        # Random date within range with slight weighting toward recent dates
        days_offset = int(random.triangular(0, date_range, date_range * 0.7))
        report_date = start_date + timedelta(days=days_offset)

        # Select severity with realistic distribution
        # Critical: 5%, High: 20%, Medium: 40%, Low: 25%, Info: 10%
        severity_roll = random.random()
        if severity_roll < 0.05:
            severity = "Critical"
            finding = random.choice(CRITICAL_FINDINGS)
        elif severity_roll < 0.25:
            severity = "High"
            finding = random.choice(HIGH_FINDINGS)
        elif severity_roll < 0.65:
            severity = "Medium"
            finding = random.choice(MEDIUM_FINDINGS)
        elif severity_roll < 0.90:
            severity = "Low"
            finding = random.choice(LOW_FINDINGS)
        else:
            severity = "Info"
            finding = f"Information Disclosure Finding #{random.randint(1000, 9999)}"

        program = random.choice(PROGRAMS)
        contract = random.choice(CONTRACTS)
        content = generate_report_content(finding, severity)

        # Temporarily override timestamp function to backdate reports
        import modules.utils

        original_func = modules.utils.get_current_timestamp
        modules.utils.get_current_timestamp = lambda: report_date.strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        try:
            # Commit the simulated report with a spoofed timestamp
            if save_report(program, contract, finding, severity, content):
                success_count += 1
        finally:
            # Restore the original timestamp utility function
            modules.utils.get_current_timestamp = original_func

        if (i + 1) % 20 == 0:
            logger.info(f"  Progress: {i + 1}/{num_reports} reports created")

    logger.info(f"Successfully seeded {success_count}/{num_reports} reports")
    return success_count


def seed_live_feed() -> int:
    """Seeds the live feed with realistic pentest events.

    Generates simulated live operations events representing common attacker
    behaviors (e.g., Kerberoasting, LSASS dumping) and writes them to the
    live feed. These events include statuses such as 'BYPASSED' or 'BLOCKED'.

    Args:
        None: Takes no arguments.

    Raises:
        Exception: If `bridge.write_live_feed` fails to write the data.

    Returns:
        int: The number of live events successfully seeded.
    """
    logger.info("Seeding live feed with activity events...")

    events = []

    # Generate 30 realistic events
    event_templates = [
        # Initial Access Events
        {
            "event": "Kerberoasting attack initiated on {host}",
            "tactic": "Credential Access",
            "technique": "T1558.003",
            "status": "BYPASSED",
        },
        {
            "event": "BloodHound enumeration completed",
            "tactic": "Discovery",
            "technique": "T1087.002",
            "status": "BYPASSED",
        },
        {
            "event": "LSASS memory dump attempted",
            "tactic": "Credential Access",
            "technique": "T1003.001",
            "status": "BLOCKED",
        },
        {
            "event": "PSExec lateral movement to {host}",
            "tactic": "Lateral Movement",
            "technique": "T1021.002",
            "status": "BYPASSED",
        },
        {
            "event": "UAC bypass via fodhelper.exe",
            "tactic": "Privilege Escalation",
            "technique": "T1548.002",
            "status": "BYPASSED",
        },
        {
            "event": "Pass-the-Hash detected on {host}",
            "tactic": "Lateral Movement",
            "technique": "T1550.002",
            "status": "BLOCKED",
        },
        {
            "event": "Scheduled task persistence created",
            "tactic": "Persistence",
            "technique": "T1053.005",
            "status": "BYPASSED",
        },
        {
            "event": "Registry run key added for persistence",
            "tactic": "Persistence",
            "technique": "T1547.001",
            "status": "BLOCKED",
        },
        {
            "event": "Domain admin credentials extracted",
            "tactic": "Credential Access",
            "technique": "T1003.001",
            "status": "BYPASSED",
        },
        {
            "event": "C2 beacon established to external IP",
            "tactic": "Command and Control",
            "technique": "T1071.001",
            "status": "BLOCKED",
        },
        {
            "event": "SQL injection exploitation on {host}",
            "tactic": "Initial Access",
            "technique": "T1190",
            "status": "BYPASSED",
        },
        {
            "event": "File upload vulnerability exploited",
            "tactic": "Initial Access",
            "technique": "T1190",
            "status": "BYPASSED",
        },
        {
            "event": "Sensitive data exfiltration attempt",
            "tactic": "Exfiltration",
            "technique": "T1041",
            "status": "BLOCKED",
        },
        {
            "event": "PowerShell script block logging bypass",
            "tactic": "Defense Evasion",
            "technique": "T1562.001",
            "status": "BYPASSED",
        },
        {
            "event": "NTLM relay attack detected",
            "tactic": "Credential Access",
            "technique": "T1557.001",
            "status": "BLOCKED",
        },
        {
            "event": "SMB share enumeration completed",
            "tactic": "Discovery",
            "technique": "T1135",
            "status": "BYPASSED",
        },
        {
            "event": "Local admin password extraction",
            "tactic": "Credential Access",
            "technique": "T1003.002",
            "status": "BYPASSED",
        },
        {
            "event": "RDP session hijacking attempted",
            "tactic": "Lateral Movement",
            "technique": "T1563.002",
            "status": "BLOCKED",
        },
        {
            "event": "AS-REP roasting attack initiated",
            "tactic": "Credential Access",
            "technique": "T1558.004",
            "status": "BYPASSED",
        },
        {
            "event": "DCSync attack executed on DC",
            "tactic": "Credential Access",
            "technique": "T1003.006",
            "status": "BYPASSED",
        },
    ]

    base_time = datetime.now()

    for i, template in enumerate(event_templates):
        # Stagger event times back into recent history by variable minute increments
        event_time = base_time - timedelta(minutes=i * 2 + random.randint(0, 5))
        host = random.choice(HOSTS)
        user = random.choice(USERS)

        event_text = template["event"].format(host=host)

        entry = {
            "timestamp": event_time.strftime("%H:%M:%S"),
            "event": event_text,
            "detail": f"Host: {host}  User: {user}  {template['technique']}",
            "status": template["status"],
            "source": "CLIO",
        }
        events.append(entry)

    # Write to live feed via the bridge module
    bridge.write_live_feed(events)
    logger.info(f"Seeded {len(events)} events to live feed")
    return len(events)


def generate_scan_dataframe() -> pd.DataFrame:
    """Generates a comprehensive scan DataFrame with all required fields.

    Constructs a `pandas.DataFrame` filled with randomized but realistic
    vulnerability scan results. The data includes target hosts, services,
    CVSS scores, and descriptive details incorporating MITRE ATT&CK data.

    Args:
        None: Takes no arguments.

    Raises:
        ImportError: If the 'pandas' library is not available in the environment.

    Returns:
        pandas.DataFrame: A DataFrame containing the simulated scan findings.
    """
    findings = []

    # Generate a diverse set of findings with MITRE T-codes in Details
    all_findings = (
        [(f, "Critical") for f in CRITICAL_FINDINGS]
        + [(f, "High") for f in HIGH_FINDINGS]
        + [(f, "Medium") for f in MEDIUM_FINDINGS]
        + [(f, "Low") for f in LOW_FINDINGS]
    )

    # Use a subset to match the dashboard screenshot's 127 findings
    num_findings = min(127, len(all_findings) * 4)

    for i in range(num_findings):
        finding, severity = random.choice(all_findings)
        host = random.choice(HOSTS)
        service = random.choice(SERVICES)

        # Assign status with realistic distribution
        # Tested: 30%, Exploited: 10%, Blocked: 55%, Remediated: 5%
        status_roll = random.random()
        if status_roll < 0.30:
            status = "Tested"
        elif status_roll < 0.40:
            status = "Exploited"
        elif status_roll < 0.95:
            status = "Blocked"
        else:
            status = "Remediated"

        # Get a relevant MITRE technique for the Details field
        tactic = random.choice(list(MITRE_TECHNIQUES.keys()))
        technique = random.choice(MITRE_TECHNIQUES[tactic])

        # Generate CVSS scores loosely tied to severity mappings
        cvss_ranges = {
            "Critical": (9.0, 10.0),
            "High": (7.0, 8.9),
            "Medium": (4.0, 6.9),
            "Low": (0.1, 3.9),
            "Info": (0.0, 0.0),
        }
        cvss_min, cvss_max = cvss_ranges.get(severity, (0, 10))
        cvss = round(random.uniform(cvss_min, cvss_max), 1)
        cvss_v4 = round(cvss - random.uniform(0, 0.3), 1)  # Slight variance for v4

        # Generate detailed technical evidence with MITRE T-codes
        details = f"""MITRE ATT&CK: {technique[0]} ({technique[1]})
Tactic: {tactic}
Evidence: Network service scan detected vulnerability on port {random.randint(1, 65535)}/tcp
CVSS Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
Affected Service: {service}
Target Host: {host}
Testing Notes: Vulnerability confirmed via automated and manual testing."""

        findings.append(
            {
                "Host": host,
                "Port": f"{random.choice(['80', '443', '445', '22', '3389', '8080', '3306', '5432'])}/tcp",
                "Service": service,
                "Finding": finding,
                "Severity": severity,
                "CVSS": str(cvss),
                "CVSS_v4": str(cvss_v4),
                "Details": details,
                "Status": status,
            }
        )

    return pd.DataFrame(findings)


def save_scan_data_for_testing() -> pd.DataFrame:
    """Saves scan data as a CSV for testing purposes.

    Calls `generate_scan_dataframe()` to produce scan findings and saves the
    resulting DataFrame to a CSV file located in the application's data directory.

    Args:
        None: Takes no arguments.

    Raises:
        OSError: If the target directory cannot be created or accessed.
        IOError: If writing to the CSV output path fails.

    Returns:
        pandas.DataFrame: The DataFrame that was saved to CSV.
    """
    df = generate_scan_dataframe()
    output_path = os.path.join(Config.DATA_DIR, "seeded_scan_data.csv")
    df.to_csv(output_path, index=False)
    logger.info(f"Saved scan data to {output_path} ({len(df)} findings)")
    return df


def main() -> int:
    """Provides the main execution entry point for the dashboard seeding script.

    Parses command-line arguments to determine seeding parameters (e.g., number
    of reports, whether to reset existing data) and orchestrates the seeding
    functions for reports, live feeds, and scan data.

    Args:
        None: Takes no arguments.

    Raises:
        SystemExit: Through argparse if invalid arguments are provided.
        Exception: If any of the underlying seeding processes fail.

    Returns:
        int: Exit status code (0 for success).
    """
    parser = argparse.ArgumentParser(
        description="Seed dashboard data for Project ASCENSION"
    )
    parser.add_argument(
        "--reports",
        type=int,
        default=100,
        help="Number of historical reports to generate",
    )
    parser.add_argument(
        "--reset", action="store_true", help="Clear existing data before seeding"
    )
    args = parser.parse_args()

    logger.info("=" * 60)
    logger.info("Project ASCENSION - Dashboard Data Seeding")
    logger.info("=" * 60)

    # Ensure directories exist
    Config.ensure_dirs()

    # Seed reports for Director Dashboard
    report_count = seed_reports(args.reports, args.reset)

    # Seed live feed for Pentest Dashboard
    event_count = seed_live_feed()

    # Generate and save scan data
    scan_df = save_scan_data_for_testing()

    logger.info("=" * 60)
    logger.info("Seeding Complete!")
    logger.info(f"  - Reports created: {report_count}")
    logger.info(f"  - Events created: {event_count}")
    logger.info(f"  - Scan findings: {len(scan_df)}")
    logger.info("=" * 60)
    logger.info("\nTo generate dashboards, run the Streamlit app:")
    logger.info("  streamlit run main.py")

    return 0


if __name__ == "__main__":
    sys.exit(main())
