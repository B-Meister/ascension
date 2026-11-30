"""
Provides schema validation and definition for scan data DataFrames in ASCENSION.

This module defines and enforces the standard DataFrame schema for scan data.
All parsers must output DataFrames conforming to the SCAN_DATA_SCHEMA. It also
defines constants for runtime and timeline columns, acting as a single source of
truth for data normalization across disparate security tools. This ensures that
downstream components can rely on a consistent, predictable data structure.
"""

import hashlib
from typing import Any, Optional, Tuple, Union

import pandas as pd

from modules.logger import get_logger

logger = get_logger("ascension.schema")

# Define the expected schema for scan data from parsers
# These columns MUST be present in all parser output DataFrames
SCAN_DATA_SCHEMA = {
    "Host": str,  # IP address or hostname
    "Port": str,  # Port/protocol (e.g., "445/tcp")
    "Service": str,  # Service name (e.g., "smb", "http")
    "Finding": str,  # Vulnerability name or CVE
    "Severity": str,  # "Critical", "High", "Medium", "Low", "Info"
    "CVSS": str,  # CVSS v3.1 score (or "N/A", "TBD", "0.0")
    "CVSS_v4": str,  # CVSS v4.0 score (auto-calculated if missing)
    "Details": str,  # Technical evidence (includes CVSS vectors, NSE output, etc.)
}

REQUIRED_COLUMNS = list(SCAN_DATA_SCHEMA.keys())

# Runtime columns added by the UI during scan processing
# These are NOT part of the parser output schema
# - Status: Tracking field for remediation workflow ("Tested", "Exploited", "Blocked", "Remediated")
# - Finding_ID: Stable identifier for finding tracking across UI operations
RUNTIME_COLUMNS = ["Status", "Finding_ID"]

# Extended columns for timeline correlation (optional, populated by extended parsers)
# These columns are NOT required by the base schema but are preserved if present.
# - Timestamp: ISO 8601 timestamp of when the event/finding occurred (e.g., "2024-01-15T10:30:00Z")
# - Source: Name of the tool that produced the finding (e.g., "Nmap", "Nuclei", "Metasploit")
# - Phase: MITRE ATT&CK-aligned engagement phase classification
TIMELINE_COLUMNS = ["Timestamp", "Source", "Phase"]

# Identity columns to maintain stable finding identity across re-scans and deduplication
# - Plugin_ID: Scanner plugin or rule identifier (e.g. Nessus plugin ID, ZAP plugin ID, NSE script ID)
IDENTITY_COLUMNS = ["Plugin_ID"]

# Valid engagement phases aligned with MITRE ATT&CK kill chain
VALID_PHASES = [
    "Reconnaissance",  # Information gathering, OSINT
    "Scanning",  # Port scanning, service enumeration
    "Enumeration",  # Deeper service/user/share enumeration
    "Exploitation",  # Active exploitation of vulnerabilities
    "Post-Exploitation",  # Actions after initial access (privesc, persistence)
    "Credential Access",  # Password cracking, hash dumping, token theft
    "Lateral Movement",  # Moving between hosts/networks
    "Collection",  # Data gathering from compromised systems
    "Exfiltration",  # Data exfiltration
    "Impact",  # Demonstrating impact (defacement, encryption, etc.)
]


def validate_scan_data(df: pd.DataFrame) -> pd.DataFrame:
    """Validates and enforces the schema for scan data DataFrames.

    Ensures all required columns exist and have the correct type (as much as
    pandas allows). Fills missing columns with appropriate default values.
    This guarantees that the DataFrame adheres to the structure defined in
    ``SCAN_DATA_SCHEMA``, providing stability for the broader application.

    Note: Runtime columns (like "Status") and timeline columns are preserved if
    present but not required. These runtime columns are typically added by the
    UI during scan processing, not by parsers.

    Args:
        df (pd.DataFrame): The input DataFrame generated from a parser.

    Returns:
        pd.DataFrame: A validated, normalized DataFrame with the correct schema
            (plus any runtime or timeline columns that were present).

    Raises:
        This function does not explicitly raise exceptions; it aggressively normalizes
        data types and missing values to ensure execution continuity.
    """
    if df.empty:
        return pd.DataFrame(columns=REQUIRED_COLUMNS)

    # Ensure all required columns exist, filling missing ones with defaults
    for col in REQUIRED_COLUMNS:
        if col not in df.columns:
            # Fill with appropriate defaults based on the column semantic
            if col == "CVSS":
                df[col] = "0.0"
            elif col == "CVSS_v4":
                df[col] = "0.0"
            elif col == "Severity":
                df[col] = "Info"
            else:
                df[col] = "Unknown"

    # Check for extra columns - warn only for non-runtime, non-timeline, non-identity columns
    extra_cols = [
        c
        for c in df.columns
        if c not in REQUIRED_COLUMNS
        and c not in RUNTIME_COLUMNS
        and c not in TIMELINE_COLUMNS
        and c not in IDENTITY_COLUMNS
    ]
    if extra_cols:
        logger.warning(
            f"Unexpected columns in scan data (will be dropped): {extra_cols}"
        )

    # Select required columns plus any runtime/timeline/identity columns that are present
    columns_to_keep = (
        REQUIRED_COLUMNS
        + [c for c in RUNTIME_COLUMNS if c in df.columns]
        + [c for c in TIMELINE_COLUMNS if c in df.columns]
        + [c for c in IDENTITY_COLUMNS if c in df.columns]
    )
    df = df[columns_to_keep].copy()

    # Enforce string type for all columns as they are text-heavy and expected
    # to be rendered directly in UI tables. This prevents type-mismatch errors
    # downstream when performing concatenations or UI formatting.
    for col in df.columns:
        df[col] = df[col].astype(str)

    # Normalize Severity values to canonical form
    # Parsers may produce variant spellings (e.g. "HIGH", "information", "CRITICAL")
    _severity_map = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Info",
        "informational": "Info",
        "information": "Info",
        "none": "Info",
        "unknown": "Info",
    }
    if "Severity" in df.columns:
        df["Severity"] = df["Severity"].apply(
            lambda s: (
                _severity_map.get(s.lower().strip(), s) if isinstance(s, str) else s
            )
        )

    return df


def compute_finding_identity(
    row: Union[pd.Series, dict[str, Any], Any],
    default_source: str = "Unknown",
) -> Tuple[str, str, str, str, str, str]:
    """Preserves stable finding identity using:
    (source, host, port, service, scanner/plugin ID, finding name).

    Avoids merging findings based solely on host + finding name.
    """
    if isinstance(row, dict):
        source = str(row.get("Source", default_source) or default_source).strip()
        host = str(row.get("Host", "") or "").strip()
        port = str(row.get("Port", "") or "").strip()
        service = str(row.get("Service", "") or "").strip()
        plugin_id = str(row.get("Plugin_ID", "") or "").strip()
        finding = str(row.get("Finding", "") or "").strip()
    elif hasattr(row, "get"):
        source = str(row.get("Source", default_source) or default_source).strip()
        host = str(row.get("Host", "") or "").strip()
        port = str(row.get("Port", "") or "").strip()
        service = str(row.get("Service", "") or "").strip()
        plugin_id = str(row.get("Plugin_ID", "") or "").strip()
        finding = str(row.get("Finding", "") or "").strip()
    else:
        source = str(getattr(row, "Source", default_source) or default_source).strip()
        host = str(getattr(row, "Host", "") or "").strip()
        port = str(getattr(row, "Port", "") or "").strip()
        service = str(getattr(row, "Service", "") or "").strip()
        plugin_id = str(getattr(row, "Plugin_ID", "") or "").strip()
        finding = str(getattr(row, "Finding", "") or "").strip()
    return (source, host, port, service, plugin_id, finding)


def compute_finding_id(
    row: Union[pd.Series, dict[str, Any], Any],
    default_source: str = "Unknown",
) -> str:
    """Generate a deterministic 16-character hexadecimal finding identifier."""
    identity = compute_finding_identity(row, default_source=default_source)
    raw = "|".join(identity)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def merge_scan_statuses(
    existing_df: Optional[pd.DataFrame],
    new_df: pd.DataFrame,
    default_status: str = "Tested",
) -> pd.DataFrame:
    """Merge remediation statuses from an existing scan DataFrame into newly parsed data.

    Avoids status merges based only on (Host, Finding). Instead, uses the stable
    6-tuple finding identity (Source, Host, Port, Service, Plugin_ID, Finding).
    """
    if new_df is None or new_df.empty:
        return pd.DataFrame() if new_df is None else new_df

    result = new_df.copy()
    if "Status" not in result.columns:
        result["Status"] = default_status

    if existing_df is None or existing_df.empty or "Status" not in existing_df.columns:
        return result

    status_map = {}
    for _, row in existing_df.iterrows():
        key = compute_finding_identity(row)
        status_val = row.get("Status")
        if status_val:
            status_map[key] = str(status_val)

    result["Status"] = result.apply(
        lambda r: status_map.get(
            compute_finding_identity(r),
            r.get("Status", default_status),
        ),
        axis=1,
    )
    return result
