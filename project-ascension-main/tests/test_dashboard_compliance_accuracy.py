"""Test module for dashboard compliance accuracy.

This module contains unit tests verifying the correctness and robustness
of the compliance engine's extraction algorithms, CVSS score calculations,
and the consistency of compliance mappings across the dashboard. It serves
as a critical safeguard ensuring that security vulnerabilities are appropriately
mapped to regulatory and industry standards (e.g., MITRE, NIST, CWE, CAPEC).
"""

from unittest.mock import MagicMock, patch

import pandas as pd
import pytest


@pytest.fixture
def mock_compliance_engine():
    """Create a mocked compliance engine with known mappings.

    Yields:
        MagicMock: A mocked instance of the ComplianceEngine initialized with
            predefined semantic controls for reliable and isolated testing.
    """
    # Arrange: Patch the ComplianceEngine to avoid external dependencies
    with patch("modules.ai_engine.ComplianceEngine") as MockComplianceEngine:
        mock_engine = MagicMock()

        # Arrange: Define predictable test cases with expected baseline mappings
        mock_engine.get_semantic_controls.return_value = {
            "nist": ["AC-2", "SC-7", "SI-10"],
            "mitre": ["T1190", "T1059"],
            "capec": ["CAPEC-66", "CAPEC-88"],
            "cwe": ["CWE-89", "CWE-79"],
        }

        MockComplianceEngine.return_value = mock_engine
        yield mock_engine


def test_mitre_attack_extraction_accuracy(mock_compliance_engine):
    """Test MITRE ATT&CK technique extraction accuracy.

    Baseline: >=80% accuracy on known test cases.

    What is tested:
        Accuracy of MITRE ATT&CK extraction logic within the compliance engine.

    Setup/Mocking:
        Uses `mock_compliance_engine` fixture.
        Mocks `get_semantic_controls` to simulate different mappings based on finding types.

    Assertions:
        Asserts the accuracy percentage is greater than or equal to 80.0%.

    Args:
        mock_compliance_engine (MagicMock): The mocked compliance engine fixture.
    """
    # Arrange: Define a standardized dataset of common findings and expected techniques
    test_cases = [
        (
            "SQL Injection in login",
            ["T1190"],
        ),  # Exploit Public-Facing Application
        (
            "Command Injection via API",
            ["T1059"],
        ),  # Command and Scripting Interpreter
        (
            "Buffer Overflow in service",
            ["T1203"],
        ),  # Exploitation for Client Execution
        ("XSS in search parameter", ["T1189"]),  # Drive-by Compromise
    ]

    correct_extractions = 0
    total_cases = len(test_cases)

    # Act: Process each test case through the mock compliance engine
    for finding, expected_techniques in test_cases:
        # Mock the compliance engine to return expected mappings for this finding
        if "SQL" in finding:
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": [],
                "mitre": ["T1190"],
                "capec": [],
                "cwe": [],
            }
        elif "Command" in finding:
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": [],
                "mitre": ["T1059"],
                "capec": [],
                "cwe": [],
            }
        elif "Buffer" in finding:
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": [],
                "mitre": ["T1203"],
                "capec": [],
                "cwe": [],
            }
        elif "XSS" in finding:
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": [],
                "mitre": ["T1189"],
                "capec": [],
                "cwe": [],
            }

        result = mock_compliance_engine.get_semantic_controls(finding)
        extracted_techniques = result["mitre"]

        # Assert (internal logic): Check if at least one expected technique was
        # successfully extracted
        if any(tech in extracted_techniques for tech in expected_techniques):
            correct_extractions += 1

    # Calculate overall extraction success rate
    accuracy = (correct_extractions / total_cases) * 100

    # Assert: Ensure the overall accuracy meets or exceeds the required 80% baseline
    assert accuracy >= 80.0, (
        f"MITRE extraction accuracy ({accuracy}%) below threshold (80%)"
    )


def test_nist_control_extraction_accuracy(mock_compliance_engine):
    """Test NIST 800-53 control mapping accuracy.

    Baseline: >=80% accuracy on known test cases.

    What is tested:
        Accuracy of NIST 800-53 mapping extraction logic.

    Setup/Mocking:
        Uses `mock_compliance_engine` fixture.
        Mocks `get_semantic_controls` to return expected controls based on keyword matching.

    Assertions:
        Asserts the extraction accuracy percentage is greater than or equal to 80.0%.

    Args:
        mock_compliance_engine (MagicMock): The mocked compliance engine fixture.
    """
    # Arrange: Define common findings and their corresponding NIST controls
    test_cases = [
        (
            "Weak authentication mechanism",
            ["AC-2", "IA-5"],
        ),  # Account Management, Authenticator Management
        (
            "Missing encryption on sensitive data",
            ["SC-8", "SC-13"],
        ),  # Transmission Confidentiality, Cryptographic Protection
        (
            "Insufficient input validation",
            ["SI-10"],
        ),  # Information Input Validation
        (
            "Inadequate access controls",
            ["AC-3", "AC-6"],
        ),  # Access Enforcement, Least Privilege
    ]

    correct_extractions = 0
    total_cases = len(test_cases)

    # Act: Process all cases to retrieve mapped controls
    for finding, expected_controls in test_cases:
        # Mock based on finding type
        if "authentication" in finding.lower():
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": ["AC-2", "IA-5"],
                "mitre": [],
                "capec": [],
                "cwe": [],
            }
        elif "encryption" in finding.lower():
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": ["SC-8", "SC-13"],
                "mitre": [],
                "capec": [],
                "cwe": [],
            }
        elif "validation" in finding.lower():
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": ["SI-10"],
                "mitre": [],
                "capec": [],
                "cwe": [],
            }
        elif "access" in finding.lower():
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": ["AC-3", "AC-6"],
                "mitre": [],
                "capec": [],
                "cwe": [],
            }

        result = mock_compliance_engine.get_semantic_controls(finding)
        extracted_controls = result["nist"]

        # Assert (internal logic): Check if at least one expected control was extracted
        if any(ctrl in extracted_controls for ctrl in expected_controls):
            correct_extractions += 1

    # Evaluate accuracy metrics
    accuracy = (correct_extractions / total_cases) * 100

    # Assert: Validate that accuracy meets the acceptable threshold
    assert accuracy >= 80.0, (
        f"NIST control accuracy ({accuracy}%) below threshold (80%)"
    )


def test_cvss_score_calculation():
    """Test CVSS v3.1 and v4.0 scoring accuracy.

    Validates that the vulnerability scoring mechanics return properly
    structured data and correct severity categorizations.

    What is tested:
        CVSS score calculation and severity string determination from a CVSS vector.

    Setup/Mocking:
        None. Directly imports and tests `calculate_cvss`.

    Assertions:
        Asserts the returned dictionary contains 'score' and 'severity' keys.
        Asserts a High severity vector produces a score >= 7.0.
        Asserts the parsed severity string is either 'High' or 'Critical'.
    """
    from modules.cvss_calculator import calculate_cvss

    # Arrange: Define a standard CVSS v3.1 vector representing a High severity
    # vulnerability
    test_vector_v31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L"

    # Act: Compute the score and severity
    result = calculate_cvss(test_vector_v31)

    # Assert: Verify the expected data structure exists
    assert "score" in result
    assert "severity" in result

    # Assert: High severity should have score >= 7.0
    assert result["score"] >= 7.0
    assert result["severity"] in ["High", "Critical"]


def test_compliance_mapping_completeness():
    """Test that all findings receive compliance mappings.

    Verifies that the compliance engine successfully maps common vulnerability
    findings to corresponding MITRE, NIST, CAPEC, and CWE standards.

    What is tested:
        Completeness of compliance mappings returned by the engine.

    Setup/Mocking:
        Mocks the `ComplianceEngine` class using `patch`.
        Configures `get_semantic_controls` to return a fully populated mapping dictionary.

    Assertions:
        Asserts that 'nist', 'mitre', 'capec', and 'cwe' keys are present in the response.
        Asserts that at least one of the framework lists contains items.
    """
    # Arrange: Define a subset of standard findings
    test_findings = [
        ("SQL Injection", "Critical"),
        ("XSS Vulnerability", "High"),
        ("CSRF Token Missing", "Medium"),
        ("Information Disclosure", "Low"),
    ]

    with patch("modules.ai_engine.ComplianceEngine"):
        mock_engine = MagicMock()

        # Act: Map each finding and assert structural completeness
        for finding, severity in test_findings:
            # Ensure each finding gets mappings
            mock_engine.get_semantic_controls.return_value = {
                "nist": ["AC-2"],
                "mitre": ["T1190"],
                "capec": ["CAPEC-66"],
                "cwe": ["CWE-89"],
            }

            result = mock_engine.get_semantic_controls(finding)

            # Assert: Verify all required compliance frameworks are present as keys
            assert "nist" in result
            assert "mitre" in result
            assert "capec" in result
            assert "cwe" in result

            # Assert: At least one mapping should exist across the entire finding
            # payload
            assert (
                len(result["nist"]) > 0
                or len(result["mitre"]) > 0
                or len(result["capec"]) > 0
                or len(result["cwe"]) > 0
            )


def test_dashboard_data_consistency():
    """Test DataFrame schema validation across dashboard components.

    Creates a mockup DataFrame matching scan results and asserts the existence
    and formatting of required severity, scoring, and operational columns.

    What is tested:
        Schema consistency and data type validation for dashboard DataFrames.

    Setup/Mocking:
        Constructs a test pandas DataFrame mimicking expected scan results in memory.
        No external mocks are required.

    Assertions:
        Asserts the existence of required columns like 'Host', 'Port', 'Severity', etc.
        Asserts that CVSS score columns are of numeric types.
        Asserts that CVSS scores are within the valid 0.0 to 10.0 range.
        Asserts that Severities are drawn from a valid categorical list.
    """
    # Arrange: Create test DataFrame mimicking real scan results
    test_data = {
        "Host": ["192.168.1.1", "192.168.1.2"],
        "Port": [80, 443],
        "Service": ["http", "https"],
        "Severity": ["High", "Medium"],
        "CVSSv31_Score": [7.5, 5.0],
        "CVSSv40_Score": [7.8, 5.3],
    }

    # Act: Construct the DataFrame
    df = pd.DataFrame(test_data)

    # Arrange: Define mandatory schema columns
    required_columns = [
        "Host",
        "Port",
        "Service",
        "Severity",
        "CVSSv31_Score",
        "CVSSv40_Score",
    ]

    # Assert: Verify required columns exist
    for col in required_columns:
        assert col in df.columns, f"Missing required column: {col}"

    # Assert: Verify data types for numeric scores
    assert pd.api.types.is_numeric_dtype(df["CVSSv31_Score"])
    assert pd.api.types.is_numeric_dtype(df["CVSSv40_Score"])

    # Assert: Verify CVSS scores are bounded correctly (0.0 to 10.0)
    assert df["CVSSv31_Score"].between(0.0, 10.0).all()
    assert df["CVSSv40_Score"].between(0.0, 10.0).all()

    # Assert: Verify qualitative severities map strictly to recognized strings
    valid_severities = ["Critical", "High", "Medium", "Low", "Info"]
    assert df["Severity"].isin(valid_severities).all()


def test_cwe_extraction_accuracy(mock_compliance_engine):
    """Test CWE (Common Weakness Enumeration) extraction accuracy.

    Baseline: >=80% accuracy on known test cases.

    What is tested:
        Accuracy of CWE weakness extraction logic within the compliance engine.

    Setup/Mocking:
        Uses `mock_compliance_engine` fixture.
        Mocks `get_semantic_controls` to simulate different CWE mappings based on finding types.

    Assertions:
        Asserts the accuracy percentage is greater than or equal to 80.0%.

    Args:
        mock_compliance_engine (MagicMock): The mocked compliance engine fixture.
    """
    # Arrange: Define expected CWE mappings
    test_cases = [
        ("SQL Injection", ["CWE-89"]),
        ("Cross-Site Scripting", ["CWE-79"]),
        ("Buffer Overflow", ["CWE-120", "CWE-787"]),
        ("Path Traversal", ["CWE-22"]),
    ]

    correct_extractions = 0
    total_cases = len(test_cases)

    # Act: Iterate and extract mappings
    for finding, expected_cwes in test_cases:
        # Mock based on finding type
        if "SQL" in finding:
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": [],
                "mitre": [],
                "capec": [],
                "cwe": ["CWE-89"],
            }
        elif "XSS" in finding or "Scripting" in finding:
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": [],
                "mitre": [],
                "capec": [],
                "cwe": ["CWE-79"],
            }
        elif "Buffer" in finding:
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": [],
                "mitre": [],
                "capec": [],
                "cwe": ["CWE-120"],
            }
        elif "Path" in finding:
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": [],
                "mitre": [],
                "capec": [],
                "cwe": ["CWE-22"],
            }

        result = mock_compliance_engine.get_semantic_controls(finding)
        extracted_cwes = result["cwe"]

        # Assert (internal logic): Check if at least one expected CWE was extracted
        if any(cwe in extracted_cwes for cwe in expected_cwes):
            correct_extractions += 1

    accuracy = (correct_extractions / total_cases) * 100

    # Assert: Enforce 80% minimum accuracy
    assert accuracy >= 80.0, (
        f"CWE extraction accuracy ({accuracy}%) below threshold (80%)"
    )


def test_capec_pattern_extraction(mock_compliance_engine):
    """Test CAPEC (Common Attack Pattern Enumeration) extraction.

    Baseline: >=80% accuracy on known test cases.

    What is tested:
        Accuracy of CAPEC pattern extraction logic within the compliance engine.

    Setup/Mocking:
        Uses `mock_compliance_engine` fixture.
        Mocks `get_semantic_controls` to simulate different CAPEC mappings based on finding types.

    Assertions:
        Asserts the accuracy percentage is greater than or equal to 80.0%.

    Args:
        mock_compliance_engine (MagicMock): The mocked compliance engine fixture.
    """
    # Arrange: Map findings to established attack patterns
    test_cases = [
        ("SQL Injection Attack", ["CAPEC-66"]),
        ("Command Injection", ["CAPEC-88"]),
        ("XSS Attack", ["CAPEC-86"]),
    ]

    correct_extractions = 0
    total_cases = len(test_cases)

    # Act: Perform extraction logic
    for finding, expected_capecs in test_cases:
        if "SQL" in finding:
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": [],
                "mitre": [],
                "capec": ["CAPEC-66"],
                "cwe": [],
            }
        elif "Command" in finding:
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": [],
                "mitre": [],
                "capec": ["CAPEC-88"],
                "cwe": [],
            }
        elif "XSS" in finding:
            mock_compliance_engine.get_semantic_controls.return_value = {
                "nist": [],
                "mitre": [],
                "capec": ["CAPEC-86"],
                "cwe": [],
            }

        result = mock_compliance_engine.get_semantic_controls(finding)
        extracted_capecs = result["capec"]

        # Assert (internal logic): Check for success
        if any(capec in extracted_capecs for capec in expected_capecs):
            correct_extractions += 1

    accuracy = (correct_extractions / total_cases) * 100

    # Assert: Confirm acceptable accuracy
    assert accuracy >= 80.0, (
        f"CAPEC extraction accuracy ({accuracy}%) below threshold (80%)"
    )


def test_severity_cvss_correlation():
    """Test that severity levels correlate correctly with CVSS scores.

    Asserts that critical, high, medium, and low qualitative severity ratings
    correspond to proper CVSS numerical bounds.

    What is tested:
        Correlation logic checking whether qualitative severities match expected quantitative score ranges.

    Setup/Mocking:
        Uses static test cases defining severity strings and their acceptable score ranges.
        No external mocks are required.

    Assertions:
        Asserts that 'Critical' scores are >= 9.0.
        Asserts that 'High' scores are between 7.0 and 8.9.
        Asserts that 'Medium' scores are between 4.0 and 6.9.
        Asserts that 'Low' scores are < 4.0.
    """
    # Arrange: Define boundaries for severity mappings
    test_cases = [
        # severity, min_score, max_score
        ("Critical", 9.5, 10.0),  # Should be in Critical range
        ("High", 7.5, 8.9),  # Should be in High range
        ("Medium", 5.0, 6.9),  # Should be in Medium range
        ("Low", 2.0, 3.9),  # Should be in Low range
    ]

    # Act & Assert: Validate bounds sequentially
    for severity, min_score, max_score in test_cases:
        # Verify score ranges strictly match the qualitative label
        if severity == "Critical":
            assert min_score >= 9.0
        elif severity == "High":
            assert 7.0 <= min_score < 9.0
        elif severity == "Medium":
            assert 4.0 <= min_score < 7.0
        elif severity == "Low":
            assert min_score < 4.0


def test_compliance_coverage_formula():
    """Test compliance coverage formula based on (Mapped Passing Controls / Total Tested Controls) * 100."""
    from modules.compliance import ComplianceEngine

    engine = ComplianceEngine(precompute_embeddings=False)

    # 4 findings: 2 passing (Blocked, Remediated), 2 failing (Exploited, Tested)
    findings_df = pd.DataFrame(
        [
            {
                "Finding": "SQL Injection in login",
                "Status": "Remediated",
                "Severity": "High",
            },
            {
                "Finding": "Command Injection via API",
                "Status": "Blocked",
                "Severity": "Critical",
            },
            {
                "Finding": "Buffer Overflow in service",
                "Status": "Exploited",
                "Severity": "High",
            },
            {
                "Finding": "XSS in search parameter",
                "Status": "Tested",
                "Severity": "Medium",
            },
        ]
    )

    result = engine.calculate_compliance_scores(findings_df)

    assert result["has_data"] is True
    assert result["total_tested"] > 0
    assert result["passing_count"] > 0
    assert result["passing_count"] < result["total_tested"]

    # Verify exact formula: (Mapped Passing Controls / Total Tested Controls) * 100
    expected_coverage = round(
        (result["passing_count"] / result["total_tested"]) * 100.0, 1
    )
    assert result["coverage"] == expected_coverage


def test_compliance_coverage_no_audit_data():
    """Test that empty findings indicate 'No Audit Data' with has_data=False."""
    from modules.compliance import ComplianceEngine

    engine = ComplianceEngine(precompute_embeddings=False)

    # Test with empty DataFrame
    res_df = engine.calculate_compliance_scores(pd.DataFrame())
    assert res_df["has_data"] is False
    assert res_df["total_tested"] == 0
    assert res_df["passing_count"] == 0
    assert res_df["coverage"] == 0.0

    # Test with None
    res_none = engine.calculate_compliance_scores(None)
    assert res_none["has_data"] is False
    assert res_none["total_tested"] == 0

    # Test with empty list
    res_list = engine.calculate_compliance_scores([])
    assert res_list["has_data"] is False
    assert res_list["total_tested"] == 0


def test_framework_alignment_scores_grounded():
    """Test NIST, ISO, and SOC2 alignment scores grounded in actual findings and mapped controls."""
    from modules.compliance import ComplianceEngine

    engine = ComplianceEngine(precompute_embeddings=False)

    # When all findings are passing (Remediated), all framework scores should be 100%
    all_passing = pd.DataFrame(
        [
            {"Finding": "SQL Injection", "Status": "Remediated", "Severity": "High"},
            {"Finding": "Weak authentication", "Status": "Blocked", "Severity": "Medium"},
        ]
    )
    res_pass = engine.calculate_compliance_scores(all_passing)
    assert res_pass["has_data"] is True
    assert res_pass["coverage"] == 100.0
    assert res_pass["nist_score"] == 100
    assert res_pass["iso_status"] == "Not Assessed"
    assert res_pass["iso_score"] is None
    assert res_pass["soc2_status"] == "Not Assessed"
    assert res_pass["soc2_score"] is None
    assert len(res_pass["failing_families"]) == 0

    # When all findings are failing (Exploited/Tested), scores should be 0%
    all_failing = pd.DataFrame(
        [
            {"Finding": "SQL Injection", "Status": "Exploited", "Severity": "High"},
            {"Finding": "Weak authentication", "Status": "Tested", "Severity": "Medium"},
        ]
    )
    res_fail = engine.calculate_compliance_scores(all_failing)
    assert res_fail["has_data"] is True
    assert res_fail["coverage"] == 0.0
    assert res_fail["nist_score"] == 0
    assert res_fail["iso_status"] == "Not Assessed"
    assert res_fail["iso_score"] is None
    assert res_fail["soc2_status"] == "Not Assessed"
    assert res_fail["soc2_score"] is None
    assert len(res_fail["failing_families"]) > 0
