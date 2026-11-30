"""
Comprehensive unit tests for modules/cvss_calculator.py.
Validates CVSS v3.1 and v4.0 calculators, parsing, boundary conditions,
scope change calculations, estimation, and vector validation.
"""

from modules.cvss_calculator import (
    CVSSv31Calculator,
    CVSSv4Calculator,
    severity_from_score,
    validate_cvss_vector,
)


def test_severity_from_score_boundaries():
    """Test score-to-severity mapping for all boundary thresholds."""
    assert severity_from_score(0.0) == "None"
    assert severity_from_score(0.1) == "Low"
    assert severity_from_score(3.9) == "Low"
    assert severity_from_score(4.0) == "Medium"
    assert severity_from_score(6.9) == "Medium"
    assert severity_from_score(7.0) == "High"
    assert severity_from_score(8.9) == "High"
    assert severity_from_score(9.0) == "Critical"
    assert severity_from_score(10.0) == "Critical"


def test_validate_cvss_vector_all_cases():
    """Test vector format validation for v3.1, v4.0, and malformed vectors."""
    # Valid v3.1
    v31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    valid, ver, err = validate_cvss_vector(v31)
    assert valid and ver == "3.1"

    # Valid v4.0
    v40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    valid, ver, err = validate_cvss_vector(v40)
    assert valid and ver == "4.0"

    # Malformed prefix
    bad_prefix = "CVSS:2.0/AV:N"
    valid, ver, err = validate_cvss_vector(bad_prefix)
    assert not valid

    # Empty string
    valid, ver, err = validate_cvss_vector("")
    assert not valid


def test_cvss_v31_parse_vector_invalid_inputs():
    """Test v3.1 vector parsing error paths."""
    # Not starting with CVSS:3
    res = CVSSv31Calculator.parse_vector("INVALID_PREFIX")
    assert res == {}

    # Empty string
    assert CVSSv31Calculator.parse_vector("") == {}


def test_cvss_v31_calculate_scope_changed():
    """Test v3.1 calculation when Scope is Changed (S:C)."""
    metrics = {
        "AV": "N",
        "AC": "L",
        "PR": "L",
        "UI": "R",
        "S": "C",  # Scope changed
        "C": "H",
        "I": "H",
        "A": "H",
    }
    score, sev, vector = CVSSv31Calculator.calculate(metrics)
    assert score >= 8.0
    assert "S:C" in vector
    assert sev in ("High", "Critical")


def test_cvss_v31_calculate_from_parsed_vector():
    """Test parsing a vector and calculating base score."""
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    metrics = CVSSv31Calculator.parse_vector(vector)
    score, sev, vec = CVSSv31Calculator.calculate(metrics)
    assert score == 9.8
    assert sev == "Critical"


def test_cvss_v40_calculate_from_vector():
    """Test calculating CVSS v4.0 from valid and invalid vector strings."""
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    score, sev, vec = CVSSv4Calculator.calculate_from_vector(vector)
    assert score >= 9.0
    assert sev == "Critical"

    # Invalid vector string
    score_bad, sev_bad, err = CVSSv4Calculator.calculate_from_vector("CVSS:4.0/AV:INVALID")
    assert score_bad == 0.0
    assert sev_bad == "Unknown"


def test_cvss_v40_estimate_from_v31_edge_cases():
    """Test v4 estimation from v3.1 with Scope Changed and modified Privileges."""
    v31_scope_changed = {
        "AV": "N",
        "AC": "H",
        "PR": "H",
        "UI": "R",
        "S": "C",
        "C": "H",
        "I": "L",
        "A": "N",
    }
    v4 = CVSSv4Calculator.estimate_from_v31(v31_scope_changed)
    assert v4["SC"] == "H"
    assert v4["SI"] == "L"
    assert v4["AT"] == "P"  # AC:H maps to AT:P or similar heuristic

    v31_unchanged = {
        "AV": "L",
        "AC": "L",
        "PR": "N",
        "UI": "N",
        "S": "U",
        "C": "N",
        "I": "N",
        "A": "N",
    }
    v4_unchanged = CVSSv4Calculator.estimate_from_v31(v31_unchanged)
    assert v4_unchanged["SC"] == "N"
    assert v4_unchanged["SI"] == "N"
