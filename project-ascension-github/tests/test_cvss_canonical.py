"""Canonical tests for CVSS v3.1 and CVSS v4.0 calculators.

Validates exact scores against official FIRST specifications and canonical vectors.
Validates strict vector rejection rules: duplicates, unknown metrics, invalid ordering,
trailing garbage, and whitespace.
Validates that values converted from v3.1 are labeled 'estimated', never 'calculated CVSS v4'.
"""

import pytest
from modules.cvss_calculator import (
    CVSSv31Calculator,
    CVSSv4Calculator,
    calculate_cvss,
    estimate_cvss_from_severity,
    validate_cvss_vector,
)


# --- CANONICAL FIRST CVSS v4.0 VECTORS AND AUTHORITATIVE SCORES ---
CANONICAL_V4_VECTORS = [
    # Maximum Base Score (Critical)
    (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        10.0,
        "Critical",
    ),
    # High Vulnerable System impact with No Subsequent impact
    (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        9.3,
        "Critical",
    ),
    # Network attack with Privileges Required: Low
    (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        8.6,
        "High",
    ),
    # Mixed impact with Attack Vector Network
    (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N",
        8.8,
        "High",
    ),
    # Adjacent Network attack with low integrity impact
    (
        "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
        5.3,
        "Medium",
    ),
    # Network attack with Low privileges and Low CIA impact
    (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
        5.3,
        "Medium",
    ),
    # Physical vector, high complexity, active user interaction
    (
        "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
        1.0,
        "Low",
    ),
    # Zero impact across all components
    (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
        0.0,
        "None",
    ),
]


@pytest.mark.parametrize("vector, expected_score, expected_severity", CANONICAL_V4_VECTORS)
def test_canonical_cvss_v4_authoritative_scores(vector, expected_score, expected_severity):
    """Test official FIRST CVSS v4.0 canonical vectors against authoritative expected scores."""
    # Test via validate_cvss_vector
    is_valid, ver, err = validate_cvss_vector(vector)
    assert is_valid is True, f"Valid vector rejected: {err}"
    assert ver == "4.0"

    # Test via calculate_from_vector
    score, sev, vec = CVSSv4Calculator.calculate_from_vector(vector)
    assert score == expected_score, f"Expected {expected_score}, got {score} for {vector}"
    assert sev == expected_severity, f"Expected {expected_severity}, got {sev} for {vector}"

    # Test via calculate_cvss convenience function
    res = calculate_cvss(vector_string=vector)
    assert res["score"] == expected_score
    assert res["severity"] == expected_severity
    assert res["score_type"] == "calculated"
    assert res["is_estimated"] is False


# --- CANONICAL CVSS v3.1 VECTORS AND EXACT EXPECTED SCORES ---
CANONICAL_V31_VECTORS = [
    (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        9.8,
        "Critical",
    ),
    (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        10.0,
        "Critical",
    ),
    (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        8.1,
        "High",
    ),
    (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
        5.4,
        "Medium",
    ),
    (
        "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
        1.8,
        "Low",
    ),
    (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        0.0,
        "None",
    ),
]


@pytest.mark.parametrize("vector, expected_score, expected_severity", CANONICAL_V31_VECTORS)
def test_canonical_cvss_v31_exact_scores(vector, expected_score, expected_severity):
    """Test CVSS v3.1 vectors against exact mathematical expected scores."""
    is_valid, ver, err = validate_cvss_vector(vector)
    assert is_valid is True, f"Valid v3.1 vector rejected: {err}"
    assert ver == "3.1"

    metrics = CVSSv31Calculator.parse_vector(vector)
    score, sev, vec = CVSSv31Calculator.calculate(metrics)
    assert score == expected_score, f"Expected {expected_score}, got {score} for {vector}"
    assert sev == expected_severity, f"Expected {expected_severity}, got {sev} for {vector}"


# --- VECTOR REJECTION TESTS: INVALID CONTENT, DUPLICATES, OUT-OF-ORDER, TRAILING GARBAGE ---
INVALID_VECTORS = [
    # Trailing garbage after complete v4 vector
    (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/GARBAGE",
        "trailing metric segment",
    ),
    # Trailing garbage text with space
    (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H trailing_content",
        "whitespace",
    ),
    # Duplicate metric (AV specified twice)
    (
        "CVSS:4.0/AV:N/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "Duplicate metric",
    ),
    # Out of standard order (AC before AV)
    (
        "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "Invalid metric ordering",
    ),
    # Unknown metric name
    (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/FOO:BAR",
        "Unknown metric",
    ),
    # Missing mandatory base metric (SA missing)
    (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H",
        "Missing mandatory",
    ),
    # Trailing forward slash
    (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/",
        "trailing metric segment",
    ),
    # Double forward slash in body
    (
        "CVSS:4.0/AV:N//AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "trailing metric segment",
    ),
    # Invalid metric value for AV
    (
        "CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "Invalid CVSS v4.0 vector format",
    ),
    # v3.1 with trailing garbage
    (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/TRAILING",
        "trailing metric segment",
    ),
    # v3.1 out of order (PR before AC)
    (
        "CVSS:3.1/AV:N/PR:N/AC:L/UI:N/S:U/C:H/I:H/A:H",
        "Invalid metric ordering",
    ),
    # v3.1 duplicate metric
    (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/C:H",
        "Duplicate metric",
    ),
    # Unknown version prefix
    (
        "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:N/A:N",
        "Unknown CVSS version",
    ),
]


@pytest.mark.parametrize("invalid_vector, expected_err_fragment", INVALID_VECTORS)
def test_vector_rejection_rules(invalid_vector, expected_err_fragment):
    """Test that malformed, unanchored, duplicate, and out-of-order vectors are rejected."""
    is_valid, ver, err = validate_cvss_vector(invalid_vector)
    assert is_valid is False, f"Expected vector to be rejected: {invalid_vector}"
    assert expected_err_fragment.lower() in err.lower(), (
        f"Expected error fragment '{expected_err_fragment}' in '{err}'"
    )


# --- CONVERSION LABELING TESTS ---
def test_v31_conversion_labeled_as_estimated():
    """Verify that values converted from v3.1 are labeled 'estimated', never 'calculated CVSS v4'."""
    v31_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    result = calculate_cvss(vector_string=v31_vector)

    assert result["version"] == "3.1"
    assert result["score_type"] == "calculated"
    assert "v4_estimate" in result

    v4_est = result["v4_estimate"]
    assert v4_est["is_estimated"] is True
    assert v4_est["score_type"] == "estimated"
    assert v4_est["label"] == "estimated"
    assert "calculated CVSS v4" not in str(v4_est.get("label", ""))
    assert "calculated CVSS v4" not in str(v4_est.get("score_type", ""))


def test_severity_fallback_labeled_as_estimated():
    """Verify that fallback severity-to-CVSS mappings are labeled as estimated."""
    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        res = estimate_cvss_from_severity(sev)
        assert res["label"] == "estimated"
        assert res["is_estimated"] is True
        assert res["v31_score_type"] == "estimated"
        assert res["v40_score_type"] == "estimated"
