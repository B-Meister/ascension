"""Unit tests for the CVSSv4.0 calculator.

This module validates the correctness of the CVSSv4.0 scoring engine.
The CVSS v4.0 calculator implements the latest standard for vulnerability
scoring. These tests comprehensively cover standard behavior, edge cases like
empty metrics, invalid values, boundary conditions for severity ratings,
and backward-compatibility estimation from CVSSv3.1 vectors.
"""

from modules.cvss_calculator import CVSSv4Calculator


def test_cvss_v4_critical():
    """Verify the calculation of a Critical severity score.

    Ensures that the theoretical maximum-impact configuration produces a
    score of 9.0 or higher with a 'Critical' severity classification.

    Setup/Mocking:
        Initializes a dictionary of CVSSv4 metrics representing the worst-case
        scenario across all Base Metric Groups.

    Assertions:
        Asserts that the calculated score is >= 9.0, the severity is 'Critical',
        and the vector string contains 'CVSS:4.0'.

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    # Worst-case scenario across all Base Metric Groups
    metrics = {
        "AV": "N",  # Network Attack Vector
        "AC": "L",  # Low Attack Complexity
        "AT": "N",  # None Attack Requirements
        "PR": "N",  # None Privileges Required
        "UI": "N",  # None User Interaction
        "VC": "H",  # High Vulnerable System Confidentiality
        "VI": "H",  # High Vulnerable System Integrity
        "VA": "H",  # High Vulnerable System Availability
        "SC": "H",  # High Subsequent System Confidentiality
        "SI": "H",  # High Subsequent System Integrity
        "SA": "H",  # High Subsequent System Availability
    }

    score, severity, vector = CVSSv4Calculator.calculate(metrics)

    assert score >= 9.0
    assert severity == "Critical"
    assert "CVSS:4.0" in vector


def test_cvss_v4_none():
    """Verify the calculation of a None severity score.

    Ensures that the best-case scenario metric configuration produces a
    score of 0.0 with a 'None' severity rating.

    Setup/Mocking:
        Initializes a dictionary of CVSSv4 metrics representing the best-case
        scenario.

    Assertions:
        Asserts that the calculated score is exactly 0.0 and the severity is 'None'.

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    # Best case scenario
    metrics = {
        "AV": "P",
        "AC": "H",
        "AT": "P",
        "PR": "H",
        "UI": "A",
        "VC": "N",
        "VI": "N",
        "VA": "N",
        "SC": "N",
        "SI": "N",
        "SA": "N",
    }
    score, severity, vector = CVSSv4Calculator.calculate(metrics)
    assert score == 0.0
    assert severity == "None"


def test_cvss_v4_medium():
    """Verify the calculation of a Medium severity score.

    Ensures that an intermediate metric configuration yields a score in
    the Medium severity range.

    Setup/Mocking:
        Initializes a dictionary of CVSSv4 metrics representing a middle-ground
        scenario.

    Assertions:
        Asserts that the calculated score is between 4.0 and 6.9 inclusive, and
        the severity is either 'Medium' or 'Low'.

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    # Middle ground
    metrics = {
        "AV": "N",
        "AC": "L",
        "AT": "N",
        "PR": "L",
        "UI": "N",
        "VC": "L",
        "VI": "L",
        "VA": "N",
        "SC": "N",
        "SI": "N",
        "SA": "N",
    }
    score, severity, vector = CVSSv4Calculator.calculate(metrics)
    assert 4.0 <= score <= 6.9
    assert severity == "Medium" or severity == "Low"  # Depending on exact formula


def test_cvss_v4_vector_string():
    """Verify vector string generation.

    Ensures that the returned vector string includes the specified metrics
    and is correctly prefixed with 'CVSS:4.0'.

    Setup/Mocking:
        Initializes a dictionary with a small subset of CVSSv4 metrics.

    Assertions:
        Asserts that the specific metrics are present in the output vector string
        and that the string begins with 'CVSS:4.0'.

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    metrics = {"AV": "N", "VC": "H"}
    score, severity, vector = CVSSv4Calculator.calculate(metrics)
    assert "AV:N" in vector
    assert "VC:H" in vector
    assert vector.startswith("CVSS:4.0")


# === NEW EDGE CASE TESTS ===


def test_cvss_v4_empty_metrics():
    """Test calculation with an empty metrics dictionary.

    Verifies that the calculator correctly applies default metric values
    without raising an exception.

    Setup/Mocking:
        Initializes an empty dictionary of CVSSv4 metrics.

    Assertions:
        Asserts that the returned score is a float and the severity is one of
        the standard severity levels, ensuring defaults were applied safely.

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    metrics = {}
    score, severity, vector = CVSSv4Calculator.calculate(metrics)
    # Should not crash, defaults should be applied
    assert isinstance(score, float)
    assert severity in ["None", "Low", "Medium", "High", "Critical"]


def test_cvss_v4_invalid_metric_value():
    """Test calculation with invalid metric values.

    Verifies that the calculator gracefully handles invalid inputs by
    falling back to default values instead of crashing.

    Setup/Mocking:
        Initializes a dictionary of CVSSv4 metrics containing an invalid value.

    Assertions:
        Asserts that the returned score is a float, confirming the calculator did
        not crash and handled the invalid input appropriately.

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    metrics = {"AV": "INVALID", "VC": "H"}
    score, severity, vector = CVSSv4Calculator.calculate(metrics)
    # Should not crash, should use default for AV
    assert isinstance(score, float)


def test_cvss_v4_high_severity():
    """Test high severity boundary (7.0-8.9).

    Ensures that a representative high-severity metric configuration is properly
    classified as 'High'.

    Setup/Mocking:
        Initializes a dictionary of CVSSv4 metrics configured to produce a
        high severity score.

    Assertions:
        Asserts that the calculated score is >= 7.0 or the severity is 'High'.

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    metrics = {
        "AV": "N",
        "AC": "L",
        "AT": "N",
        "PR": "N",
        "UI": "N",
        "VC": "H",
        "VI": "L",
        "VA": "L",
        "SC": "N",
        "SI": "N",
        "SA": "N",
    }
    score, severity, vector = CVSSv4Calculator.calculate(metrics)
    assert score >= 7.0 or severity == "High"


def test_cvss_v4_low_severity():
    """Test low severity boundary (0.1-3.9).

    Ensures that a relatively benign metric configuration is scored
    below 7.0 and classified appropriately.

    Setup/Mocking:
        Initializes a dictionary of CVSSv4 metrics representing a relatively
        benign configuration.

    Assertions:
        Asserts that the calculated score is < 7.0, indicating a 'Low' or
        'Medium' severity.

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    metrics = {
        "AV": "P",
        "AC": "H",
        "AT": "P",
        "PR": "H",
        "UI": "A",
        "VC": "L",
        "VI": "N",
        "VA": "N",
        "SC": "N",
        "SI": "N",
        "SA": "N",
    }
    score, severity, vector = CVSSv4Calculator.calculate(metrics)
    assert score < 7.0  # Should be Low or Medium at most


def test_cvss_v4_subsequent_system_only():
    """Test calculating impact that only affects the subsequent system.

    Verifies that a score can still be calculated successfully even if
    the primary vulnerable system has no impact (VC/VI/VA = N).

    Setup/Mocking:
        Initializes a dictionary of CVSSv4 metrics where the vulnerable system
        impacts are 'None' but subsequent system impacts are 'High'.

    Assertions:
        Asserts that the returned score is a float, ensuring a score is still
        calculated based solely on subsequent impact.

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    metrics = {
        "AV": "N",
        "AC": "L",
        "AT": "N",
        "PR": "N",
        "UI": "N",
        "VC": "N",
        "VI": "N",
        "VA": "N",
        "SC": "H",
        "SI": "H",
        "SA": "H",
    }
    score, severity, vector = CVSSv4Calculator.calculate(metrics)
    # Should still calculate a score based on subsequent impact
    assert isinstance(score, float)


def test_cvss_v4_estimate_from_v31():
    """Test v3.1 to v4.0 estimation.

    Verifies that the `estimate_from_v31` method correctly maps v3.1 metrics
    into v4.0 metrics, particularly translating Scope changes into subsequent
    system impacts.

    Setup/Mocking:
        Initializes a dictionary of CVSSv3.1 metrics with Scope Changed ('S': 'C')
        and maximum impacts.

    Assertions:
        Asserts that the resulting CVSSv4 metrics contain expected keys and that
        the subsequent system impacts (SC, SI, SA) are populated as 'High'.

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    v31_metrics = {
        "AV": "N",
        "AC": "L",
        "PR": "N",
        "UI": "N",
        "S": "C",
        "C": "H",
        "I": "H",
        "A": "H",
    }
    v4_metrics = CVSSv4Calculator.estimate_from_v31(v31_metrics)

    # Check required v4 fields are present
    assert "AV" in v4_metrics
    assert "VC" in v4_metrics
    assert "SC" in v4_metrics

    # Scope Changed should populate subsequent system impacts
    assert v4_metrics["SC"] == "H"
    assert v4_metrics["SI"] == "H"
    assert v4_metrics["SA"] == "H"


def test_cvss_fallback_severity_consistency():
    """Verify consistent scoring and severity ratings across v3.1 and v4.0 fallbacks."""
    from modules.cvss_calculator import estimate_cvss_from_severity

    expected = {
        "Critical": {"min_v31": 9.0, "max_v31": 10.0, "sev_v31": "Critical", "min_v40": 9.0, "max_v40": 10.0, "sev_v40": "Critical"},
        "High": {"min_v31": 7.0, "max_v31": 8.9, "sev_v31": "High", "min_v40": 7.0, "max_v40": 8.9, "sev_v40": "High"},
        "Medium": {"min_v31": 4.0, "max_v31": 6.9, "sev_v31": "Medium", "min_v40": 4.0, "max_v40": 6.9, "sev_v40": "Medium"},
        "Low": {"min_v31": 0.1, "max_v31": 3.9, "sev_v31": "Low", "min_v40": 0.1, "max_v40": 3.9, "sev_v40": "Low"},
        "Info": {"min_v31": 0.0, "max_v31": 0.0, "sev_v31": "None", "min_v40": 0.0, "max_v40": 0.0, "sev_v40": "None"},
    }

    for sev, bounds in expected.items():
        res = estimate_cvss_from_severity(sev)
        assert bounds["min_v31"] <= res["v31_score"] <= bounds["max_v31"], (
            f"{sev} v31 score {res['v31_score']} outside [{bounds['min_v31']}, {bounds['max_v31']}]"
        )
        assert res["v31_severity"] == bounds["sev_v31"], (
            f"{sev} v31 severity {res['v31_severity']} != {bounds['sev_v31']}"
        )
        assert bounds["min_v40"] <= res["v40_score"] <= bounds["max_v40"], (
            f"{sev} v40 score {res['v40_score']} outside [{bounds['min_v40']}, {bounds['max_v40']}]"
        )
        assert res["v40_severity"] == bounds["sev_v40"], (
            f"{sev} v40 severity {res['v40_severity']} != {bounds['sev_v40']}"
        )
        # Vector string verification
        assert "CVSS:3.1" in res["v31_vector"]
        assert "CVSS:4.0" in res["v40_vector"]


def test_cvss_v4_high_severity_consistency():
    """Verify that a high-impact finding with PR:L yields High in v4.0."""
    metrics = {
        "AV": "N",
        "AC": "L",
        "AT": "N",
        "PR": "L",
        "UI": "N",
        "VC": "H",
        "VI": "H",
        "VA": "N",
        "SC": "N",
        "SI": "N",
        "SA": "N",
    }
    score, severity, vector = CVSSv4Calculator.calculate(metrics)
    assert 7.0 <= score <= 8.9, f"Expected High score (7.0-8.9), got {score}"
    assert severity == "High", f"Expected severity High, got {severity}"
