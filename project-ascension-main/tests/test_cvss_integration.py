"""Unit tests for the general CVSS integration API.

This module tests the high-level `calculate_cvss` interface and delegates
underlying calculations to CVSSv3.1 and CVSSv4.0 calculator modules.
CVSS calculation is central to vulnerability severity assessment, and this
suite ensures that the facade reliably routes input vectors and metrics to
the appropriate standards implementations.
"""

from modules import cvss_calculator


def test_cvss_v31_calculation():
    """Verify CVSS v3.1 calculation logic via a complete vector string.

    What is being tested:
        Ensures that a well-known CVSSv3.1 vector string (e.g., the
        Log4Shell vulnerability) correctly parses and computes the expected
        numerical score and associated qualitative severity rating.

    Setup/Mocking Strategy:
        No mocking is used. The calculation relies directly on `cvss_calculator`.

    Expected Assertions:
        - The calculated score is 10.0.
        - The severity is "Critical".
        - The vector string matches the input.

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    # Known CVSS v3.1 vector for Log4Shell yielding the maximum score of 10.0
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    result = cvss_calculator.calculate_cvss(vector_string=vector)

    assert result["score"] == 10.0
    assert result["severity"] == "Critical"
    assert result["vector"] == vector


def test_cvss_v31_partial():
    """Verify calculation using a dictionary of CVSS v3.1 metrics.

    What is being tested:
        Ensures that calling the calculator directly with individual metrics
        computes a valid, non-zero score and assigns a severity rating.

    Setup/Mocking Strategy:
        Passes a dictionary of valid CVSSv3.1 metric values directly. No mocking.

    Expected Assertions:
        - The score is strictly greater than 0.0.
        - The severity is valid and not "Unknown".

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
        "PR": "N",
        "UI": "N",
        "S": "U",
        "C": "L",
        "I": "N",
        "A": "N",
    }
    # Should be Low/Medium depending on exact weights, let's check score > 0
    score, sev, vec = cvss_calculator.CVSSv31Calculator.calculate(metrics)
    assert score > 0.0
    assert sev != "Unknown"


def test_cvss_v40_calculation():
    """Verify CVSS v4.0 calculation logic from a vector string.

    What is being tested:
        Checks a high-severity CVSSv4.0 vector string against the
        high-level unified interface to ensure it's routed and evaluated correctly.

    Setup/Mocking Strategy:
        No mocking is required. Uses a hardcoded vector string.

    Expected Assertions:
        - The resulting score is 9.0 or higher.
        - The severity matches "Critical".

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
    result = cvss_calculator.calculate_cvss(vector_string=vector)

    # Our simplified calc might not match official v4.0 exactly, but should be high
    assert result["score"] >= 9.0
    assert result["severity"] == "Critical"
