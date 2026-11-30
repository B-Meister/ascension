"""
Module: test_reporting_xss

This module provides comprehensive unit tests to ensure that the report generation
functionality effectively mitigates Cross-Site Scripting (XSS) vulnerabilities.
It verifies that user-supplied input strings, which could potentially contain malicious
HTML or JavaScript payloads, are properly sanitized and escaped before being injected
into the generated HTML documentation. This aligns with secure software development
principles by enforcing output encoding.

Test Functions:
    test_html_report_xss_prevention: Validates that malicious XSS payloads are properly escaped.
"""

from modules.reporting import generate_html_doc


def test_html_report_xss_prevention() -> None:
    """
    Verifies that the HTML report generator correctly escapes malicious input
    to prevent Cross-Site Scripting (XSS).

    What is being tested:
        Validates that user-supplied input strings, potentially containing malicious
        HTML/JS, are properly sanitized and HTML-encoded before injection.

    Setup/Mocking Strategy:
        Defines an array of malicious inputs representing various XSS attack vectors
        (e.g., script tags, iframe injections, javascript pseudo-protocols).
        Invokes the actual `generate_html_doc` renderer.

    Expected Assertions:
        - Asserts that none of the raw attack vectors bypassed the sanitization.
        - Asserts that dangerous characters were converted to HTML entities
          (e.g., `<script>` to `&lt;script&gt;`).

    Returns:
        None

    Raises:
        AssertionError: If any of the provided malicious tags are found unescaped.
    """
    # Define malicious inputs representing various XSS attack vectors.
    # We include standard script injection, image onerror event handlers,
    # javascript pseudo-protocols, and iframe injections to cover multiple contexts.
    malicious_finding = "<script>alert('XSS')</script>"
    malicious_content = """
# Header with <img src=x onerror=alert(1)>
- List item with <a href="javascript:alert(1)">Click me</a>
**Bold text with <script>console.log('pwned')</script>**
Normal text with <iframe src="http://evil.com"></iframe>
    """
    malicious_program = "\"><script>alert('Program XSS')</script>"
    malicious_contract = "\"><script>alert('Contract XSS')</script>"

    # Generate the report using the vulnerable-looking inputs.
    # The `generate_html_doc` function is expected to apply proper output encoding.
    buffer = generate_html_doc(
        content=malicious_content,
        finding=malicious_finding,
        severity="Critical",
        program_name=malicious_program,
        contract_id=malicious_contract,
    )

    # Decode the resulting BytesIO or StringIO buffer to evaluate the raw HTML string.
    html_output = buffer.getvalue().decode("utf-8")

    # Assertions block 1: Negative Security Checks
    # Verify that none of the raw attack vectors bypassed the sanitization phase.
    assert "<script>alert('XSS')</script>" not in html_output
    assert "<img src=x onerror=alert(1)>" not in html_output
    assert '<a href="javascript:alert(1)">' not in html_output
    assert "<script>console.log('pwned')</script>" not in html_output
    assert '<iframe src="http://evil.com">' not in html_output
    assert "\"><script>alert('Program XSS')</script>" not in html_output

    # Assertions block 2: Positive Escaping Checks
    # Verify that the dangerous characters have been converted to their harmless
    # HTML entity equivalents (e.g., `<` becomes `&lt;`).
    assert (
        "&lt;script&gt;alert(&#x27;XSS&#x27;)&lt;/script&gt;" in html_output
        or "&lt;script&gt;alert('XSS')&lt;/script&gt;" in html_output
    )
    # Different sanitization libraries may handle single quotes differently
    # (some use &#x27; and others leave ' untouched if not in an attribute context),
    # so we primarily focus on verifying that the tags themselves are neutralized.
    assert "&lt;script&gt;" in html_output
    assert "&lt;img" in html_output
    assert "&lt;iframe" in html_output
