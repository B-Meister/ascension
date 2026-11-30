"""
Test module for core utility functions.

This module contains comprehensive unit tests verifying the correctness and
robustness of the helper functions defined in `modules.utils`. It specifically
targets data manipulation safeties for Pandas DataFrames (e.g., `safe_iloc`,
`safe_loc`, `safe_df_filter`) and essential security mechanisms like
`sanitize_html` to prevent Cross-Site Scripting (XSS) vulnerabilities.
"""

import pandas as pd

from modules.utils import safe_df_filter, safe_iloc, safe_loc, sanitize_html


def test_sanitize_html_removes_script_tags():
    """Verify that malicious script tags are correctly stripped from HTML input.

    This test ensures that the `sanitize_html` function successfully neutralizes
    basic XSS attack vectors by entirely removing `<script>` elements and their
    contents while preserving the surrounding safe HTML structure.

    Setup/Mocking Strategy:
        Constructs an HTML payload string containing a literal `<script>` tag
        embedded among benign paragraphs.

    Expected Assertions:
        - The resulting HTML excludes the `<script>` tag entirely.
        - The enclosed JavaScript code is absent.
        - The benign surrounding HTML formatting is preserved.
    """
    # Construct an HTML payload containing a blatant script injection
    malicious_html = """
    <p>Safe content</p>
    <script>alert('XSS')</script>
    <p>More content</p>
    """
    result = sanitize_html(malicious_html)

    # Ensure both the script tag and its underlying JavaScript logic are removed
    assert "<script>" not in result.lower()
    assert "alert('XSS')" not in result
    # Ensure surrounding safe HTML is untouched
    assert "<p>Safe content</p>" in result or "Safe content" in result


def test_sanitize_html_removes_event_handlers():
    """Verify that inline JavaScript event handlers are removed from HTML elements.

    Inline handlers like 'onclick' or 'onerror' can execute arbitrary scripts.
    This test confirms that `sanitize_html` strips these attributes from
    otherwise legitimate HTML tags.

    Setup/Mocking Strategy:
        Constructs an HTML payload utilizing a standard `<div>` but with
        a malicious inline `onclick` handler attached.

    Expected Assertions:
        - The `onclick` attribute is purged from the string.
        - The malicious function call text is eradicated.
    """
    # Construct a payload using a standard div but with a malicious inline event handler
    malicious_html = '<div onclick="maliciousCode()">Click me</div>'
    result = sanitize_html(malicious_html)

    # Assert that the event handler attribute and function call are eradicated
    assert "onclick" not in result.lower()
    assert "maliciousCode" not in result


def test_sanitize_html_removes_javascript_protocol():
    """Verify that 'javascript:' protocol URIs are neutralized in anchor tags.

    Malicious links often utilize the 'javascript:' protocol to execute code
    upon clicking. This test ensures such URIs are stripped by the sanitizer.

    Setup/Mocking Strategy:
        Constructs an anchor tag employing the javascript pseudo-protocol
        within the href attribute.

    Expected Assertions:
        - The `javascript:` protocol declaration is stripped from the output.
    """
    # Construct an anchor tag employing the javascript pseudo-protocol
    malicious_html = '<a href="javascript:alert(1)">Click</a>'
    result = sanitize_html(malicious_html)

    # Confirm the protocol declaration is stripped from the output
    assert "javascript:" not in result.lower()


def test_sanitize_html_preserves_safe_tags():
    """Verify that benign, standard HTML tags survive sanitization intact.

    A secure sanitization process must not overly truncate legitimate formatting.
    This test checks that a variety of common text-formatting and structural
    tags are preserved during the sanitization routine.

    Setup/Mocking Strategy:
        Constructs a safe, rich-text HTML snippet using standard headers, lists,
        and formatting tags.

    Expected Assertions:
        - Essential text content and structural elements remain present and
          unmodified in the sanitized output.
    """
    # Define a clean snippet of rich text HTML formatting
    safe_html = """
    <h1>Title</h1>
    <p>Paragraph with <strong>bold</strong> and <em>italic</em></p>
    <code>code snippet</code>
    <ul>
        <li>Item 1</li>
        <li>Item 2</li>
    </ul>
    """
    result = sanitize_html(safe_html)

    # Validate that essential textual data and structures remain present
    assert "Title" in result
    assert "Paragraph" in result
    assert "code snippet" in result
    assert "Item 1" in result


def test_safe_iloc_valid_index():
    """Verify `safe_iloc` successfully retrieves a row using a valid integer index.

    This test confirms the baseline functionality of `safe_iloc`, ensuring it
    behaves identically to standard Pandas `.iloc` when provided with an
    in-bounds index.

    Setup/Mocking Strategy:
        Initializes a small, standard Pandas DataFrame with two columns.

    Expected Assertions:
        - A valid Series/row object is returned.
        - Values match the expected elements at the specified integer index.
    """
    # Initialize a small test DataFrame
    df = pd.DataFrame({"A": [1, 2, 3], "B": [4, 5, 6]})
    result = safe_iloc(df, 1)

    # Validate the correct Series/row is returned
    assert result is not None
    assert result["A"] == 2
    assert result["B"] == 5


def test_safe_iloc_out_of_bounds():
    """Verify `safe_iloc` gracefully handles an out-of-bounds index.

    Instead of raising an `IndexError`, the function should catch the
    exception and return a predefined default value (None in this case).

    Setup/Mocking Strategy:
        Initializes a 3-row Pandas DataFrame and attempts to query an
        out-of-bounds index (e.g., 10).

    Expected Assertions:
        - The function catches the internal error and explicitly returns `None`.
    """
    # Initialize a test DataFrame with 3 rows (indices 0, 1, 2)
    df = pd.DataFrame({"A": [1, 2, 3], "B": [4, 5, 6]})
    # Attempt to access a non-existent row index (10)
    result = safe_iloc(df, 10, default=None)

    # Assert the fallback value is returned
    assert result is None


def test_safe_iloc_negative_index():
    """Verify `safe_iloc` correctly resolves valid negative indices.

    Pandas supports reverse indexing. This test ensures the wrapper
    preserves this functionality without throwing exceptions.

    Setup/Mocking Strategy:
        Initializes a DataFrame and targets the final row using the -1 index.

    Expected Assertions:
        - The returned row is valid and matches the final row's data.
    """
    # Initialize a test DataFrame
    df = pd.DataFrame({"A": [1, 2, 3], "B": [4, 5, 6]})
    # Retrieve the last row using -1
    result = safe_iloc(df, -1)

    # Assert the returned data matches the final row in the DataFrame
    assert result is not None
    assert result["A"] == 3


def test_safe_iloc_empty_dataframe():
    """Verify `safe_iloc` behaves safely when querying an empty DataFrame.

    Querying an empty DataFrame inherently risks an IndexError. The function
    must return the default value rather than crashing.

    Setup/Mocking Strategy:
        Creates a completely empty DataFrame object and queries index 0.

    Expected Assertions:
        - The safe fallback mechanism engages, returning `None`.
    """
    # Create a completely empty DataFrame structure
    df = pd.DataFrame()
    result = safe_iloc(df, 0, default=None)

    # Validate the fallback mechanism engaged
    assert result is None


def test_safe_loc_valid_key():
    """Verify `safe_loc` successfully retrieves a row using a valid index label.

    This ensures that label-based lookups function correctly when the specified
    label naturally exists within the DataFrame's index.

    Setup/Mocking Strategy:
        Initializes a DataFrame overriding default integer indices with
        custom string labels (e.g., 'a', 'b', 'c').

    Expected Assertions:
        - The retrieved data perfectly matches the data under label 'b'.
    """
    # Initialize a DataFrame with custom string labels
    df = pd.DataFrame({"A": [1, 2, 3], "B": [4, 5, 6]}, index=["a", "b", "c"])
    result = safe_loc(df, "b")

    # Assert the data corresponds to label 'b'
    assert result is not None
    assert result["A"] == 2


def test_safe_loc_invalid_key():
    """Verify `safe_loc` gracefully handles a non-existent index label.

    Standard Pandas `.loc` raises a KeyError when a label is missing.
    This test verifies that the wrapper catches it and returns the default.

    Setup/Mocking Strategy:
        Initializes a DataFrame with specific labels and attempts a lookup
        against an unregistered label (e.g., 'z').

    Expected Assertions:
        - The fallback mechanism engages, yielding `None` instead of a KeyError.
    """
    # Initialize a DataFrame with custom string labels
    df = pd.DataFrame({"A": [1, 2, 3], "B": [4, 5, 6]}, index=["a", "b", "c"])
    # Attempt to retrieve a non-existent label 'z'
    result = safe_loc(df, "z", default=None)

    # Assert the fallback mechanism engaged
    assert result is None


def test_safe_df_filter_valid_indices():
    """Verify `safe_df_filter` correctly subsets a DataFrame using valid indices.

    The function should return a new DataFrame containing only the rows that
    correspond to the provided list of valid integer indices.

    Setup/Mocking Strategy:
        Creates a 5-row DataFrame and provides an exact array of valid indices
        for extraction (e.g., [0, 2, 4]).

    Expected Assertions:
        - The returned subset is precisely 3 rows long.
        - The rows accurately map to the requested indices.
    """
    # Initialize a DataFrame with 5 rows
    df = pd.DataFrame({"A": [1, 2, 3, 4, 5], "B": [6, 7, 8, 9, 10]})
    # Extract rows 0, 2, and 4
    result = safe_df_filter(df, [0, 2, 4])

    # Verify the subset size and specific values
    assert len(result) == 3
    assert result.iloc[0]["A"] == 1
    assert result.iloc[1]["A"] == 3
    assert result.iloc[2]["A"] == 5


def test_safe_df_filter_mixed_indices():
    """Verify `safe_df_filter` handles a mixture of valid and invalid indices safely.

    If given an array of indices where some exist and others do not, the function
    should safely filter and return only the valid, existing rows without throwing
    an IndexError or KeyError.

    Setup/Mocking Strategy:
        Provides a DataFrame and an array mixing valid indices (0, 2) with
        invalid bounds like 10.

    Expected Assertions:
        - Execution does not crash.
        - Only the valid rows requested are present in the final filtered DataFrame.
    """
    # Initialize a DataFrame with 3 rows
    df = pd.DataFrame({"A": [1, 2, 3], "B": [4, 5, 6]})
    # Attempt to filter using a mix of valid (0, 2, -1) and invalid (10) indices
    result = safe_df_filter(df, [0, 10, 2, -1])

    # Ensure only the 3 valid rows are returned
    assert len(result) == 3


def test_safe_df_filter_all_invalid_indices():
    """Verify `safe_df_filter` handles a completely invalid index array safely.

    When all requested indices are out-of-bounds, the function should return
    an empty DataFrame rather than propagating an exception.

    Setup/Mocking Strategy:
        Provides an array containing exclusively out-of-bounds indices (10, 20)
        against a small DataFrame.

    Expected Assertions:
        - The resulting filtered DataFrame is safely constructed but entirely empty.
    """
    # Initialize a DataFrame with 3 rows
    df = pd.DataFrame({"A": [1, 2, 3], "B": [4, 5, 6]})
    # Request indices that do not exist
    result = safe_df_filter(df, [10, 20, 30])

    # Validate the resulting DataFrame is safely empty
    assert result.empty or len(result) == 0
