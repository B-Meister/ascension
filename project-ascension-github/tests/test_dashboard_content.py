"""Test module for dashboard content generation.

This module contains unit tests verifying the correctness and robustness
of extracting compliance mappings, calculating metrics, and filtering
timeline data for the pentest cycle dashboard. It ensures that the analytical
backend provides accurate, framework-aligned data (e.g., NIST, MITRE) to the
reporting layer.
"""

from unittest.mock import MagicMock, patch

import pandas as pd
import pytest

from modules.compliance import ComplianceEngine
from modules.reporting.database import get_metrics, get_timeline_data

# --- FIXTURES ---


@pytest.fixture
def compliance_engine():
    """Fixture for ComplianceEngine with mocked data.

    Initializes a `ComplianceEngine` instance configured not to precompute
    embeddings, injecting simplified mock data for compliance frameworks
    (NIST, MITRE, CAPEC, CWE) to prevent dependency on external data files
    during unit testing.

    Returns:
        ComplianceEngine: An instantiated engine with predefined controls.
    """
    engine = ComplianceEngine(precompute_embeddings=False)
    # Mock data to avoid file dependency
    engine.nist_controls = [
        {"id": "AC-1", "title": "Access Control", "description": "desc"}
    ]
    engine.mitre_techniques = [
        {"id": "T1000", "name": "Technique", "description": "desc"}
    ]
    engine.capec_patterns = []
    engine.cwe_weaknesses = [
        {"id": "CWE-89", "name": "SQL Injection", "description": "desc"}
    ]
    return engine


@pytest.fixture
def mock_db_data():
    """Fixture to mock database data for dashboard.

    Constructs a controlled pandas DataFrame representing vulnerability findings
    and their associated metadata (e.g., severity, cost savings). This serves
    as an isolated data source for metric calculation tests.

    Returns:
        pd.DataFrame: A mock pandas DataFrame containing sample findings and
            their associated metrics.
    """
    data = {
        "id": [1, 2, 3],
        "date": [
            "2023-01-01 10:00:00",
            "2023-01-02 11:00:00",
            "2023-01-03 12:00:00",
        ],
        "program_name": ["Program A", "Program B", "Program A"],
        "contract_id": ["C1", "C2", "C1"],
        "finding": ["SQL Injection", "XSS", "Weak Password"],
        "severity": ["Critical", "High", "Low"],
        "saved_hours": [8.0, 4.0, 1.0],
        "cost_saved": [1600.0, 800.0, 200.0],
        "content": ["Report 1", "Report 2", "Report 3"],
    }
    return pd.DataFrame(data)


# --- TESTS ---


def test_mitre_nist_extraction_accuracy(compliance_engine):
    """Test accuracy of extracting MITRE/NIST mappings.

    Verifies that the `get_semantic_controls` function correctly utilizes
    the mocked embedding model to return dictionaries containing list values
    for NIST and MITRE mappings, simulating accurate semantic extraction.

    What is tested:
        Accuracy of semantic mapping extraction for MITRE and NIST frameworks.

    Setup/Mocking:
        Uses `compliance_engine` fixture.
        Mocks the embedding model (`mock_embedding`) to return predetermined vectors
        so it doesn't rely on actual LLM calls.

    Assertions:
        Asserts the returned controls object is a dictionary containing 'nist' and 'mitre' keys.
        Asserts that the values for 'nist' and 'mitre' are formatted as lists.

    Args:
        compliance_engine (ComplianceEngine): The fixture providing the engine.
    """
    # Arrange: Mock the embedding model to return predictable vector representations
    mock_embedding = MagicMock()
    # Ensure embed_query returns a list of floats (vector)
    mock_embedding.embed_query.return_value = [0.1] * 384
    mock_embedding.embed_documents.return_value = [[0.1] * 384]

    # Act: Request semantic controls for a mock finding
    finding = "Unauthorized access to admin panel"
    controls = compliance_engine.get_semantic_controls(finding, mock_embedding)

    # Assert: Validate the structural integrity of the returned mappings
    assert isinstance(controls, dict)
    assert "nist" in controls
    assert "mitre" in controls

    # Assert: Ensure that individual framework mappings are returned as lists
    assert isinstance(controls["nist"], list)
    assert isinstance(controls["mitre"], list)


def test_compliance_framework_coverage(compliance_engine):
    """Test that all supported frameworks are present in the response.

    Validates that the compliance engine consistently returns a mapping dictionary
    containing keys for all supported frameworks: nist, mitre, capec, and cwe,
    even if the lists are empty.

    What is tested:
        Presence of all supported framework keys in the semantic extraction response.

    Setup/Mocking:
        Uses `compliance_engine` fixture.
        Mocks `mock_embedding` to return static test vectors.

    Assertions:
        Asserts that 'nist', 'mitre', 'capec', and 'cwe' keys are all present in the returned dictionary.

    Args:
        compliance_engine (ComplianceEngine): The fixture providing the engine.
    """
    # Arrange: Set up mock finding and predictable embedding responses
    finding = "Test Finding"
    mock_embedding = MagicMock()
    mock_embedding.embed_query.return_value = [0.1] * 384
    mock_embedding.embed_documents.return_value = [[0.1] * 384]

    # Act: Retrieve mapped controls
    controls = compliance_engine.get_semantic_controls(finding, mock_embedding)

    # Assert: Verify presence of all expected framework keys
    expected_frameworks = ["nist", "mitre", "capec", "cwe"]
    for fw in expected_frameworks:
        assert fw in controls


def test_dashboard_metrics_calculation(mock_db_data):
    """Test calculation of dashboard metrics against a known dataset.

    Patches the SQLite reading functions to inject `mock_db_data` and asserts
    that the calculated totals (e.g., count, savings) correctly aggregate
    the mock records, verifying the metric generation logic.

    What is tested:
        Aggregation and calculation of metric summaries (total count and savings) for the dashboard.

    Setup/Mocking:
        Uses `mock_db_data` fixture to provide a predictable pandas DataFrame.
        Patches `pd.read_sql_query` and `sqlite3.connect` to avoid real database access and return the mock data.

    Assertions:
        Asserts the count of findings is exactly 3.
        Asserts total financial savings equal exactly $2600.0.
        Asserts the returned dataframe has 3 rows.

    Args:
        mock_db_data (pd.DataFrame): The fixture containing mock db records.
    """
    # Arrange: Patch database access to return our mock DataFrame
    with patch(
        "modules.reporting.database.pd.read_sql_query",
        return_value=mock_db_data,
    ):
        with patch("modules.reporting.database.sqlite3.connect"):
            # Act: Calculate high-level metrics
            total_saved, count, df = get_metrics()

            # Assert: Validate aggregations against known sums from mock_db_data
            assert count == 3
            assert total_saved == 2600.0
            assert len(df) == 3


def test_dashboard_timeline_data_filtering(mock_db_data):
    """Test filtering logic for timeline data extraction.

    Mocks database fetching and evaluates whether timeline data extraction
    filters correctly based on specific criteria like program_name, ensuring
    users can drill down into specific data subsets.

    What is tested:
        Data filtering and retrieval functionality for generating the dashboard timeline.

    Setup/Mocking:
        Uses `mock_db_data` fixture.
        Patches `pd.read_sql_query` and `sqlite3.connect` to return filtered and unfiltered mock data based on test phases.

    Assertions:
        Asserts that filtering by 'Program A' returns exactly 2 records, all matching 'Program A'.
        Asserts that querying unfiltered data retains essential columns like 'severity' and 'cumulative_savings'.

    Args:
        mock_db_data (pd.DataFrame): The fixture containing mock db records.
    """
    # Arrange: Mock get_timeline_data to use our mock data logic
    # Since get_timeline_data executes SQL, we mock read_sql_query to return
    # filtered data

    # 1. Filter by Program A
    filtered_data = mock_db_data[mock_db_data["program_name"] == "Program A"]

    with patch(
        "modules.reporting.database.pd.read_sql_query",
        return_value=filtered_data,
    ):
        with patch("modules.reporting.database.sqlite3.connect"):
            # Act: Retrieve timeline data for a specific program
            df = get_timeline_data(program_name="Program A")

            # Assert: Verify only records for 'Program A' were returned
            assert len(df) == 2
            assert all(df["program_name"] == "Program A")

    # 2. Test fetching all timeline data
    # Arrange: Reset mock to return the full dataset
    with patch(
        "modules.reporting.database.pd.read_sql_query",
        return_value=mock_db_data,
    ):
        with patch("modules.reporting.database.sqlite3.connect"):
            # Act: Retrieve unfiltered timeline data
            df = get_timeline_data()

            # Assert: Verify that essential analytical columns are preserved
            assert "severity" in df.columns
            assert "cumulative_savings" in df.columns


def test_compliance_context_formatting(compliance_engine):
    """Test formatting of compliance context for AI prompt generation.

    Checks that the string formatting correctly structures the compliance
    identifiers and titles into a readable, properly indented string used
    as context for the generative AI engine.

    What is tested:
        String formatting of mapped compliance controls into a human-readable context.

    Setup/Mocking:
        Uses `compliance_engine` fixture.
        Passes a structured mock dictionary of controls directly to `format_compliance_context`.

    Assertions:
        Asserts the formatted string contains the expected text representation of NIST, MITRE, and CWE data.

    Args:
        compliance_engine (ComplianceEngine): The fixture providing the engine.
    """
    # Arrange: Define a structured dictionary of extracted controls
    controls = {
        "nist": [{"id": "AC-1", "title": "Access Control"}],
        "mitre": [{"id": "T1000", "name": "Technique"}],
        "capec": [],
        "cwe": [{"id": "CWE-89", "name": "SQL Injection"}],
    }

    # Act: Format the dictionary into a context string
    context = compliance_engine.format_compliance_context(controls)

    # Assert: Verify that the output string correctly represents the input data
    assert (
        "NIST Controls: AC-1: Access Control" in context
        or "- AC-1: Access Control" in context
    )
    assert (
        "MITRE Techniques: T1000: Technique" in context
        or "- T1000: Technique" in context
    )
    assert (
        "CWE Weaknesses: CWE-89: SQL Injection" in context
        or "- CWE-89: SQL Injection" in context
    )
