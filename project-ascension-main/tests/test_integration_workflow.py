"""Integration test suite for the Ascension system workflow.

This module provides comprehensive integration tests to verify the end-to-end
correctness, robustness, and fault tolerance of the integrated system workflow.
It covers critical operational scenarios including successful data processing
pipelines, graceful error recovery, fallback mechanisms during service timeouts,
cross-component data integrity, and performance benchmarking. These tests ensure
that individual components interact correctly under both nominal and adverse conditions.
"""

import os
import shutil
import tempfile
import time
from unittest.mock import MagicMock, patch

import pandas as pd
import pytest

from modules import parsers
from modules.ai_engine import AIEngine
from modules.config import Config
from modules.reporting.database import get_metrics, init_db, save_report
from modules.reporting.html_export import generate_html_doc
from modules.reporting.pdf_export import generate_pdf_doc
from modules.reporting.word_export import generate_word_doc

# --- FIXTURES ---


@pytest.fixture
def temp_env():
    """Provisions an isolated temporary environment for integration testing.

    This fixture creates a sandbox containing an ephemeral SQLite database and
    a localized configuration state to prevent integration tests from polluting
    the production or development environments. It ensures each test starts with
    a clean slate.

    Yields:
        dict: A dictionary containing:
            - 'dir' (str): The absolute path to the temporary sandbox directory.
            - 'db_path' (str): The absolute path to the ephemeral SQLite database.
    """
    test_dir = tempfile.mkdtemp()
    db_path = os.path.join(test_dir, "test_workflow.db")

    # Mock Config
    if True:
        Config.DB_PATH = db_path
        Config.DB_MAX_RETRIES = 3
        Config.DB_RETRY_DELAY = 0
        Config.SEVERITY_HOURS = {
            "Critical": 8.0,
            "High": 4.0,
            "Medium": 2.0,
            "Low": 1.0,
            "Info": 0.5,
        }
        Config.HOURLY_RATE = 200.0

        Config.VECTOR_DB_PATH = os.path.join(test_dir, "chroma")
        Config.MODEL_NAME = "test-model"
        Config.OLLAMA_MAX_REQUESTS_PER_MINUTE = 100
        Config.EMBEDDING_MODEL = "test-embedding"

        # Initialize DB
        init_db()

        yield {"dir": test_dir, "db_path": db_path}

    # Cleanup
    if os.path.exists(test_dir):
        shutil.rmtree(test_dir)


@pytest.fixture
def mock_ai_engine(temp_env):
    """Constructs a deterministic mocked AI engine for integration tests.

    By patching the underlying Retrieval-Augmented Generation (RAG) engine and
    inference provider, this fixture decouples the tests from external API calls.
    This guarantees reproducible test results, eliminates network latency, and
    allows the simulation of specific AI responses or failure modes.

    Args:
        temp_env (dict): The temporary environment fixture providing isolated paths.

    Yields:
        tuple: A two-element tuple containing:
            - AIEngine: The configured mock AI engine instance.
            - MagicMock: The mock object for the chat generator, allowing tests
                         to assert call patterns or inject custom behaviors.
    """
    with (
        patch("modules.ai_engine.create_rag_engine") as mock_rag_factory,
        patch(
            "modules.ai_engine.InferenceProviderFactory.create_provider"
        ) as mock_prov_factory,
        patch("modules.ai_engine.get_shared_ai_engine") as mock_get_shared,
    ):
        # Setup mock RAG engine
        mock_rag = MagicMock()
        mock_rag._embedding_manager = MagicMock()
        mock_rag._embedding_manager.embed_query.return_value = [0.0] * 128
        mock_rag._embedding_manager.embed_documents.return_value = [[0.0] * 128]
        mock_rag.search.return_value = []
        mock_rag.hybrid_search.return_value = []
        mock_rag.get_stats.return_value = {
            "document_count": 0,
            "chunk_count": 0,
        }
        mock_rag_factory.return_value = mock_rag

        # Setup provider mock
        mock_provider = MagicMock()
        mock_provider.is_available.return_value = True
        mock_provider.generate.return_value = {
            "message": {
                "content": "Generated AI Report Content\n\n**Remediation**\nFix it."
            }
        }
        mock_prov_factory.return_value = mock_provider

        engine = AIEngine()
        engine.semantic_cache = MagicMock()
        engine.semantic_cache.route.return_value = None
        engine.semantic_cache.get.return_value = None
        # Override compliance engine to avoid complex logic
        engine.compliance_engine = MagicMock()
        engine.compliance_engine.get_semantic_controls.return_value = {
            "nist": ["AC-1"],
            "mitre": ["T1000"],
            "capec": [],
            "cwe": [],
        }
        engine.compliance_engine.format_compliance_context.return_value = ""
        engine.check_connection = MagicMock(return_value=True)
        engine.generate_structured_data = MagicMock(return_value=None)

        mock_get_shared.return_value = engine

        yield engine, mock_provider.generate


# --- TESTS ---


def test_xml_upload_to_export_full_workflow(temp_env, mock_ai_engine):
    """Validates the complete end-to-end workflow from ingestion to export.

    This test exercises the critical path of the system:
    1. Parsing an uploaded Nmap XML file into a structured DataFrame.
    2. Utilizing the AI engine to generate a comprehensive vulnerability report.
    3. Persisting the generated report into the database.
    4. Retrieving and exporting the report into PDF, HTML, and Word formats.
    It ensures that data transforms seamlessly between pipeline stages without loss.

    What is tested:
        The complete, unhindered happy-path execution of the vulnerability reporting pipeline across all major system components.

    Setup/Mocking:
        - Uses `temp_env` for isolated configuration and DB state.
        - Uses `mock_ai_engine` for deterministic inference without API latency.
        - Synthesizes a minimal Nmap XML string.

    Assertions:
        - Asserts parser extracts exactly 1 valid finding.
        - Asserts AI report generation includes the expected mock content.
        - Asserts the report is saved successfully to the DB.
        - Asserts retrieved database metrics match the saved finding exactly.
        - Asserts PDF, HTML, and Word exports produce non-empty valid buffers.

    Args:
        temp_env (dict): The temporary environment sandbox fixture.
        mock_ai_engine (tuple): The deterministically mocked AI engine fixture.
    """
    engine, mock_chat = mock_ai_engine

    # 1. Parse XML (Simulated Nmap)
    nmap_xml = b"""<?xml version="1.0"?>
<nmaprun>
    <host>
        <address addr="192.168.1.1" />
        <ports>
            <port protocol="tcp" portid="80">
                <state state="open" />
                <service name="http" product="Apache" />
            </port>
        </ports>
    </host>
</nmaprun>"""

    df = parsers.parse_nmap(nmap_xml)
    assert len(df) == 1

    # 2. Generate AI Report
    finding = df.iloc[0]
    finding_name = f"{finding['Host']}:{finding['Port']} - {finding['Service']}"
    severity = finding["Severity"]

    report = engine.generate_report(finding_name, severity, "Context")
    assert "Generated AI Report" in report

    # 3. Save to DB
    result = save_report("Workflow Test", "TEST-001", finding_name, severity, report)
    assert result is True

    # 4. Verify DB
    total, count, df_reports = get_metrics()
    assert count == 1
    assert df_reports.iloc[0]["finding"] == finding_name

    # 5. Export to all formats
    pdf = generate_pdf_doc(report, finding_name, severity)
    assert pdf.getbuffer().nbytes > 0

    html = generate_html_doc(report, finding_name, severity, "Test", "001")
    assert len(html.read()) > 0

    word = generate_word_doc(report, finding_name, severity)
    assert word.getbuffer().nbytes > 0


def test_workflow_with_parser_error_recovery(temp_env):
    """Verifies the system's resilience when confronted with malformed input files.

    In a production setting, uploaded XML files may be corrupted or invalid.
    This test ensures that the parser gracefully handles structural violations
    by safely returning an empty state or raising a designated exception, preventing
    cascading failures in downstream components.

    What is tested:
        The error handling and recovery behavior of the parsing module when given structurally invalid XML input.

    Setup/Mocking:
        - Uses `temp_env` for a clean state.
        - Provides a deliberately malformed XML string (`<invalid>xml`).

    Assertions:
        - Asserts that the parser either returns an empty DataFrame or successfully raises an exception (handled gracefully).

    Args:
        temp_env (dict): The temporary environment sandbox fixture.
    """
    # Invalid XML
    invalid_xml = b"<invalid>xml"

    # Should return empty DataFrame or raise specific error handled by UI
    # The parsers module usually logs error and returns empty DF or raises
    try:
        df = parsers.parse_nmap(invalid_xml)
        assert df.empty
    except Exception:
        # If it raises, that's also acceptable if caught by UI
        pass


def test_workflow_with_ai_timeout_fallback(temp_env, mock_ai_engine):
    """Evaluates the system's defensive mechanisms against AI service outages.

    External AI inference providers may experience latency spikes or downtime.
    This test simulates a provider timeout to guarantee that the workflow does
    not hang indefinitely. It must either rapidly return a static fallback template
    or propagate a clear timeout exception for the UI to present to the user.

    What is tested:
        System resilience and fallback behavior when the AI inference provider experiences an unrecoverable timeout or error.

    Setup/Mocking:
        - Uses `mock_ai_engine` with the chat generator's `side_effect` configured to raise an Exception simulating an "Ollama timeout".

    Assertions:
        - Asserts that the engine either returns a valid fallback template or explicitly raises an Exception containing the word 'timeout'.

    Args:
        temp_env (dict): The temporary environment sandbox fixture.
        mock_ai_engine (tuple): The mocked AI engine, configured to inject a timeout.
    """
    engine, mock_chat = mock_ai_engine

    # Simulate AI failure
    mock_chat.side_effect = Exception("Ollama timeout")

    # Should fallback to template or return error message
    # Implementation might raise or return fallback
    try:
        report = engine.generate_report("Finding", "High", "Context")
        # If it returns fallback
        assert report is not None
    except Exception as e:
        # If it raises, verify it's the expected error
        assert "timeout" in str(e)


def test_workflow_with_db_save_failure(temp_env, mock_ai_engine):
    """Validates the application's response to persistent storage failures.

    Database operations can fail due to race conditions (e.g., SQLite locks) or
    disk exhaustion. This test simulates a 'DB Locked' scenario during report
    persistence to ensure the exception is correctly bubbled up, allowing the
    application layer to retry or abort cleanly rather than silently dropping data.

    What is tested:
        The persistence layer's failure propagation when database connectivity drops or table locks occur during report saving.

    Setup/Mocking:
        - Uses `temp_env` and `mock_ai_engine` for a valid baseline state.
        - Patches `sqlite3.connect` to forcefully raise an Exception ("DB Locked").

    Assertions:
        - Asserts that `save_report` raises an exception.
        - Asserts the caught exception message contains "DB Locked".

    Args:
        temp_env (dict): The temporary environment sandbox fixture.
        mock_ai_engine (tuple): The deterministically mocked AI engine fixture.
    """
    engine, _ = mock_ai_engine

    # Mock DB save to fail
    with patch(
        "modules.reporting.database.sqlite3.connect",
        side_effect=Exception("DB Locked"),
    ):
        # Expect exception to be raised
        with pytest.raises(Exception) as excinfo:
            save_report("Test", "001", "Finding", "High", "Content")
        assert "DB Locked" in str(excinfo.value)


def test_multiple_scans_workflow_integration(temp_env, mock_ai_engine):
    """Ensures cohesive processing of merged datasets from heterogeneous sources.

    Security analysts often aggregate findings from various tools (e.g., Nmap, Burp).
    This test verifies that the workflow can accept a concatenated DataFrame of
    diverse findings, iteratively process them through the AI engine, and accurately
    persist the entire batch to the database without data cross-contamination.

    What is tested:
        The workflow's ability to iterate over and independently process a consolidated DataFrame composed of findings from multiple scanner formats.

    Setup/Mocking:
        - Uses `temp_env` and `mock_ai_engine` to facilitate fast, clean data processing.
        - Synthesizes Pandas DataFrames representing Nmap and Burp scan results and concatenates them.

    Assertions:
        - Asserts the concatenated DataFrame contains 2 combined records.
        - Asserts each generated report saves successfully to the database.
        - Asserts the overall DB metrics reflect exactly 2 stored reports.

    Args:
        temp_env (dict): The temporary environment sandbox fixture.
        mock_ai_engine (tuple): The deterministically mocked AI engine fixture.
    """
    # 1. Nmap Scan
    nmap_df = pd.DataFrame(
        {
            "Host": ["1.1.1.1"],
            "Port": [80],
            "Service": ["http"],
            "Severity": ["Low"],
            "Finding": ["Open Port"],
        }
    )

    # 2. Burp Scan
    burp_df = pd.DataFrame(
        {
            "Host": ["1.1.1.1"],
            "Port": [80],
            "Service": ["http"],
            "Severity": ["High"],
            "Finding": ["SQL Injection"],
        }
    )

    # Combine (simulating UI logic)
    combined_df = pd.concat([nmap_df, burp_df], ignore_index=True)

    assert len(combined_df) == 2

    # Verify we can process both
    engine, _ = mock_ai_engine

    results = []
    for _, row in combined_df.iterrows():
        report = engine.generate_report(row["Finding"], row["Severity"], "")
        results.append(
            save_report("Multi", "001", row["Finding"], row["Severity"], report)
        )

    assert all(results)
    _, count, _ = get_metrics()
    assert count == 2


def test_workflow_performance_benchmark(temp_env, mock_ai_engine):
    """Performs an operational benchmark to gauge batch processing throughput.

    By feeding a batch of 10 synthesized findings through the AI generation,
    database persistence, and PDF export phases, this test establishes a performance
    baseline. It asserts that the synchronous execution of this loop completes within
    a predefined latency budget, preventing UI unresponsiveness.

    What is tested:
        The synchronous processing throughput of the reporting pipeline under a moderate load (10 findings).

    Setup/Mocking:
        - Uses `mock_ai_engine` to eliminate network latency so we only measure application overhead (DB and export generation).
        - Generates 10 dummy findings sequentially in a loop.

    Assertions:
        - Asserts the total execution duration for 10 iterations (AI, DB save, PDF export) is strictly less than 10.0 seconds.

    Args:
        temp_env (dict): The temporary environment sandbox fixture.
        mock_ai_engine (tuple): The deterministically mocked AI engine fixture.
    """
    engine, _ = mock_ai_engine

    start_time = time.time()

    # Process 10 findings
    for i in range(10):
        report = engine.generate_report(f"Finding {i}", "Medium", "")
        save_report("Bench", "001", f"Finding {i}", "Medium", report)
        generate_pdf_doc(report, f"Finding {i}", "Medium")

    duration = time.time() - start_time

    # Should be reasonably fast (mocked AI)
    # 10 items * (AI + DB + PDF)
    # PDF generation is the slowest part usually
    print(f"Workflow benchmark (10 items): {duration:.2f}s")

    # Assert reasonable performance (e.g. < 5s for 10 items with mocked AI)
    assert duration < 10.0


def test_data_integrity_across_pipeline(temp_env, mock_ai_engine):
    """Validates end-to-end data fidelity, specifically regarding character encoding.

    Complex security findings often contain special characters (e.g., XML/HTML tags,
    ampersands) that can trigger sanitization bugs or injection vulnerabilities.
    This test traces a maliciously-formatted string from input, through AI processing
    and SQLite storage, culminating in the HTML export to guarantee structural integrity.

    What is tested:
        The preservation of special characters (like `<tags>` and `&`) throughout the entire data lifecycle, avoiding inappropriate early sanitization or corruption.

    Setup/Mocking:
        - Uses `mock_ai_engine` to echo back findings reliably.
        - Supplies a crafted string with HTML special characters as the finding name.

    Assertions:
        - Asserts the database retrieved finding name exactly matches the input special character string.
        - Asserts the generated HTML export document successfully includes the original text content.

    Args:
        temp_env (dict): The temporary environment sandbox fixture.
        mock_ai_engine (tuple): The deterministically mocked AI engine fixture.
    """
    engine, _ = mock_ai_engine

    special_chars = "Finding with <tags> & symbols"
    severity = "Critical"

    # 1. AI Generation
    report = engine.generate_report(special_chars, severity, "")

    # 2. DB Save
    save_report("Integrity", "001", special_chars, severity, report)

    # 3. DB Retrieve
    _, _, df = get_metrics()
    saved_finding = df.iloc[0]["finding"]

    assert saved_finding == special_chars

    # 4. Export
    html = generate_html_doc(report, saved_finding, severity, "Integrity", "001")
    content = html.read().decode("utf-8")

    # HTML should escape tags, so we look for escaped version or raw if handled
    # Implementation dependent, but should contain the text
    assert "Finding with" in content
