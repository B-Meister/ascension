"""Integration tests for the scan processing workflow.

This module contains comprehensive unit tests verifying the correctness and robustness
of the entire scan integration pipeline. This encompasses raw scan file parsing,
schema validation, database storage, AI report generation, and final document export.

Why this is tested:
The scan workflow is the primary data ingestion path for the application. These tests
ensure that data flows seamlessly from external XML scan files, through internal data
structures and AI processing, and ultimately into the reporting database and exported
artifacts without data corruption or loss.
"""

import os
import shutil
import tempfile
from unittest.mock import MagicMock, patch

import pytest

from modules import parsers, reporting
from modules.ai_engine import AIEngine


@pytest.fixture
def temp_db():
    """Creates a temporary database for testing.

    Initializes a new database in a temporary directory and sets the application
    config to use it.

    Yields:
        str: The path to the temporary database file.
    """
    test_db_dir = tempfile.mkdtemp()
    test_db_path = os.path.join(test_db_dir, "test_pentest.db")

    from modules.config import Config

    with patch.object(Config, "DB_PATH", test_db_path):
        # Initialize the database
        reporting.init_db()

        yield test_db_path

    # Cleanup
    # Cleanup
    # We need to stop the patch before cleaning up the directory
    # But the patch is a context manager, so it exits automatically.
    # The issue is if Config.DB_PATH is still pointing to the deleted file in other tests?
    # No, the patch only applies within the yield.
    # However, we should ensure we close any connections if possible.
    if os.path.exists(test_db_dir):
        try:
            shutil.rmtree(test_db_dir)
        except OSError:
            pass  # Ignore cleanup errors on Windows/locked files


@pytest.fixture
def mock_ai_engine():
    """Creates a mocked AI engine for testing.

    Configures a mock AIEngine instance with mocked dependencies, including
    the vector database, embedding manager, and RAG components.

    Yields:
        tuple: A tuple containing:
            - AIEngine: The configured mock AI engine instance.
            - MagicMock: The mock object for the chat generator.
            - MagicMock: The mock object for the RAG engine.
    """
    test_db_dir = tempfile.mkdtemp()

    # Use specific patch.object calls on the real Config to avoid breaking
    # untouched paths
    from modules.config import Config

    with (
        patch.object(Config, "VECTOR_DB_PATH", test_db_dir),
        patch.object(Config, "MODEL_NAME", "test-model"),
        patch.object(Config, "OLLAMA_MAX_REQUESTS_PER_MINUTE", 100),
    ):
        with (
            patch("modules.ai_engine.create_rag_engine") as mock_rag_factory,
            patch(
                "modules.ai_engine.InferenceProviderFactory.create_provider"
            ) as mock_prov_factory,
        ):
            # Setup mock RAG engine
            mock_rag = MagicMock()
            mock_rag._embedding_manager = MagicMock()
            mock_rag._embedding_manager.embed_query.return_value = [0.0] * 128
            mock_rag._embedding_manager.embed_documents.return_value = [[0.0] * 128]
            mock_rag.search.return_value = [
                MagicMock(
                    content="Security best practices for SQL injection prevention.",
                    source="nist_controls.pdf",
                    score=0.8,
                )
            ]
            mock_rag.hybrid_search.return_value = [
                MagicMock(
                    content="Security best practices for SQL injection prevention.",
                    source="nist_controls.pdf",
                    score=0.8,
                )
            ]
            mock_rag.get_stats.return_value = {
                "document_count": 5,
                "chunk_count": 5,
            }
            mock_rag.ingest_text_content.return_value = 1
            mock_rag_factory.return_value = mock_rag

            # Configure provider mock with structured report
            mock_provider = MagicMock()
            mock_provider.is_available.return_value = True
            mock_provider.generate.return_value = {
                "message": {
                    "content": """
**VULNERABILITY ANALYSIS**

**Severity**: High
**CVSS v3.1**: 8.1 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L)
**CVSS v4.0**: 8.7

**NIST Controls**: SC-7, AC-4
**MITRE Techniques**: T1190
**CAPEC Patterns**: CAPEC-66
**CWE**: CWE-89

**Description**
SQL Injection vulnerability allows attackers to manipulate database queries.

**Remediation**
Use prepared statements and parameterized queries.
"""
                }
            }
            mock_prov_factory.return_value = mock_provider

            engine = AIEngine()
            engine.db_path = test_db_dir
            engine.check_connection = MagicMock(return_value=True)

            yield engine, mock_provider.generate, mock_rag

    # Cleanup
    if os.path.exists(test_db_dir):
        shutil.rmtree(test_db_dir)


def test_full_scan_workflow(temp_db, mock_ai_engine):
    """Tests the complete integration of the scan processing workflow.

    Verifies the end-to-end process:
    Upload scan -> Parse -> Validate schema -> Generate report -> Store in DB -> Verify storage.

    What is tested:
        End-to-end processing of a scan file, from parsing and schema validation to AI report generation and database storage.

    Setup/Mocking:
        - Uses `temp_db` for an isolated SQLite database.
        - Uses `mock_ai_engine` to mock the RAG pipeline, embeddings, and LLM inference.
        - Patches `compliance_engine.get_semantic_controls` and `semantic_cache` to return deterministic mappings.

    Assertions:
        - Asserts the parsed DataFrame is not empty.
        - Asserts the generated AI report is not None and has content.
        - Asserts the report is successfully saved to the database.
        - Asserts database metrics reflect the saved report.
        - Asserts the mock chat LLM was invoked.

    Args:
        temp_db (str): The temporary database path fixture.
        mock_ai_engine (tuple): The mocked AI engine fixture.
    """
    engine, mock_chat, mock_rag = mock_ai_engine

    # Step 1: Parse scan file (using test XML data)
    nmap_xml = b"""<?xml version="1.0"?>
<nmaprun>
    <host>
        <address addr="192.168.1.1" />
        <ports>
            <port protocol="tcp" portid="22">
                <state state="open" />
                <service name="ssh" product="OpenSSH" version="7.4" />
                <script id="ssh-auth-methods" output="Supports keyboard-interactive" />
            </port>
        </ports>
    </host>
</nmaprun>"""

    df = parsers.parse_nmap(nmap_xml)

    # Step 2: Validate schema
    from modules.schema import validate_scan_data

    df = validate_scan_data(df)
    assert len(df) > 0, "Parsed DataFrame is empty"

    # Step 3: Generate AI report for first finding
    first_finding = df.iloc[0]
    finding_name = (
        f"{first_finding['Host']}:{first_finding['Port']} - {first_finding['Service']}"
    )
    severity = first_finding["Severity"]

    # Mock RAG context
    with (
        patch.object(
            engine.compliance_engine,
            "get_semantic_controls",
            return_value={
                "nist": [{"id": "SC-7", "title": "Boundary Protection"}],
                "mitre": [{"id": "T1190", "name": "Exploit Public-Facing Application"}],
                "capec": [{"id": "CAPEC-66", "name": "SQL Injection"}],
                "cwe": [{"id": "CWE-89", "name": "SQL Injection"}],
            },
        ),
        patch.object(engine.semantic_cache, "get", return_value=None),
        patch.object(engine.semantic_cache, "route", return_value=None),
    ):
        report = engine.generate_report(finding_name, severity, "Test notes")

    assert report is not None, "Report generation returned None"
    assert len(report) > 0, "Generated report is empty"

    # Step 4: Save report to database
    result = reporting.save_report(
        program="Test Program",
        contract="TEST-001",
        finding=finding_name,
        severity=severity,
        content=report,
    )

    assert result is True, "Failed to save report to database"

    # Step 5: Verify report was stored
    total_saved, count, df_reports = reporting.get_metrics()

    assert count >= 1, "No reports found in database"
    assert total_saved > 0, "Total savings should be positive"
    assert not df_reports.empty, "Reports DataFrame is empty"

    # Verify AI engine was called
    mock_chat.assert_called()


def test_scan_parsing_with_cvss_estimation(temp_db):
    """Tests scan parsing with CVSS estimation when scores are missing.

    Verifies that the parser correctly estimates a CVSS score based on the
    provided severity level (e.g., from a Burp scan).

    What is tested:
        The parser's ability to estimate and insert CVSS scores when processing a scan file (like Burp Suite XML) that lacks explicit scores.

    Setup/Mocking:
        - Uses `temp_db` fixture for isolated DB context (though mainly testing parsing).
        - Provides raw Burp XML byte content containing a 'High' severity issue without CVSS metrics.

    Assertions:
        - Asserts the parsed DataFrame contains exactly one finding.
        - Asserts that a CVSS score column (`CVSSv31_Score` or `CVSS`) exists in the parsed DataFrame.
        - Asserts the estimated CVSS score is greater than 0.
        - Asserts the severity correctly maps to 'High'.

    Args:
        temp_db (str): The temporary database path fixture.
    """
    # Burp scan without CVSS scores
    burp_xml = b"""<?xml version="1.0"?>
<issues>
    <issue>
        <name>SQL Injection</name>
        <host>https://example.com</host>
        <path>/api/users</path>
        <severity>High</severity>
        <confidence>Certain</confidence>
        <issueDetail>SQL injection in user parameter</issueDetail>
    </issue>
</issues>"""

    df = parsers.parse_burp(burp_xml)

    assert len(df) == 1, "Should parse one finding"
    # Check for normalized column names or raw ones depending on parser
    # Parsers usually normalize to 'CVSS' but let's check what's actually returned
    # The parser returns 'CVSSv31_Score' and 'CVSSv40_Score' for Burp
    assert "CVSSv31_Score" in df.columns or "CVSS" in df.columns, (
        "CVSS score column missing"
    )

    if "CVSSv31_Score" in df.columns:
        assert df.iloc[0]["CVSSv31_Score"] > 0, "CVSS score should be estimated"
    elif "CVSS" in df.columns:
        assert float(df.iloc[0]["CVSS"]) > 0, "CVSS score should be estimated"

    assert df.iloc[0]["Severity"] == "High", "Severity should be High"


def test_database_report_storage(temp_db, mock_ai_engine):
    """Tests the database integration for saving and retrieving reports.

    What is tested:
        The persistence mechanism for storing generated reports into the SQLite database and retrieving their aggregated metrics.

    Setup/Mocking:
        - Uses `temp_db` to provision an isolated testing database.
        - Uses `mock_ai_engine` for environment consistency.
        - Uses a predefined list of mocked report tuples (finding, severity, content).

    Assertions:
        - Asserts each report is successfully saved (returns True).
        - Asserts `get_metrics()` returns the correct total count (3).
        - Asserts financial metrics (total savings) are positively calculated.
        - Asserts that all severity levels ('Critical', 'High', 'Medium') are present in the retrieved DataFrame.

    Args:
        temp_db (str): The temporary database path fixture.
        mock_ai_engine (tuple): The mocked AI engine fixture.
    """
    engine, mock_chat, _ = mock_ai_engine

    # Save multiple reports
    reports = [
        ("SQL Injection", "Critical", "Critical SQL Injection finding"),
        ("XSS", "High", "Reflected XSS finding"),
        ("CSRF", "Medium", "CSRF vulnerability"),
    ]

    for finding, severity, content in reports:
        result = reporting.save_report(
            program="Integration Test",
            contract="INT-001",
            finding=finding,
            severity=severity,
            content=content,
        )
        assert result is True, f"Failed to save {finding}"

    # Retrieve metrics
    total_saved, count, df_reports = reporting.get_metrics()

    assert count == 3, f"Expected 3 reports, got {count}"
    assert total_saved > 0, "Total savings should be calculated"
    assert len(df_reports) == 3, "Should retrieve all 3 reports"

    # Verify severity distribution
    assert "Critical" in df_reports["severity"].values
    assert "High" in df_reports["severity"].values
    assert "Medium" in df_reports["severity"].values


def test_export_pipeline_integration(mock_ai_engine):
    """Tests the integration of the report export pipeline.

    Verifies the generation and export of reports into PDF, HTML, and Word formats.

    What is tested:
        The successful conversion and formatting of an AI-generated report into PDF, HTML, and Word export documents.

    Setup/Mocking:
        - Uses `mock_ai_engine` to provide an engine instance and mock out RAG/LLM calls.
        - Patches `compliance_engine.get_semantic_controls` and `semantic_cache` to bypass external queries.

    Assertions:
        - Asserts the report is generated successfully.
        - Asserts the PDF buffer is created, contains data, and starts with the '%PDF' header.
        - Asserts the HTML buffer is created, contains the '<!DOCTYPE html>' tag, and includes the finding text.
        - Asserts the Word (Docx) buffer is created, contains data, and starts with the 'PK' zip header.

    Args:
        mock_ai_engine (tuple): The mocked AI engine fixture.
    """
    engine, mock_chat, _ = mock_ai_engine

    finding = "SQL Injection in login form"
    severity = "Critical"

    # Generate report
    with (
        patch.object(
            engine.compliance_engine,
            "get_semantic_controls",
            return_value={"nist": [], "mitre": [], "capec": [], "cwe": []},
        ),
        patch.object(engine.semantic_cache, "get", return_value=None),
    ):
        report = engine.generate_report(finding, severity, "Test finding")

    assert report is not None and len(report) > 0

    # Test PDF export
    from modules.reporting.pdf_export import generate_pdf_doc

    pdf_buffer = generate_pdf_doc(report, finding, severity)
    assert pdf_buffer is not None, "PDF generation failed"
    assert pdf_buffer.tell() == 0, "PDF buffer should be at start"
    pdf_content = pdf_buffer.read()
    assert len(pdf_content) > 0, "PDF content is empty"
    assert pdf_content.startswith(b"%PDF"), "Invalid PDF header"

    # Test HTML export
    from modules.reporting.html_export import generate_html_doc

    html_buffer = generate_html_doc(
        report, finding, severity, "Test Program", "TEST-001"
    )
    assert html_buffer is not None, "HTML generation failed"
    html_content = html_buffer.read().decode("utf-8")
    assert len(html_content) > 0, "HTML content is empty"
    assert "<!DOCTYPE html>" in html_content, "Missing HTML doctype"
    assert finding in html_content, "Finding not in HTML output"

    # Test Word export
    from modules.reporting.word_export import generate_word_doc

    word_buffer = generate_word_doc(report, finding, severity)
    assert word_buffer is not None, "Word generation failed"
    word_content = word_buffer.read()
    assert len(word_content) > 0, "Word content is empty"
    # Word documents start with PK (ZIP format)
    assert word_content.startswith(b"PK"), "Invalid Word document format"


def test_xml_upload_to_export_complete_workflow(temp_db, mock_ai_engine):
    """Tests the complete end-to-end workflow from XML upload to report export.

    Why this is tested:
    This is the ultimate integration test for the platform. It simulates a user's entire
    journey: uploading a scan, processing the findings with AI, saving them to the database,
    and generating exportable reports. It ensures the entire data lifecycle is intact.

    Verifies the full pipeline:
    XML upload -> Data Parsing -> Schema Validation -> AI Report Generation ->
    Database Persistence -> Export generation (PDF, HTML, Word).

    What is tested:
        The entire application lifecycle simulating user flow: from Nmap XML ingestion, schema validation, AI enrichment, to persistence and multi-format document export.

    Setup/Mocking:
        - Uses `temp_db` for a sandboxed SQLite environment.
        - Uses `mock_ai_engine` with patched RAG engine, LLM provider, and compliance engine mappings (NIST, MITRE, CAPEC, CWE).
        - Provides raw Nmap XML with multiple host/port configurations.

    Assertions:
        - Asserts parsing and schema validation return at least 2 structured records.
        - Asserts the generated AI report is substantial (>50 characters).
        - Asserts the report successfully persists to the database.
        - Asserts database metrics reflect the insertion and finding name.
        - Asserts all three export formats (PDF, HTML, Word) generate valid file buffers.
        - Asserts the final report text incorporates standard compliance framework keywords.

    Args:
        temp_db (str): The temporary database path fixture for isolated storage testing.
        mock_ai_engine (tuple): The mocked AI engine fixture simulating LLM responses.
    """
    engine, mock_chat, mock_rag = mock_ai_engine

    # Step 1: Parse XML scan file
    nmap_xml = b"""<?xml version="1.0"?>
<nmaprun>
    <host>
        <address addr="10.0.0.5" />
        <ports>
            <port protocol="tcp" portid="443">
                <state state="open" />
                <service name="https" product="nginx" version="1.18.0" />
                <script id="ssl-cert" output="Subject: CN=*.example.com" />
            </port>
            <port protocol="tcp" portid="22">
                <state state="open" />
                <service name="ssh" product="OpenSSH" version="8.2p1" />
            </port>
        </ports>
    </host>
</nmaprun>"""

    df = parsers.parse_nmap(nmap_xml)

    # Step 2: Schema validation
    from modules.schema import validate_scan_data

    df = validate_scan_data(df)
    assert len(df) >= 2, "Should have parsed 2 hosts/ports"

    # Step 3: Generate AI report
    first_finding = df.iloc[0]
    finding_name = (
        f"{first_finding['Host']}:{first_finding['Port']} - {first_finding['Service']}"
    )
    severity = first_finding["Severity"]

    with (
        patch.object(
            engine.compliance_engine,
            "get_semantic_controls",
            return_value={
                "nist": [
                    {"id": "SC-7", "title": "Boundary Protection"},
                    {"id": "AC-4", "title": "Information Flow Enforcement"},
                ],
                "mitre": [{"id": "T1190", "name": "Exploit Public-Facing Application"}],
                "capec": [{"id": "CAPEC-88", "name": "OS Command Injection"}],
                "cwe": [{"id": "CWE-327", "name": "Use of Broken Crypto"}],
            },
        ),
        patch.object(engine.semantic_cache, "get", return_value=None),
    ):
        report = engine.generate_report(finding_name, severity, "HTTPS service exposed")

    assert report is not None
    assert len(report) > 50, "Report should be substantial"

    # Step 4: Save to database
    save_result = reporting.save_report(
        program="Complete Workflow Test",
        contract="CWT-001",
        finding=finding_name,
        severity=severity,
        content=report,
    )

    assert save_result is True, "Database save failed"

    # Step 5: Verify database storage
    total_saved, count, df_reports = reporting.get_metrics()

    assert count >= 1, "No reports found in database"
    assert finding_name in df_reports["finding"].values, "Finding not in database"

    # Step 6: Export to all formats
    from modules.reporting.html_export import generate_html_doc
    from modules.reporting.pdf_export import generate_pdf_doc
    from modules.reporting.word_export import generate_word_doc

    # PDF Export
    pdf_buffer = generate_pdf_doc(report, finding_name, severity)
    assert pdf_buffer is not None
    pdf_content = pdf_buffer.read()
    assert len(pdf_content) > 0
    assert pdf_content.startswith(b"%PDF")

    # HTML Export
    html_buffer = generate_html_doc(
        report, finding_name, severity, "Complete Workflow Test", "CWT-001"
    )
    assert html_buffer is not None
    html_content = html_buffer.read().decode("utf-8")
    assert len(html_content) > 0
    assert "<!DOCTYPE html>" in html_content

    # Word Export
    word_buffer = generate_word_doc(report, finding_name, severity)
    assert word_buffer is not None
    word_content = word_buffer.read()
    assert len(word_content) > 0
    assert word_content.startswith(b"PK")

    # Step 7: Verify compliance mappings in report
    assert any(keyword in report for keyword in ["NIST", "MITRE", "CWE", "CAPEC"])
