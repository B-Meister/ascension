"""Verification label propagation and governance tests for Project ASCENSION.

Validates:
- Exported reports default to 'AI Draft — Analyst Review Required'.
- Reports transition to 'Analyst Verified' only after explicit persisted review.
- Status propagates consistently across DOCX, PDF, HTML deliverables and database.
"""

import io
import os
import tempfile
import pytest

from modules.reporting.database import (
    get_db_connection,
    init_db,
    save_report,
    update_report_review,
)
from modules.reporting.html_export import generate_html_doc
from modules.reporting.pdf_export import generate_pdf_doc
from modules.reporting.word_export import generate_word_doc


@pytest.fixture
def temp_export_db():
    """Provides an isolated database for report verification testing."""
    fd, path = tempfile.mkstemp(suffix="_export_test.db")
    os.close(fd)
    init_db(path)
    yield path
    if os.path.exists(path):
        try:
            os.remove(path)
        except Exception:
            pass


def test_default_export_verification_status():
    """Verify that newly generated/exported deliverables default to 'AI Draft — Analyst Review Required'."""
    finding = "Remote Code Execution in Web App"
    severity = "Critical"
    content = "Detailed technical evidence"
    metadata = {
        "host": "192.168.1.50",
        "port": "443/tcp",
        "service": "https",
        "cvss": "9.8",
    }

    # 1. DOCX Export
    docx_io = generate_word_doc(content, finding, severity, metadata=metadata)
    assert isinstance(docx_io, io.BytesIO)
    from docx import Document

    docx_doc = Document(docx_io)
    # Check tables for verification status
    table_texts = []
    for t in docx_doc.tables:
        for row in t.rows:
            table_texts.append(" ".join(cell.text for cell in row.cells))
    full_table_text = "\n".join(table_texts)

    assert "AI Draft — Analyst Review Required" in full_table_text
    assert "Analyst Verified" not in full_table_text

    # 2. PDF Export
    pdf_io = generate_pdf_doc(content, finding, severity, metadata=metadata)
    assert isinstance(pdf_io, io.BytesIO)
    import pypdf

    reader = pypdf.PdfReader(pdf_io)
    pdf_text = "\n".join(page.extract_text() for page in reader.pages)
    assert "AI Draft" in pdf_text or "Analyst Review Required" in pdf_text
    assert "Analyst Verified" not in pdf_text

    # 3. HTML Export
    html_io = generate_html_doc(content, finding, severity, metadata=metadata)
    html_text = html_io.getvalue().decode("utf-8") if isinstance(html_io, io.BytesIO) else str(html_io)
    assert "AI Draft — Analyst Review Required" in html_text
    assert '<td class="meta-val">Analyst Verified</td>' not in html_text


def test_explicit_persisted_review_action(temp_export_db):
    """Verify that reports transition to 'Analyst Verified' only after explicit review action."""
    # Step 1: Save report (defaults to Draft)
    saved = save_report(
        program="GovProgram",
        contract="CTR-SEC-01",
        finding="Unauthenticated API Endpoint",
        severity="High",
        content="Evidence",
        host="10.10.10.5",
        db_path=temp_export_db,
    )
    assert saved is True

    conn = get_db_connection(temp_export_db)
    try:
        c = conn.cursor()
        c.execute("SELECT id, review_status FROM reports WHERE finding='Unauthenticated API Endpoint'")
        row = c.fetchone()
        assert row is not None
        report_id, status = row
        assert status == "AI Draft — Analyst Review Required"

        # Step 2: Explicitly mark as Analyst Verified
        review_ok = update_report_review(
            report_id=report_id,
            review_status="Analyst Verified",
            reviewed_by="Security_Analyst_42",
            notes="Manually audited and confirmed exploitability.",
            db_path=temp_export_db,
        )
        assert review_ok is True

        # Step 3: Verify updated status is persisted in the database
        c.execute("SELECT review_status, reviewed_by, reviewed_at FROM reports WHERE id=?", (report_id,))
        updated_row = c.fetchone()
        assert updated_row[0] == "Analyst Verified"
        assert updated_row[1] == "Security_Analyst_42"
        assert updated_row[2] != ""

    finally:
        conn.close()


def test_analyst_verified_propagates_to_exports():
    """Verify that when an explicit 'Analyst Verified' review is passed, deliverables reflect that status."""
    finding = "SQL Injection in Search Form"
    severity = "High"
    content = "Confirmed manual verification."
    metadata = {
        "host": "10.10.10.10",
        "review_status": "Analyst Verified",
        "verification_status": "Analyst Verified",
    }

    # 1. HTML Export
    html_io = generate_html_doc(content, finding, severity, metadata=metadata)
    html_text = html_io.getvalue().decode("utf-8") if isinstance(html_io, io.BytesIO) else str(html_io)
    assert "Analyst Verified" in html_text
    assert "AI Draft — Analyst Review Required" not in html_text

    # 2. DOCX Export
    from docx import Document

    docx_io = generate_word_doc(content, finding, severity, metadata=metadata)
    doc = Document(docx_io)
    table_texts = [
        " ".join(cell.text for cell in row.cells)
        for t in doc.tables
        for row in t.rows
    ]
    full_table_text = "\n".join(table_texts)
    assert "Analyst Verified" in full_table_text
    assert "AI Draft — Analyst Review Required" not in full_table_text
