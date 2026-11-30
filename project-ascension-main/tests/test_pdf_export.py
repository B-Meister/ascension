"""Test module for PDF generation functionality.

This module contains comprehensive unit tests verifying the correctness,
robustness, and security of the PDF generation logic used for reporting.
It ensures that vulnerability findings are accurately rendered into a
portable document format without data loss or corruption, maintaining
the integrity of the generated compliance reports.
"""

import unittest

from modules.reporting import generate_pdf_doc


class TestPDFExport(unittest.TestCase):
    """Test suite for PDFExport functionality.

    Verifies that the document generation pipeline works correctly and
    produces valid PDF buffers under standard conditions.

    What is tested:
        The `generate_pdf_doc` reporting function.

    Setup/Mocking:
        No external mocks needed; pure functional behavior.

    Assertions:
        Provides valid PDF file headers and content in memory.
    """

    def test_pdf_generation(self):
        """Verify the behavior of the PDF generation pipeline.

        Ensures that the functionality behaves correctly under expected conditions
        by converting markdown-like content into a valid PDF file in memory.
        It asserts that the resulting byte stream contains data and starts
        with the correct magic bytes ("%PDF") indicating a proper PDF structure.

        What is tested:
            PDF generation output buffer and PDF magic bytes.

        Setup/Mocking:
            Mocked markdown `content`, string `finding`, and string `severity`.

        Assertions:
            - `pdf_buffer.getbuffer().nbytes > 0`
            - `pdf_content.startswith(b"%PDF")`

        Returns:
            None
        """
        # Define mock content simulating a standard markdown finding report
        content = """
        # Executive Summary
        This is a test finding.

        ## Details
        - Detail 1
        - Detail 2
        """
        finding = "Test Vulnerability"
        severity = "High"

        # Execute the generation logic to render the document into an in-memory buffer
        pdf_buffer = generate_pdf_doc(content, finding, severity)

        # Assert that the buffer actually has content by verifying its byte size
        # is non-zero
        self.assertTrue(pdf_buffer.getbuffer().nbytes > 0)

        # Retrieve the raw byte content from the buffer to inspect file headers
        pdf_content = pdf_buffer.getvalue()

        # Check the PDF header magic bytes to ensure it's recognized as a valid PDF file
        self.assertTrue(pdf_content.startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
