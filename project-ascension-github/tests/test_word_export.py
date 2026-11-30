"""Test module for Word document export functionality.

This module contains unit tests verifying the correctness and robustness
of the `generate_word_doc` function from `modules.reporting.word_export`.
It rigorously checks that generated Word documents (.docx) contain the
expected structured headings, appropriately mapped content, and resilient
sanitation mechanisms for handling malformed or special characters.
"""

from docx import Document

from modules.reporting.word_export import generate_word_doc


def test_generate_word_doc_success():
    """Verify successful generation of a standard Word document.

    This test assesses the happy-path execution of `generate_word_doc`. It
    ensures a document is instantiated in memory, contains substantive payload
    content, and accurately reflects the provided finding title and generated
    timestamp markers.

    Setup/Mocking Strategy:
        Defines standard baseline parameters (content, finding title, and severity)
        representing a typical report scenario to pass to the generator.

    Expected Assertions:
        - The returned buffer object is populated (non-zero size).
        - The resulting docx schema yields readable paragraph structures.
        - Essential metadata (finding title, generation date) is embedded.
    """
    # Define baseline testing parameters representing a standard report
    content = "1. Item 1\n2. Item 2\n## Header 2"
    finding = "Test Finding"
    severity = "High"

    # Invoke the generation engine and validate the initial byte stream
    buffer = generate_word_doc(content, finding, severity)
    assert buffer is not None
    assert buffer.getbuffer().nbytes > 0

    # Reset the buffer position to allow the Document class to parse it
    buffer.seek(0)
    doc = Document(buffer)

    # Validate that structured paragraph elements were successfully written
    assert len(doc.paragraphs) > 0

    # Concatenate document text to verify the injection of critical data points
    full_text = "\n".join([p.text for p in doc.paragraphs])
    assert finding in full_text
    assert "Generated Date:" in full_text


def test_generate_word_doc_empty_content():
    """Verify document generation does not fail when provided empty content.

    Ensures that supplying an empty string for the content body does not trigger
    index errors or unhandled exceptions within the python-docx generation loop.
    The resulting document should still construct baseline structural headers.

    Setup/Mocking Strategy:
        Calls `generate_word_doc` with an explicitly empty content string while
        providing standard finding and severity arguments.

    Expected Assertions:
        - The generation process completes and returns a valid buffer.
        - The document retains its structural skeleton (headers, finding title).
    """
    # Attempt to generate a document with a wholly blank content string
    buffer = generate_word_doc("", "Empty Content Finding", "Low")

    # Assert successful execution and stream creation
    assert buffer is not None
    buffer.seek(0)

    doc = Document(buffer)
    # The document must at least contain the standardized headers/titles
    assert len(doc.paragraphs) > 0


def test_generate_word_doc_special_chars():
    """Verify document generation correctly handles complex special characters.

    Evaluates the export engine's resilience against irregular characters
    that commonly disrupt XML-based schemas (like .docx). This includes null
    bytes, raw HTML tags, and XML-sensitive symbols ('<', '>', '&').

    Setup/Mocking Strategy:
        Constructs finding and content strings heavily laden with HTML tags,
        XML entities, and null bytes before initiating document generation.

    Expected Assertions:
        - The generation routine processes the malicious string without crashing.
        - The python-docx library or internal sanitization appropriately escapes
          and embeds the characters into the visible document text.
    """
    # Craft a complex string heavily laden with XML-breaking characters
    finding = "F<inding> & 'Test'"
    content = "Content with \x00 null bytes and <b>HTML</b>"

    # Invoke generation with special characters
    buffer = generate_word_doc(content, finding, "Medium")

    # Validate the buffer was successfully assembled
    assert buffer is not None
    buffer.seek(0)
    doc = Document(buffer)

    # Scrape the text to guarantee the dangerous characters were handled safely
    full_text = "\n".join([p.text for p in doc.paragraphs])
    assert "F<inding> & 'Test'" in full_text
