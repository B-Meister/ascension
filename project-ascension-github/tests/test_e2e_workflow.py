"""End-to-End AI Engine Workflow Integration Tests.

This module provides comprehensive integration tests that validate the complete
lifecycle of the AI Engine's primary workflows. It verifies the seamless orchestration
of document ingestion, semantic knowledge base retrieval (RAG), and context-aware
report generation, ensuring robust inter-component communication and data flow.
"""

from unittest.mock import patch


def test_e2e_workflow(mock_ai_engine):
    """Validate the complete Document Ingestion and Report Generation pipeline.

    What is tested:
        This test exercises the core RAG (Retrieval-Augmented Generation) workflow.
        It simulates ingesting a document into the vector database, searching for
        relevant context, and utilizing the compliance engine and LLM to synthesize
        a final report.

    Setup/Mocking:
        External I/O and model inference are heavily mocked to guarantee test determinism
        and speed. `mock_ai_engine` provides isolated instances of the AI Engine, chat interface,
        and Chroma DB. Functions like `os.path.exists`, `os.listdir`, and compliance getters are patched.

    Assertions:
        - Ingestion returns success and expected message.
        - Knowledge base retrieval yields the correct test document.
        - The LLM chat interface is called with a prompt containing the finding and RAG context.
        - The final report output matches the generated output.

    Args:
        mock_ai_engine (tuple): A pytest fixture providing an isolated tuple of
            (Mocked AI Engine Instance, Mocked Chat Interface, Mocked Chroma DB).
    """
    engine, mock_chat, MockChroma = mock_ai_engine

    # Phase 1: Ingestion
    # We utilize ingest_text_content over ingest_file to cleanly bypass file system I/O
    # dependencies, focusing the test purely on the database insertion logic.
    success, msg = engine.ingest_text_content(
        "This is a test document content.", source_name="test_doc.txt"
    )
    assert success
    assert "Successfully ingested" in msg
    MockChroma.ingest_text_content.assert_called_once_with(
        "This is a test document content.",
        source_name="test_doc.txt",
        category=None,
    )

    # Phase 2: Knowledge Retrieval (Search)
    # Although implicit during report generation, explicitly invoking the search
    # validates the retrieval phase. System calls (os.path) are mocked to prevent
    # the test from relying on local filesystem state.
    with (
        patch("modules.ai_engine.os.path.exists", return_value=True),
        patch("modules.ai_engine.os.listdir", return_value=["some_file"]),
    ):
        results = engine.search_knowledge_base("test")
        assert len(results) == 1
        assert results[0]["content"] == "This is a test document content."

    # Phase 3: Context-Aware Generation
    # We orchestrate an elaborate patching context to isolate the core logic.
    # The compliance engine and semantic cache are neutered to prevent
    # unintended external API calls or expensive embedding computations.
    with (
        patch("modules.ai_engine.os.path.exists", return_value=True),
        patch("modules.ai_engine.os.listdir", return_value=["some_file"]),
        patch("modules.ai_engine.os.listdir", return_value=["some_file"]),
        patch.object(
            engine.compliance_engine,
            "get_semantic_controls",
            return_value={"nist": [], "mitre": [], "capec": [], "cwe": []},
        ),
        patch.object(engine.semantic_cache, "get", return_value=None),
    ):
        report = engine.generate_report("SQL Injection", "High", "Fix it")

    # Verification: Assert the LLM inference function was correctly invoked.
    mock_chat.assert_called()

    # Introspection: Deep-dive into the mock's call arguments to extract the
    # exactly formatted user prompt that was dispatched to the LLM.
    user_content = str([c[1].get("prompt", "") for c in mock_chat.call_args_list])

    assert "SQL Injection" in user_content
    assert "This is a test document content." in user_content  # Context from RAG
    assert report == "Generated Report based on context"


def test_e2e_exploit_generation(mock_ai_engine):
    """Validate the specialized Exploit Script Generation workflow.

    What is tested:
        This test verifies the AI Engine's capability to orchestrate the generation
        of proof-of-concept exploit code, specifically parsing and extracting the code block
        from an LLM response.

    Setup/Mocking:
        The chat interface (`mock_chat`) is configured to simulate a realistic LLM response
        complete with standard markdown code block formatting to test the parser.

    Assertions:
        - The generated script matches the exact code extracted from the markdown block.
        - The mocked LLM chat interface is verified to have been called.

    Args:
        mock_ai_engine (tuple): A pytest fixture providing an isolated tuple of
            (Mocked AI Engine Instance, Mocked Chat Interface, Mocked Chroma DB).
    """
    engine, mock_chat, _ = mock_ai_engine

    # Setup: Configure the mock chat interface to simulate a realistic LLM response,
    # complete with standard markdown code block formatting to test the parser.
    mock_chat.return_value = {
        "message": {"content": '```python\nprint("Exploit")\n```'}
    }

    script = engine.generate_exploit_script(
        "SQL Injection", "http://target.com", "Python"
    )

    assert script == 'print("Exploit")'
    mock_chat.assert_called()
