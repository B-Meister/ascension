"""Test module for AI engine streaming error handling.

This module contains unit tests verifying the correctness and robustness
of error reporting when exceptions occur during generator-based streams
in AIEngine methods. It covers scenarios such as report generation,
report refinement, and exploit generation failing mid-stream due to
provider or connection issues.
"""

from unittest.mock import MagicMock, patch

import pytest

from modules.ai_engine import AIEngine


@pytest.fixture
def streaming_mock_ai_engine():
    """Provide an AIEngine instance with mocked dependencies.

    This fixture creates an `AIEngine` with mocked out RAG engines,
    inference providers, and filesystem operations. This allows testing
    the error handling logic without requiring active LLM endpoints or
    real file system reads/writes.

    Returns:
        AIEngine: An AIEngine instance configured with mocked components.
    """
    # Patch all external dependencies that the AIEngine initialization
    # or execution might touch to maintain test isolation.
    with (
        patch("modules.ai_engine.create_rag_engine") as mock_rag_factory,
        patch(
            "modules.ai_engine.InferenceProviderFactory.create_provider"
        ) as mock_provider_factory,
        patch("modules.ai_engine.os.path.exists", return_value=True),
        patch("modules.ai_engine.open", create=True),
        patch("modules.ai_engine.json.load", return_value={}),
    ):
        mock_rag = MagicMock()
        mock_rag._embedding_manager = MagicMock()
        mock_rag_factory.return_value = mock_rag

        # Configure provider mock to simulate an available, working provider
        # The specific error side effects will be set by individual tests
        mock_provider = MagicMock()
        mock_provider.is_available.return_value = True
        mock_provider_factory.return_value = mock_provider

        engine = AIEngine()
        yield engine


def test_generate_report_stream_error(streaming_mock_ai_engine):
    """Verifies that generate_report yields an error message when streaming fails.

    If an exception occurs during the underlying provider's generation
    process (e.g., connection lost), the generator should catch the
    exception and yield a formatted error message rather than crashing.

    Setup/Mocking Strategy:
        Uses the `streaming_mock_ai_engine` fixture with mocked RAG and Inference providers.
        Configures the mocked provider's `generate` method to raise an Exception ("Connection lost").
        Patches `check_connection` to return True to bypass early exit logic.

    Expected Assertions:
        - The generator yields exactly one chunk containing the error.
        - The yielded chunk's content contains the specific "Error: Connection lost" string.
    """
    # Configure provider to raise an exception when generate is called,
    # simulating a network interruption or provider crash.
    streaming_mock_ai_engine.provider.generate.side_effect = Exception(
        "Connection lost"
    )

    # Bypass the initial connection check so we reach the streaming logic
    with patch.object(streaming_mock_ai_engine, "check_connection", return_value=True):
        generator = streaming_mock_ai_engine.generate_report(
            "finding", "High", "notes", stream=True
        )

        # Consume the generator fully to trigger the mocked exception
        results = list(generator)

        # Verify the generator gracefully yielded a single error chunk
        assert len(results) == 1
        assert "Error: Connection lost" in results[0]["message"]["content"]


def test_refine_report_stream_error(streaming_mock_ai_engine):
    """Verifies that refine_report yields an error message when streaming fails.

    Similar to generate_report, the refine_report method must gracefully
    handle underlying exceptions from the provider and return a clear
    error string in the expected generator output format.

    Setup/Mocking Strategy:
        Uses the `streaming_mock_ai_engine` fixture with mocked dependencies.
        Sets the provider's `generate` side_effect to an Exception ("API Error").
        Patches `check_connection` to bypass early validation.

    Expected Assertions:
        - The generator yields exactly one chunk.
        - The chunk content contains the word "Error" and the specific "API Error" string.
    """
    # Simulate an API error during the refinement generation step
    streaming_mock_ai_engine.provider.generate.side_effect = Exception("API Error")

    with patch.object(streaming_mock_ai_engine, "check_connection", return_value=True):
        generator = streaming_mock_ai_engine.refine_report(
            "report", "feedback", stream=True
        )

        # Consume generator and validate error encapsulation
        results = list(generator)
        assert len(results) == 1
        assert (
            "Error" in results[0]["message"]["content"]
            and "API Error" in results[0]["message"]["content"]
        )


def test_generate_exploit_stream_error(streaming_mock_ai_engine):
    """Verifies that generate_exploit_script yields an error message when streaming fails.

    Ensures that script generation, which may be a long-running process,
    safely wraps provider timeouts or failures into a yielded error message
    so the UI can alert the user.

    Setup/Mocking Strategy:
        Uses the `streaming_mock_ai_engine` fixture.
        Simulates a timeout exception by setting `generate` side_effect to Exception("Timeout").
        Patches `check_connection` to bypass early validation.

    Expected Assertions:
        - The generator yields exactly one error chunk.
        - The error chunk contains the text "Error: Timeout".
    """
    # Simulate a timeout from the provider to verify error fallback yielding
    streaming_mock_ai_engine.provider.generate.side_effect = Exception("Timeout")

    with patch.object(streaming_mock_ai_engine, "check_connection", return_value=True):
        generator = streaming_mock_ai_engine.generate_exploit_script(
            "vuln", "details", stream=True
        )

        # Consume generator to capture the fallback error message
        results = list(generator)
        assert len(results) == 1
        assert "Error: Timeout" in results[0]["message"]["content"]
