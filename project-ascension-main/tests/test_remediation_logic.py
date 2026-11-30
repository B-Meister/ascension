"""Test module for remediation logic injection and fallback handling.

This module validates the core business logic of the AI Engine's report generation,
specifically focusing on how standard and fallback remediation time estimates
are injected into the generated reports. It ensures the AI Engine correctly
applies configured remediation strategies based on finding types and severity levels,
thereby guaranteeing consistent and accurate reporting for security vulnerabilities.
"""

import pytest
from unittest.mock import patch, MagicMock


from modules.ai_engine import AIEngine


@pytest.fixture
def ai_engine():
    """Provide a comprehensively mocked AIEngine instance for testing.

    What is being tested:
        Provides the necessary mocked environment to evaluate internal remediation logic.

    Setup/Mocking Strategy:
        Establishes a controlled environment by mocking external dependencies
        like the RAG engine, inference providers, and file system operations via `patch`.
        Pre-loads internal states, such as semantic caching and predefined
        remediation times, to ensure deterministic outputs.

    Expected Assertions:
        - Yields a fully initialized AIEngine instance loaded with mocked components.

    Yields:
        AIEngine: An instance of the AIEngine with mocked components and pre-configured data.
    """
    with (
        patch("modules.ai_engine.create_rag_engine") as mock_rag_factory,
        patch(
            "modules.ai_engine.InferenceProviderFactory.create_provider"
        ) as mock_prov_factory,
        patch("modules.ai_engine.os.makedirs"),
        patch("modules.ai_engine.get_shared_ai_engine") as mock_get_shared,
    ):
        # Setup mock RAG engine and its internal embedding manager to simulate
        # vector search
        mock_rag = MagicMock()
        mock_embed_obj = MagicMock()

        # Mock embedding logic to return a constant fixed-dimension dummy vector
        # for queries
        mock_embed_obj.embed_query.return_value = [0.1, 0.2, 0.3]

        def embed_docs_side_effect(texts):
            """Return a dummy embedding for each input text document."""
            return [[0.1, 0.2, 0.3] for _ in texts]

        mock_embed_obj.embed_documents.side_effect = embed_docs_side_effect
        mock_rag._embedding_manager = mock_embed_obj
        mock_rag_factory.return_value = mock_rag

        # Configure the mock language model provider to always succeed and return
        # dummy content
        mock_provider = MagicMock()
        mock_provider.is_available.return_value = True
        mock_provider.generate.return_value = {"message": {"content": "Report Content"}}
        mock_prov_factory.return_value = mock_provider

        engine = AIEngine()

        # Mock out the semantic cache to prevent unintended caching hits across
        # isolated tests
        engine.semantic_cache = MagicMock()
        engine.semantic_cache.route.return_value = None
        engine.semantic_cache.get.return_value = None

        mock_get_shared.return_value = engine

        # Inject mock prompts directly to bypass external file I/O operations
        engine.prompts = {
            "generate_report": {
                "system": "System Prompt",
                "user_template": "{finding} {severity} {user_notes} {rag_context}",
            }
        }

        # Pre-populate known remediation strategies specifically for the SQL
        # Injection test cases
        engine.remediation_times = {
            "sql injection": {
                "time": "4 hours",
                "skill": "Senior Developer",
                "details": "Standard remediation for SQL injection",
            }
        }
        yield engine


def test_standard_time_injection(ai_engine):
    """Test that standard remediation times are injected for known findings.

    What is being tested:
        Verifies that when a finding with a known remediation strategy
        is processed, the standard time estimate and required skill level
        are accurately injected into the generation prompt sent to the LLM.

    Setup/Mocking Strategy:
        Uses the `ai_engine` fixture and mocks the `check_connection` method
        to bypass external API connectivity checks. Prepares dummy vulnerability
        input ('SQL Injection in login form').

    Expected Assertions:
        - Asserts that the provider's `generate` method was called.
        - Asserts that the formatted generation prompt contains the expected
          '[STANDARD ESTIMATE DATA]' injection, time estimate, and required skill.

    Args:
        ai_engine (AIEngine): The mocked AIEngine instance fixture.
    """
    finding = "SQL Injection in login form"
    severity = "High"
    user_notes = "Found via manual testing."

    # Bypass the external API connectivity check
    with patch.object(ai_engine, "check_connection", return_value=True):
        ai_engine.generate_report(finding, severity, user_notes)

        # Intercept the arguments that were forwarded to the mocked LLM provider
        call_args_list = ai_engine.provider.generate.call_args_list
        assert len(call_args_list) > 0

        # Scan the forwarded prompts to confirm the standard estimate data was
        # correctly appended
        found_injection = False
        for call in call_args_list:
            user_content = (
                call[1].get("prompt")
                if "prompt" in call[1]
                else (call[0][0] if call[0] else "")
            )
            if (
                "[STANDARD ESTIMATE DATA]" in user_content
                and "Standard Time: 4 hours" in user_content
                and "Required Skill: Senior Developer" in user_content
            ):
                found_injection = True
                break

        assert found_injection, (
            "Standard time injection not found in any generation prompt."
        )


def test_fallback_time_injection(ai_engine):
    """Test that fallback remediation times are injected for unknown findings.

    What is being tested:
        Verifies the system's resilience when encountering unrecognized
        vulnerabilities, ensuring a dynamically calculated fallback time estimate
        is correctly injected.

    Setup/Mocking Strategy:
        Utilizes the `ai_engine` fixture and bypasses the connectivity check.
        Submits an unknown finding name ('Unknown Vulnerability 123') with
        a 'Critical' severity level.

    Expected Assertions:
        - Asserts that the LLM provider was called.
        - Asserts that the fallback time estimate (8.0 hours for Critical severity)
          was dynamically appended to the outgoing prompt.

    Args:
        ai_engine (AIEngine): The mocked AIEngine instance fixture.
    """
    finding = "Unknown Vulnerability 123"
    severity = "Critical"  # Should correspond to an 8.0 hours fallback estimate
    user_notes = "Found via fuzzing."

    # Bypass the external API connectivity check
    with patch.object(ai_engine, "check_connection", return_value=True):
        ai_engine.generate_report(finding, severity, user_notes)

        # Intercept the arguments that were forwarded to the mocked LLM provider
        call_args_list = ai_engine.provider.generate.call_args_list
        assert len(call_args_list) > 0

        # Scan the forwarded prompts to confirm the fallback estimate was
        # calculated and appended
        found_injection = False
        for call in call_args_list:
            user_content = (
                call[1].get("prompt")
                if "prompt" in call[1]
                else (call[0][0] if call[0] else "")
            )
            if (
                "[STANDARD ESTIMATE DATA]" in user_content
                and "Standard Time: 8.0 hours" in user_content
                and "Based on Critical severity" in user_content
            ):
                found_injection = True
                break

        assert found_injection, (
            "Fallback time injection not found in any generation prompt."
        )


def test_remediation_logic_edge_cases(ai_engine):
    """Test edge cases for remediation logic handling.

    What is being tested:
        Ensures the `generate_report` function remains robust and does
        not crash when subjected to malformed or extreme inputs.

    Setup/Mocking Strategy:
        Employs the `ai_engine` fixture, bypassing external network checks.
        Feeds the engine with empty strings, exceptionally large payloads (10000 chars),
        and SQL injection string payloads.

    Expected Assertions:
        - Implicitly asserts that the generation function handles these inputs
          gracefully without raising unhandled exceptions or crashing.

    Args:
        ai_engine (AIEngine): The mocked AIEngine instance fixture.
    """
    # Bypass the external API connectivity check
    with patch.object(ai_engine, "check_connection", return_value=True):
        # Ensure the system gracefully handles completely empty fields
        ai_engine.generate_report("", "", "")

        # Ensure the system doesn't crash on extremely long string inputs
        long_str = "A" * 10000
        ai_engine.generate_report(long_str, "High", "Notes")

        # Ensure the system doesn't crash when encountering special string
        # characters or injection attempts
        special_chars = "SQL ' Injection -- ; DROP TABLE"
        ai_engine.generate_report(special_chars, "High", "Notes")
