"""Tests for the AI engine components.

This test module specifically focuses on verifying the functionality of the
`NISTControlSplitter` which is responsible for chunking NIST-related compliance
texts effectively based on standard control headers.
"""

from modules.rag_engine import NISTControlSplitter


def test_nist_control_splitter_edge_cases():
    """Test boundary and error-handling conditions for the NISTControlSplitter.

    What is being tested:
        Verifies the behavior of `NISTControlSplitter.split_text` across various
        anomalous inputs to ensure it handles errors gracefully.

    Setup/Mocking Strategy:
        No external mocking is required. A raw instance of `NISTControlSplitter`
        is initialized.

    Expected Assertions:
        - Empty strings safely return an empty list.
        - Text completely lacking NIST control headers returns a single chunk.
        - Extremely large single controls that dramatically exceed configured chunk size limits are split appropriately.
        - Text containing malformed or pseudo control IDs ensures robust parsing logic without exceptions.

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    splitter = NISTControlSplitter()

    # 1. Empty input should return an empty list
    assert splitter.split_text("") == []

    # 2. Input without control headers should be kept as a single chunk
    text = "This is a random text without any NIST control headers."
    chunks = splitter.split_text(text)
    assert len(chunks) == 1
    assert chunks[0] == text

    # 3. Large single control should be split by the underlying chunk size limit
    large_text = "AC-1 " + "x" * 2000
    # The default chunk size will slice the large `AC-1` block into multiple
    # successive chunks to ensure vector DB embedding constraints are respected.
    chunks = splitter.split_text(large_text)
    assert len(chunks) > 1
    assert chunks[0].startswith("AC-1")

    # 4. Malformed IDs should be treated as normal text and not crash the splitter
    malformed_text = (
        "AC-1 This is valid. AC-999 This is also valid. XYZ-1 This is malformed."
    )
    chunks = splitter.split_text(malformed_text)
    # Depending on the regex implementation, it might split on AC-1 and AC-999
    # but strictly ignore XYZ-1. The primary assertion is that it doesn't throw
    # an exception and returns at least one successfully processed chunk.
    assert len(chunks) >= 1


def test_nist_control_splitter_standard_behavior():
    """Test standard semantic chunking behavior of the NISTControlSplitter.

    What is being tested:
        Ensures that a properly formatted text document containing multiple distinct
        NIST controls is correctly delineated and split into respective chunks.

    Setup/Mocking Strategy:
        Initializes the splitter with an unusually small chunk size and zero overlap
        to artificially force fragmentation of the small test payload.

    Expected Assertions:
        - The total number of resulting chunks is at least 2.
        - Structural content and control ID headers (e.g., 'AC-1', 'AC-2') are faithfully
          preserved in the combined text.
        - At least one chunk explicitly begins with the 'AC-1' header prefix.
        - The 'AC-2' marker was not dropped during splitting.

    Args:
        None

    Returns:
        None

    Raises:
        None
    """
    # Initialize the splitter with an unusually small chunk size and zero overlap
    # to artificially force fragmentation of the small test payload.
    splitter = NISTControlSplitter(chunk_size=100, chunk_overlap=0)
    text = """
    AC-1 ACCESS CONTROL POLICY AND PROCEDURES
    The organization develops, documents, and disseminates...

    AC-2 ACCOUNT MANAGEMENT
    The organization identifies and selects the following types of information system accounts...
    """
    chunks = splitter.split_text(text)
    assert len(chunks) >= 2

    # Verify content is preserved across chunks when rejoined
    combined_content = " ".join(chunks)
    assert "AC-1" in combined_content
    assert "AC-2" in combined_content

    # Verify structural splitting successfully occurred (at least one chunk
    # must explicitly begin with the AC-1 header prefix)
    assert any(c.strip().startswith("AC-1") for c in chunks)

    # Note: Because the chunk size is tiny, AC-2 might be placed at the
    # beginning of a chunk or aggregated in the middle. The assertion merely
    # checks that the `AC-2` marker was not dropped during splitting.
    assert any("AC-2" in c for c in chunks)


def test_prompts_architecture_and_persona():
    """Verify data/prompts.json enforces default-model instruction following and persona."""
    import json
    import os
    from modules.config import Config

    prompts_path = Config.PROMPTS_PATH
    assert os.path.exists(prompts_path), f"Prompts file not found at {prompts_path}"

    with open(prompts_path, "r", encoding="utf-8") as f:
        prompts = json.load(f)

    assert "generate_report" in prompts
    gen = prompts["generate_report"]

    system_prompt = gen.get("system", "")
    user_template = gen.get("user_template", "")

    # Persona & fluff assertions
    assert "Penetration Tester" in system_prompt
    assert "conversational" in system_prompt.lower()
    assert "fluff" in system_prompt.lower()

    # Enforce strictly no emojis in prompts
    emoji_pattern = any(ord(char) > 0x1F000 for char in system_prompt + user_template)
    assert not emoji_pattern, "Prompts must not contain emojis."

    # Enforce all required structured sections
    required_sections = [
        "Executive Summary",
        "Technical Details",
        "Defense Failure Analysis",
        "Step-by-Step Hardening Guidance (exact CLI commands)",
        "Artifact Cleanup",
        "Estimated Time to Fix",
    ]

    for section in required_sections:
        assert section in user_template, f"Required section '{section}' missing from user_template"


def test_remediation_times_loading():
    """Verify remediation_times.json loads properly into AIEngine with nested data support."""
    import json
    import os
    from modules.config import Config

    rem_path = Config.REMEDIATION_TIMES_PATH
    assert os.path.exists(rem_path)

    with open(rem_path, "r", encoding="utf-8") as f:
        raw = json.load(f)

    assert "data" in raw
    assert "metadata" in raw
    assert raw["metadata"]["version"] == "1.0.0"

    # Verify AIEngine loads the data dict directly
    from modules.ai_engine import AIEngine
    from unittest.mock import patch

    with (
        patch("modules.ai_engine.create_rag_engine"),
        patch("modules.ai_engine.InferenceProviderFactory.create_provider"),
    ):
        engine = AIEngine()
        assert isinstance(engine.remediation_times, dict)
        assert "SQL Injection" in engine.remediation_times
        assert "time" in engine.remediation_times["SQL Injection"]
        assert "skill" in engine.remediation_times["SQL Injection"]
        assert "XSS" in engine.remediation_times
        assert "RCE" in engine.remediation_times


def test_select_model_keyword_heuristics():
    """Verify _select_model uses deterministic keyword heuristics."""
    from unittest.mock import MagicMock, patch
    from modules.ai_engine import AIEngine
    from modules.config import Config

    with (
        patch("modules.ai_engine.create_rag_engine"),
        patch("modules.ai_engine.InferenceProviderFactory.create_provider"),
        patch.object(Config, "MODEL_NAME", "primary-model"),
        patch.object(Config, "MODEL_NAME_HEAVY", "heavy-model"),
        patch.object(Config, "MODEL_NAME_CLOUD", "cloud-model"),
        patch.object(Config, "MODEL_NAME_WEB", "web-model"),
    ):
        engine = AIEngine()
        # Mock provider get_loaded_models to return empty list (no single-model constraint)
        engine.provider = MagicMock()
        engine.provider.get_loaded_models.return_value = []

        # 1. Cloud keywords -> Cloud model
        assert engine._select_model("Medium", "AWS S3 Bucket Public Access") == "cloud-model"
        assert engine._select_model("High", "Azure Key Vault Exposed") == "cloud-model"
        assert engine._select_model("Low", "Cloud Storage Misconfiguration") == "cloud-model"

        # 2. Web keywords -> Web model
        assert engine._select_model("Medium", "Reflected XSS in login form") == "web-model"
        assert engine._select_model("Critical", "SQLi in user authentication") == "web-model"
        assert engine._select_model("Low", "OWASP Top 10 API Flaw") == "web-model"

        # 3. Non-keyword findings: Heavy for Critical/High
        assert engine._select_model("Critical", "SMBv1 Enabled on Domain Controller") == "heavy-model"
        assert engine._select_model("High", "Weak Password Policy") == "heavy-model"

        # 4. Non-keyword findings: Primary for Medium/Low
        assert engine._select_model("Medium", "Missing HTTP Security Headers") == "primary-model"
        assert engine._select_model("Low", "Information Disclosure via Banner") == "primary-model"


def test_select_model_single_loaded_ollama_model():
    """Verify _select_model prevents VRAM reloading when only one model is loaded in Ollama."""
    from unittest.mock import MagicMock, patch
    from modules.ai_engine import AIEngine
    from modules.config import Config

    with (
        patch("modules.ai_engine.create_rag_engine"),
        patch("modules.ai_engine.InferenceProviderFactory.create_provider"),
        patch.object(Config, "MODEL_NAME", "primary-model"),
        patch.object(Config, "MODEL_NAME_HEAVY", "heavy-model"),
        patch.object(Config, "MODEL_NAME_CLOUD", "cloud-model"),
    ):
        engine = AIEngine()
        engine.provider = MagicMock()
        # Simulate Ollama having only 1 model currently loaded in VRAM
        engine.provider.get_loaded_models.return_value = ["currently-loaded-model:latest"]

        # Regardless of finding content or severity, return the loaded model to prevent VRAM reloading
        assert engine._select_model("Critical", "AWS S3 Misconfiguration") == "currently-loaded-model:latest"
        assert engine._select_model("Low", "General Finding") == "currently-loaded-model:latest"


def test_generate_report_stream_phase1_and_caching():
    """Verify generate_report when stream=True streams Phase 1 directly, avoids CoT verifier, and caches."""
    from unittest.mock import MagicMock, patch
    from modules.ai_engine import AIEngine

    with (
        patch("modules.ai_engine.create_rag_engine"),
        patch("modules.ai_engine.InferenceProviderFactory.create_provider"),
        patch("modules.ai_engine.os.path.exists", return_value=True),
        patch("modules.ai_engine.open", create=True),
        patch("modules.ai_engine.json.load", return_value={}),
    ):
        engine = AIEngine()
        engine.provider = MagicMock()
        engine.provider.is_available.return_value = True
        engine.provider.get_loaded_models.return_value = []

        # Mock generator chunks for Phase 1 streaming
        chunks = [
            {"message": {"content": "Executive Summary: "}},
            {"message": {"content": "High risk vulnerability detected."}},
        ]
        engine.provider.generate.return_value = iter(chunks)

        with (
            patch.object(engine, "check_connection", return_value=True),
            patch.object(engine, "query_knowledge_base", return_value=""),
            patch.object(engine.compliance_engine, "get_semantic_controls", return_value=[]),
            patch.object(engine.compliance_engine, "format_compliance_context", return_value=""),
            patch.object(engine.semantic_cache, "get", return_value=None),
            patch.object(engine.semantic_cache, "set") as mock_cache_set,
        ):
            generator = engine.generate_report(
                "SQL Injection", "High", "Test notes", stream=True
            )

            # Consume stream
            streamed_chunks = list(generator)

            # 1. Tokens streamed directly
            assert len(streamed_chunks) == 2
            assert streamed_chunks[0]["message"]["content"] == "Executive Summary: "
            assert streamed_chunks[1]["message"]["content"] == "High risk vulnerability detected."

            # 2. Only Phase 1 generator was called (stream=True, verifier pass was skipped)
            assert engine.provider.generate.call_count == 1
            call_kwargs = engine.provider.generate.call_args[1]
            assert call_kwargs["stream"] is True

            # 3. Final accumulated content was saved in semantic_cache
            mock_cache_set.assert_called_once()
            args, _ = mock_cache_set.call_args
            assert args[0].startswith("REPORT|SQL Injection|High|Test notes|")
            assert args[1] == "Executive Summary: High risk vulnerability detected."
