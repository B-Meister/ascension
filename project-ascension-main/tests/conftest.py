"""Pytest configuration file for the Ascension test suite.

This module provides common fixtures and configurations used across the
various test modules. It is essential for test isolation and environment
setup, handling tasks such as temporary directory creation, database
mocking, global configuration resetting, and injecting mocked dependencies
to prevent tests from mutating the actual system state or requiring live
external services.
"""

import copy
import logging
import os
import shutil
import sys
import tempfile
from unittest.mock import MagicMock, patch

import pytest

# Add project root to sys.path BEFORE importing any project modules
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from modules.ai_engine import AIEngine
from modules.reporting import database as reporting
from modules.config import Config

# Store original Config values at import time (before any tests run)
# Only store actual field values (Pydantic model fields), not internal attributes


_ORIGINAL_CONFIG_VALUES = {}
for attr in type(Config).model_fields:
    val = getattr(Config, attr)
    try:
        _ORIGINAL_CONFIG_VALUES[attr] = copy.deepcopy(val)
    except Exception:
        _ORIGINAL_CONFIG_VALUES[attr] = val


@pytest.fixture(autouse=True)
def reset_config():
    """Reset Config field values before and after each test to prevent test pollution.

    This autouse fixture ensures that any modifications to the global `Config`
    object made during a test do not leak into subsequent tests. It captures
    the original state at import time and restores it around every test run.
    It uses Pydantic's `model_fields` to selectively reset actual configuration
    values while safely bypassing internal Pydantic metadata. It additionally
    clears Streamlit caches and reloads specific modules that might have cached
    stale configuration values.

    What is tested:
        Provides isolated configuration for tests.

    Setup/Mocking:
        Restores Config fields and clears Streamlit caches.

    Assertions:
        None

    Args:
        None

    Yields:
        None

    Raises:
        None
    """
    import copy

    # Restore all Config field values BEFORE the test runs
    for attr, value in _ORIGINAL_CONFIG_VALUES.items():
        try:
            object.__setattr__(Config, attr, copy.deepcopy(value))
        except (AttributeError, TypeError):
            pass  # Skip read-only or non-copyable attributes

    # Force reload of modules that cache Config values at import time
    try:
        import importlib

        import modules.reporting.word_export

        importlib.reload(modules.reporting.word_export)
    except Exception:
        pass  # Ignore if not yet imported

    # Clear Streamlit caches to prevent test pollution
    try:
        import streamlit as st

        st.cache_data.clear()
        st.cache_resource.clear()
    except (ImportError, Exception):
        pass  # Streamlit not available or caches not initialized

    yield

    # Restore all Config field values AFTER the test runs as well
    for attr, value in _ORIGINAL_CONFIG_VALUES.items():
        try:
            object.__setattr__(Config, attr, copy.deepcopy(value))
        except (AttributeError, TypeError):
            pass  # Skip read-only or non-copyable attributes


@pytest.fixture
def temp_session_dir():
    """Creates a temporary directory for session files.

    What is tested:
        Provides a temporary session directory for tests requiring file I/O.

    Setup/Mocking:
        Creates a temporary directory using tempfile.mkdtemp and yields it.
        Cleans up the directory after the test completes.

    Assertions:
        None

    Args:
        None

    Yields:
        str: Path to the temporary directory.

    Raises:
        None
    """
    test_dir = tempfile.mkdtemp()
    yield test_dir
    if os.path.exists(test_dir):
        shutil.rmtree(test_dir, ignore_errors=True)


@pytest.fixture
def temp_log_dir():
    """Creates a temporary directory for log files.

    What is tested:
        Provides a temporary log directory for tests requiring log file I/O.

    Setup/Mocking:
        Creates a temporary directory using tempfile.mkdtemp and yields it.
        Cleans up the directory after the test completes.

    Assertions:
        None

    Args:
        None

    Yields:
        str: Path to the temporary log directory.

    Raises:
        None
    """
    test_dir = tempfile.mkdtemp()
    yield test_dir
    if os.path.exists(test_dir):
        shutil.rmtree(test_dir, ignore_errors=True)


@pytest.fixture
def test_db():
    """Creates a temporary SQLite database file for testing.

    What is tested:
        Provides a temporary SQLite database for database-related tests.

    Setup/Mocking:
        Creates a temporary file, patches Config.DB_PATH, and initializes the DB.
        Cleans up the file after the test completes.

    Assertions:
        None

    Args:
        None

    Yields:
        str: Path to the temporary SQLite database file.

    Raises:
        None
    """
    # Create a temp file for the DB
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)

    # Patch Config.DB_PATH using object.__setattr__ to bypass Pydantic validation
    original_db_path = Config.DB_PATH
    object.__setattr__(Config, "DB_PATH", path)

    # Initialize DB
    reporting.init_db()

    yield path

    # Teardown
    object.__setattr__(Config, "DB_PATH", original_db_path)
    if os.path.exists(path):
        os.remove(path)


@pytest.fixture
def reset_loggers():
    """Reset 'ascension' and 'test' logger instances between tests.

    Logging handlers can persist across tests, leading to file locking
    conflicts (especially on Windows) or duplicated log lines. This fixture
    iterates through all tracked loggers, safely closes their handlers, and
    clears them to ensure a clean slate for each test.

    What is tested:
        Provides an environment free of leftover log handlers.

    Setup/Mocking:
        Closes and removes handlers from 'ascension' and 'test.' loggers.

    Assertions:
        None

    Args:
        None

    Yields:
        None

    Raises:
        None
    """
    yield
    # Clear only ascension loggers
    for logger_name in list(logging.Logger.manager.loggerDict.keys()):
        if logger_name.startswith("ascension") or logger_name.startswith("test."):
            test_logger = logging.getLogger(logger_name)
            for handler in list(test_logger.handlers):
                try:
                    handler.close()
                except Exception:
                    pass
            test_logger.handlers.clear()
            test_logger.propagate = False


@pytest.fixture
def mock_ai_engine(tmp_path):
    """Creates a mock AI engine for testing.

    Patches the RAG engine creation and inference provider to avoid
    needing real models during testing, effectively isolating logic.

    What is tested:
        Provides a fully mocked AI engine setup for logic tests.

    Setup/Mocking:
        Mocks InferenceProviderFactory, create_rag_engine, and OllamaProvider.
        Mutates Config to override vector DB path and other settings.

    Assertions:
        None

    Args:
        tmp_path (pathlib.Path): Pytest fixture providing a temporary directory path.

    Yields:
        tuple: A tuple containing:
            - AIEngine: The mock AI engine instance.
            - MagicMock: The mock inference provider's generate method.
            - MagicMock: The mock RAG engine.

    Raises:
        None
    """
    # Create a temporary directory for the vector DB to isolate test data
    test_db_dir = str(tmp_path / "vector_db")

    # Mutate Config directly using object.__setattr__ to bypass frozen Pydantic validation.
    # Pydantic v2 models can restrict runtime assignments; this approach forcibly injects
    # test-specific configuration values to ensure the engine uses mocked endpoints.
    object.__setattr__(Config, "VECTOR_DB_PATH", test_db_dir)
    object.__setattr__(Config, "MODEL_NAME", "test-model")
    object.__setattr__(Config, "INFERENCE_ENGINE", "ollama")
    object.__setattr__(Config, "OLLAMA_MAX_REQUESTS_PER_MINUTE", 100)
    object.__setattr__(Config, "SEVERITY_HOURS", {"High": 5})
    object.__setattr__(Config, "RAG_CHUNK_SIZE_NIST", 1000)
    object.__setattr__(Config, "RAG_CHUNK_SIZE_DEFAULT", 1000)
    object.__setattr__(Config, "RAG_CHUNK_OVERLAP", 200)
    object.__setattr__(Config, "SEMANTIC_CACHE_ENABLED", False)
    object.__setattr__(Config, "HYDE_ENABLED", False)

    with (
        patch("modules.ai_engine.InferenceProviderFactory") as MockFactory,
        patch("modules.ai_engine.create_rag_engine") as MockCreateRAG,
        patch("modules.inference_provider.OllamaProvider.is_available"),
        patch("modules.inference_provider.OllamaProvider.generate") as mock_chat,
    ):
        # Setup RAG engine mock to simulate retrieving relevant context documents
        # without actually querying a live vector database or computing embeddings.
        mock_rag = MagicMock()
        mock_rag.search.return_value = [
            MagicMock(
                content="This is a test document content.",
                source="test_doc.txt",
                score=0.5,
            )
        ]
        mock_rag.hybrid_search.return_value = [
            MagicMock(
                content="This is a test document content.",
                source="test_doc.txt",
                score=0.5,
            )
        ]
        mock_rag.query.return_value = (
            "[SOURCE: test_doc.txt]\nThis is a test document content."
        )
        mock_rag.get_stats.return_value = {
            "document_count": 1,
            "chunk_count": 1,
        }
        mock_rag._embedding_manager = MagicMock()
        MockCreateRAG.return_value = mock_rag

        # Setup inference provider mock
        mock_provider = MagicMock()
        mock_provider.is_available.return_value = True
        mock_provider.generate.return_value = {
            "message": {"content": "Generated Report based on context"}
        }
        MockFactory.create_provider.return_value = mock_provider

        # Setup Chat response
        mock_chat.return_value = {
            "message": {"content": "Generated Report based on context"}
        }

        engine = AIEngine()

        yield engine, mock_provider.generate, mock_rag


class SessionState(dict):
    """Mock dictionary-like class simulating Streamlit's `session_state`.

    Allows attribute-style access (e.g., `state.key`) as well as
    dictionary-style access (e.g., `state['key']`) to mimic Streamlit's behavior.

    What is tested:
        Simulates Streamlit's session_state for frontend testing.

    Setup/Mocking:
        Overrides __getattr__ and __setattr__ to map to dict methods.

    Assertions:
        None
    """

    def __getattr__(self, key):
        """Retrieves an item using attribute access.

        What is tested:
            Attribute retrieval for mocked SessionState.

        Setup/Mocking:
            Maps attribute access to dictionary key lookup.

        Assertions:
            None

        Args:
            key (str): The key to retrieve.

        Returns:
            Any: The value associated with the key.

        Raises:
            AttributeError: If the key is not found in the dictionary.
        """
        try:
            return self[key]
        except KeyError:
            raise AttributeError(key)

    def __setattr__(self, key, value):
        """Sets an item using attribute access.

        What is tested:
            Attribute setting for mocked SessionState.

        Setup/Mocking:
            Maps attribute assignment to dictionary assignment.

        Assertions:
            None

        Args:
            key (str): The key to set.
            value (Any): The value to assign to the key.

        Returns:
            None

        Raises:
            None
        """
        self[key] = value


@pytest.fixture
def mock_streamlit():
    """Creates a mock Streamlit `session_state` for testing.

    What is tested:
        Provides a mocked Streamlit session state context.

    Setup/Mocking:
        Patches streamlit.session_state with an instance of SessionState pre-populated.

    Assertions:
        None

    Args:
        None

    Yields:
        SessionState: The mocked session state object pre-populated with test values.

    Raises:
        None
    """
    # Use SessionState instead of dict
    mock_state = SessionState()
    mock_state["program_name"] = "Test Program"
    mock_state["contract_id"] = "Test Contract"
    mock_state["scan_data"] = MagicMock()
    mock_state["scan_data"].empty = False

    with patch("streamlit.session_state", mock_state):
        yield mock_state
