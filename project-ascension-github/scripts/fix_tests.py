"""Project ASCENSION | Automated Test Fixer.

This script provides an automated patching utility designed to refactor specific
test files within the pytest suite. Its primary objective is to transition test
cases from using legacy mocked configuration objects (`MockConfig`) to fully
utilizing the actual `Config` class implementation.

This systematic refactoring ensures that unit and integration tests remain
robust and aligned with internal architectural shifts regarding application
state management, ultimately reducing test fragility.
"""


def fix_file(filepath):
    """Update a test file to replace configuration mocks with the concrete Config class.

    This routine performs a sequence of deterministic string replacements on a given
    Python test file. It dynamically injects the concrete `Config` import if it is
    absent. Furthermore, it unwraps `unittest.mock.patch` context managers related
    to the configuration module by substituting them with an unconditional `if True:`
    block, which seamlessly preserves the existing indentation level. Finally, it
    converts all instances of `MockConfig` access to standard `Config` access.

    Args:
        filepath (str): The relative or absolute path to the Python test file
            that requires patching.

    Returns:
        None: This function executes side-effects by directly mutating the
        target file on disk.

    Raises:
        IOError: If the target test file cannot be read or overwritten.
    """
    # Open and read the test file with explicit encoding for safety.
    with open(filepath, "r", encoding="utf-8") as f:
        content = f.read()

    # Inject the actual Config import statement immediately following pytest.
    # This ensures that Config is available in the test file's namespace
    # once the mocking logic is removed.
    if "from modules.config import Config" not in content:
        content = content.replace(
            "import pytest", "import pytest\nfrom modules.config import Config"
        )

    # Convert typical single-patch context managers into an `if True:` block.
    # This approach successfully neutralizes the mock without requiring a
    # complex AST manipulation to outdent all the inner contents of the with-block.
    content = content.replace(
        "with patch('modules.ai_engine.Config') as MockConfig:", "if True:"
    )
    content = content.replace("MockConfig.", "Config.")

    # Substitute specific double-patch contexts (e.g., in test_integration_workflow.py).
    # Accounting for line continuation characters and varied indentation.
    content = content.replace(
        "with patch('modules.reporting.database.Config') as MockDBConfig, \\\n         patch('modules.ai_engine.Config') as MockAIConfig:",
        "if True:",
    )
    content = content.replace(
        "with patch('modules.reporting.database.Config') as MockDBConfig:\\n         patch('modules.ai_engine.Config') as MockAIConfig:",
        "if True:",
    )

    # Map the remaining database and AI specific mocked config instances
    # to the unified real Config class.
    content = content.replace("MockDBConfig.", "Config.")
    content = content.replace("MockAIConfig.", "Config.")

    # Persist the mutations back to disk.
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(content)


# Apply fixes to specific test files
fix_file("tests/test_ai_stats.py")
fix_file("tests/test_integration_exploit_workflow.py")
fix_file("tests/test_integration_rag_pipeline.py")
fix_file("tests/test_integration_workflow.py")
print("Fixed files")
