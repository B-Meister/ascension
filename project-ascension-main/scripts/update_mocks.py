"""
Utility script to update mock paths in test files.

This script scans all Python files in the `tests/` directory and replaces
outdated mock paths for the Ollama engine with the updated provider paths.
It ensures that the test suite aligns with the new module architecture, specifically
updating 'modules.ai_engine.ollama' references to 'modules.inference_provider.OllamaProvider'.

This is an administrative script meant to be run once or as needed during refactoring.
"""

import glob
import logging

# Configure basic logging for the script to provide standard output messages.
logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")


def update_mock_paths(directory: str = "tests") -> None:
    """Scans and updates mock paths within Python test files.

    This function searches for all `.py` files in the specified directory.
    For each file, it reads the content and checks for outdated 'ollama'
    mock references. If found, it replaces them with the new
    'InferenceProvider' references and writes the changes back to the file.

    Args:
        directory (str): The path to the directory containing the test files.
                         Defaults to "tests".

    Returns:
        None: Modifies test files in place.

    Raises:
        OSError: If there are permission issues or directory access problems.
                 Individual file processing errors are caught and logged.
    """
    # Find all Python test files in the specified directory using a glob pattern.
    # We construct the search pattern dynamically based on the target directory.
    search_pattern = f"{directory}/*.py"
    test_files = glob.glob(search_pattern)

    if not test_files:
        logging.info(f"No Python test files found in '{directory}/'.")
        return

    for filepath in test_files:
        try:
            # Read the content of the test file safely using UTF-8 encoding.
            # This prevents UnicodeDecodeErrors on platforms with different default encodings.
            with open(filepath, "r", encoding="utf-8") as file:
                content = file.read()

            # Check if the file contains the old ollama mock strings to avoid unnecessary writes.
            # This optimizes the script by skipping files that do not need modification.
            if "ollama.chat" in content or "ollama.list" in content:
                # Replace the old chat mock with the new generate mock.
                # The architectural change requires updating the mocked target to match the new interface.
                content = content.replace(
                    "patch('modules.ai_engine.ollama.chat'",
                    "patch('modules.inference_provider.OllamaProvider.generate'",
                )

                # Replace the old list mock with the new is_available mock.
                # 'ollama.list' was previously used to check engine availability, now handled by 'is_available'.
                content = content.replace(
                    "patch('modules.ai_engine.ollama.list'",
                    "patch('modules.inference_provider.OllamaProvider.is_available'",
                )

                # Write the updated content back to the file.
                # Opening in 'w' mode will overwrite the existing file completely.
                with open(filepath, "w", encoding="utf-8") as file:
                    file.write(content)
                logging.info(f"Updated mock paths in {filepath}")

        except Exception as e:
            # Catch-all exception handling to ensure that one failing file doesn't stop the entire script.
            # Log the error to standard error stream so the user can investigate.
            logging.error(f"Error processing file {filepath}: {e}")


def main() -> None:
    """Main execution entry point for the mock path update utility.

    Args:
        None: Takes no arguments.

    Returns:
        None: Executes filesystem operations and logs status.

    Raises:
        Exception: Wraps unexpected issues running the script.
    """
    logging.info("Starting mock path update process...")
    update_mock_paths("tests")
    logging.info("Mock path update process completed.")


if __name__ == "__main__":
    main()
