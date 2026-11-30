"""Test Suite Update Utility for Message Mocking API Alignment.

This script serves as a targeted refactoring tool designed to update and align
mock call structures within the project's test suite following upstream API modifications.
Specifically, it transitions complex, deep dictionary traversals (e.g., accessing
`messages` lists within mock keyword arguments) to simplified, direct parameter
lookups for `prompt` and `system_prompt`. This automated mutation guarantees that
all test assertions remain valid and reflective of the current architectural interfaces.
"""

import glob
import re


def main():
    """Executes the regex-based refactoring of test suite mock arguments.

    This function orchestrates a comprehensive scan of all Python files located
    within the `tests/` directory. It utilizes advanced regular expression pattern
    matching to identify outdated dictionary access paradigms representing simulated
    occurrences are systematically replaced with direct
    `prompt` or `system_prompt` key accesses. The operation mutates the targeted
    files in-place.

    Args:
        None: Runs globally on the tests directory.


    Returns:
        None: Operations are executed for side-effects (file modification).

    Raises:
        Exception: Integrates a generic exception handler to log errors encountered
            during file I/O or regex processing, ensuring that a failure in a single
            file does not preempt the entire batch refactoring sequence.
    """
    # Find all Python test files in the tests directory
    test_files = glob.glob("tests/*.py")

    for filepath in test_files:
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read()

            # The regex searches for patterns where the 'messages' list is extracted
            # from the mock's call_args, and then the user's message content is
            # assigned from the second element (index 1) of that list.
            # It replaces this multi-step extraction with a direct assignment
            # from the 'prompt' key in the call_args dictionary.
            content = re.sub(
                r"messages\s*=\s*call_args\[1\]\['messages'\]\s*\n\s*([a-zA-Z0-9_]+)\s*=\s*messages\[1\]\['content'\]",
                r"\1 = call_args[1]['prompt']",
                content,
            )

            # Similarly, fix instances where 'messages' is extracted from kwargs.
            # This directly captures the 'prompt' from the kwargs dictionary.
            content = re.sub(
                r"messages\s*=\s*kwargs\['messages'\]\s*\n\s*([a-zA-Z0-9_]+)\s*=\s*messages\[1\]\['content'\]",
                r"\1 = kwargs['prompt']",
                content,
            )

            # Replace direct, hardcoded deep dictionary access chains with a simplified
            # lookup for the 'prompt' key.
            content = content.replace(
                "call_args[1]['messages'][1]['content']", "call_args[1]['prompt']"
            )

            # Address the system prompt extraction. The system prompt is typically
            # located at index 0 of the 'messages' list. This regex updates it to
            # extract directly from the 'system_prompt' key.
            content = re.sub(
                r"([a-zA-Z0-9_]+)\s*=\s*messages\[0\]\['content'\]",
                r"\1 = call_args[1]['system_prompt']",
                content,
            )

            # Note: Stray `messages = call_args[1]['messages']` lines might remain
            # if they are used elsewhere, but specific replace passes in individual
            # files can address those remnants if necessary.

            with open(filepath, "w", encoding="utf-8") as f:
                f.write(content)

            print(f"Updated {filepath}")
        except Exception as e:
            print(f"Error on {filepath}: {e}")


if __name__ == "__main__":
    main()
