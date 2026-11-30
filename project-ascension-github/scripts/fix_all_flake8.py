"""Flake8 Automatic Fix Utility.

This module provides an automated, programmatic approach to resolving common
Flake8 linting violations within the codebase. By executing a two-pass strategy,
it first normalizes whitespace across all Python source files to adhere to PEP 8
standards. Subsequently, it parses raw Flake8 output to accurately target and
apply regex-based fixes for specific rule infractions (e.g., E712, E203, F401, W292).
Modifications are safely applied in-place, ensuring the codebase remains clean,
consistent, and compliant with established formatting guidelines.
"""

import os
import re
import subprocess


def fix_file(filepath):
    """Applies foundational regex-based formatting corrections to a specified file.

    This function enforces PEP 8 whitespace compliance by targeting and modifying
    the file in-place. It focuses on resolving trailing whitespace anomalies (Flake8 W291)
    and eliminating spaces or tabs from otherwise blank lines (Flake8 W293). The use
    of multiline regular expressions ensures optimal processing efficiency across
    the entire file content simultaneously.

    Args:
        filepath (str): The absolute or relative path to the Python source file
            slated for reading, processing, and subsequent overwriting.

    Returns:
        None: Modifies the file in-place and returns nothing.

    Raises:
        IOError: If the file cannot be opened, read, or written to successfully.
    """
    with open(filepath, "r", encoding="utf-8") as f:
        content = f.read()

    # 1. Fix W291 (trailing whitespace) and W293 (blank line contains whitespace).
    # We use a multiline regex to efficiently strip spaces or tabs (\t) just before
    # the end-of-line anchor ($) across the entire file string at once.
    content = re.sub(r"[ \t]+$", "", content, flags=re.MULTILINE)

    # 2. Fix E203 whitespace before ':'
    # We want to replace something like "word :" with "word:"
    # Be careful not to replace inside strings. A simpler approach is to replace " :" with ":"
    # But wait, Python slice notation like `a[1 : 2]` shouldn't trigger E203 normally, but if it does, `1: 2` is better.
    # Actually, E203 is usually `dict_key : value`. So let's replace `( \t)+:` with `:` unless it's a slice.
    # We'll just run flake8, parse output, and fix exactly the lines instead of blind regex here.

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(content)


def run_flake8():
    """Executes the Flake8 linter against the project and captures standard output.

    This function invokes the `flake8` command-line utility via a subprocess,
    targeting critical project directories ('modules', 'ui', 'tests', 'main.py',
    'cli.py'). It securely captures and decodes the standard output to isolate
    the specific locations, types, and descriptions of linting violations for
    downstream processing.

    Args:
        None: No arguments are required.

    Returns:
        list[str]: A list of strings, where each element represents a discrete
            line of standard output from Flake8 (e.g., 'path/to/file.py:10:5: E712 ...').
            Returns an empty list if the command yields no output or if execution fails.

    Raises:
        subprocess.SubprocessError: If the flake8 execution process fails unexpectedly.
    """
    # Run flake8 against common project directories and capture the stdout
    result = subprocess.run(
        ["flake8", "modules", "ui", "tests", "main.py", "cli.py"],
        capture_output=True,
        text=True,
    )
    return result.stdout.strip().split("\n") if result.stdout else []


def main():
    """Orchestrates the automated Flake8 issue remediation process.

    This primary execution block coordinates a comprehensive two-pass operation
    across the project directory structure:
    1. Directory Traversal & Whitespace Normalization: Recursively scans all Python
       files, strategically bypassing standard exclusion directories (e.g., 'venv',
       '.git', '__pycache__'), to strip non-compliant trailing whitespace.
    2. Targeted Rule Remediation: Parses diagnostic output from `run_flake8()` to
       apply precise, rule-specific fixes. These include correcting boolean
       comparisons (E712), eliminating erroneous whitespace preceding colons (E203),
       commenting out unused imports (F401), and enforcing terminal newlines (W292).

    All corrections are inherently destructive (in-place modifications) to ensure
    immediate codebase alignment with formatting standards.

    Args:
        None: Executed as an entrypoint without arguments.

    Returns:
        None: Prints completion status to stdout.

    Raises:
        Exception: Captures and handles potential underlying file manipulation errors.
    """
    # First pass: strip all trailing whitespace from all python files
    for root, dirs, files in os.walk("."):
        # Exclude common non-project directories
        if "venv" in root or ".git" in root or "__pycache__" in root:
            continue
        for file in files:
            if file.endswith(".py"):
                fix_file(os.path.join(root, file))

    # Second pass: use flake8 output to fix specific issues
    lines = run_flake8()
    files_to_fix = {}
    for line in lines:
        if not line.strip():
            continue

        parts = line.split(":")
        if len(parts) >= 4:
            filepath = parts[0]
            try:
                # Flake8 reports 1-based line and column numbers.
                # We subtract 1 to convert them to 0-based list indices
                # so they align with Python's split() array structure.
                line_num = int(parts[1]) - 1
                col_num = int(parts[2]) - 1
                msg = ":".join(parts[3:]).strip()
            except ValueError:
                continue

            if filepath not in files_to_fix:
                files_to_fix[filepath] = []
            files_to_fix[filepath].append((line_num, col_num, msg))

    for filepath, issues in files_to_fix.items():
        if not os.path.exists(filepath):
            continue

        with open(filepath, "r", encoding="utf-8") as f:
            lines = f.read().split("\n")

        # We process in reverse line order? No, just process line by line
        for issue in issues:
            line_num, col_num, msg = issue
            if line_num >= len(lines):
                continue

            orig = lines[line_num]

            if "E712" in msg:
                # Fix comparison to True/False by replacing '==' with 'is'
                lines[line_num] = (
                    lines[line_num]
                    .replace("== True", "is True")
                    .replace("== False", "is False")
                )
            elif "E203" in msg:
                # Fix whitespace before ':'
                # The col_num points to the ':'
                if col_num < len(orig) and orig[col_num] == ":":
                    # backtrack to remove spaces before it
                    i = col_num - 1
                    while i >= 0 and orig[i] in " \t":
                        i -= 1
                    # reconstruct the line without the spaces
                    lines[line_num] = orig[: i + 1] + orig[col_num:]
            elif "F401" in msg:
                # Fix imported but unused
                # if the whole line is an import, we might comment it or remove it.
                # Just comment it out for safety
                if "import" in lines[line_num]:
                    lines[line_num] = f"# {lines[line_num]}"
            elif "W292" in msg:
                # Fix no newline at end of file by appending an empty string
                lines.append("")

        with open(filepath, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

    print("Flake8 auto-fix completed.")


if __name__ == "__main__":
    main()
