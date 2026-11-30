"""Project ASCENSION | Syntax Fixer.

This module provides an automated syntax correction utility designed to apply
targeted string-replacement patches across the Python codebase. It systematically
addresses known syntactical errors, deprecated patterns, or formatting regressions
(such as invalid assignment statements and alignment issues) by locating exact
string matches within specified files and safely overwriting them with correct,
compliant syntax.

This script ensures high code quality and consistency by automating repetitive
refactoring tasks, reducing the risk of manual error during codebase migrations
or bulk updates.
"""

import os


def fix_file(path, old_str, new_str):
    """Replace an exact string sequence in a target file with a new sequence.

    This function attempts to read a target file's contents into memory, searches
    for the exact, literal occurrence of `old_str`, and if found, replaces all
    instances of it with `new_str`. The modified content is then safely written
    back to the file system using UTF-8 encoding.

    If the target string is absent, it bypasses the write operation to minimize
    disk I/O and logs the omission to standard output for auditability.

    Args:
        path (str): The absolute or relative file path to the target file that
            needs to be modified.
        old_str (str): The exact literal string pattern to search for within
            the file. It must match precisely, including any leading/trailing
            whitespace and line breaks.
        new_str (str): The exact literal string pattern that will replace all
            identified occurrences of `old_str`.

    Returns:
        None: This function produces side-effects by mutating the file system
        and printing operational status to standard output.

    Raises:
        IOError: If target files cannot be accessed or written correctly.
    """
    # Ensure safe reading of UTF-8 encoded files, avoiding cross-platform
    # encoding discrepancies (e.g., Windows default encoding vs Linux).
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()

    # Employ an exact string match check to prevent unnecessary I/O writes
    # and to explicitly identify if a planned fix is still applicable.
    if old_str in content:
        content = content.replace(old_str, new_str)
        # Write the updated content back to the file
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"Fixed {path}")
    else:
        print(f"Not found in {path}")


base_dir = r"c:\Users\Madden\Desktop\Development\20250506\Prototype"

# Fix embedding_cache syntax issue by replacing the explicit Optional assignment
fix_file(
    os.path.join(base_dir, "modules", "embedding_cache.py"),
    'Optional[result["sparse"]] = None',
    'result["sparse"] = None',
)

# Fix rag_engine syntax issue by correcting the line break inside Optional
fix_file(
    os.path.join(base_dir, "modules", "rag_engine.py"),
    "for sp in sparse_batch_raw: Optional[parsed_sp] = None",
    "for sp in sparse_batch_raw: Optional[\n                parsed_sp] = None",
)

# Fix test_remediation_logic alignment/indentation issue
# Look for line 133 with 9 spaces instead of 8 and replace with 8 spaces
fix_file(
    os.path.join(base_dir, "tests", "test_remediation_logic.py"),
    "\n         ai_engine.generate_report(finding, severity, user_notes)",
    "\n        ai_engine.generate_report(finding, severity, user_notes)",
)
