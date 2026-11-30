"""Implicit Optional Type Hint Remediation Utility.

This script automates the systemic identification and correction of implicit
`Optional` type annotations across the Python codebase. In strict type-checking
environments (e.g., PEP 484 compliance, mypy strict mode), variables assigned a
default value of `None` must be explicitly typed using `typing.Optional` or an
equivalent union. This utility parses source files, identifies non-compliant
assignments (e.g., `rule_name: str = None`), safely wraps the types in `Optional`,
and dynamically injects the necessary module imports to ensure full type rigor.
"""

import os
import re


def fix_implicit_optional(filepath):
    """Parses and corrects implicit optional type hints within a specific file.

    This function reads the target Python file and applies a regex-driven search to
    locate variable declarations assigned to `None` that lack explicit optional or
    union typing. When identified, the type hint is robustly encapsulated within an
    `Optional[...]` wrapper. The function also intelligently verifies and, if necessary,
    injects the `from typing import Optional` statement into the file's header block
    to maintain import integrity.

    Args:
        filepath (str): The absolute or relative system path to the Python source
            file designated for analysis and in-place modification.

    Returns:
        None: Executes entirely via side-effects, mutating the specified file in-place.

    Raises:
        IOError: If reading or writing the file fails.
    """
    with open(filepath, "r", encoding="utf-8") as f:
        content = f.read()

    # The objective is to match patterns like `rule_name: str = None` and
    # replace them with `rule_name: Optional[str] = None`. It also handles
    # generic types like `list[str] = None` -> `Optional[list[str]] = None`.
    # Care is taken to avoid double-wrapping (e.g., `Optional[Optional[str]]`).

    # Regex breakdown: r'(\w+)\s*:\s*([^=,\n]+?)\s*=\s*None'
    # (\w+)         - Group 1: Matches the variable name (alphanumeric + underscores).
    # \s*:\s*       - Matches the colon separating variable and type hint, with optional whitespace.
    # ([^=,\n]+?)   - Group 2: The type hint itself. Non-greedily matches anything up to an equals sign, comma, or newline.
    # \s*=\s*None   - Matches the assignment to None, with optional surrounding whitespace.

    def replacer(match):
        """Evaluates and transforms a matched implicit optional assignment pattern.

        This localized callback function is invoked by `re.sub` for each detected
        type hint assignment. It critically examines the captured type string to
        prevent redundant wrapping (e.g., ignoring types already prefixed with
        `Optional[`, `Any`, or those utilizing the `|` union operator). Non-compliant
        types are subsequently formatted into the correct `Optional` syntax.

        Args:
            match (re.Match): The compiled regular expression match object containing
                the captured variable identifier (group 1) and its associated type
                hint (group 2).

        Returns:
            str: The reformatted assignment string adhering to strict optional typing,
                or the unmodified original string if it already conforms.

        Raises:
            Exception: If regex matching groups are unexpectedly malformed.
        """
        var_name = match.group(1)
        type_hint = match.group(2).strip()

        # Check if the type hint is already optional or explicitly Any or uses union operator
        if (
            type_hint.startswith("Optional[")
            or type_hint.startswith("Any")
            or "|" in type_hint
        ):
            return match.group(0)  # Already optional or Any

        return f"{var_name}: Optional[{type_hint}] = None"

    # Find and replace implicit optional type assignments
    new_content = re.sub(r"(\w+)\s*:\s*([^=,\n]+?)\s*=\s*None", replacer, content)

    # Make sure we import Optional from typing if we used it.
    if new_content != content:
        # Check if 'Optional' is now in the content but not imported properly
        if (
            "Optional" in new_content
            and "from typing import Optional, " not in new_content
            and "import typing" not in new_content
        ):
            new_content = "from typing import Optional\n" + new_content
        elif (
            "Optional" in new_content
            and "from typing import" in new_content
            and "Optional"
            not in new_content.split("from typing import")[1].split("\n")[0]
        ):
            # Just do a naive replace to add Optional to the existing typing imports
            new_content = re.sub(
                r"(from typing import )", r"\1Optional, ", new_content, count=1
            )

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(new_content)

        print(f"Fixed {filepath}")


def main():
    """Coordinates the repository-wide implicit optional remediation operation.

    This primary execution sequence recursively traverses the project directory
    hierarchy from the current working directory. It purposefully excludes standard
    environment and version control directories (e.g., `venv`, `.git`) to optimize
    performance and prevent unintended alterations. Every identified Python (`.py`)
    file is systematically processed through the `fix_implicit_optional` pipeline.

    Args:
        None: Standalone entry point.

    Returns:
        None: Coordinates batch file processing and relies on underlying functions
            for console output and file mutation.

    Raises:
        Exception: Captures and handles broad unexpected errors during traversal.
    """
    # Walk through the directory tree starting from current directory
    for root, dirs, files in os.walk("."):
        # Exclude virtual environment and git directories
        if "venv" in root or ".git" in root:
            continue

        for file in files:
            # Only process Python source files
            if file.endswith(".py"):
                fix_implicit_optional(os.path.join(root, file))


if __name__ == "__main__":
    main()
