"""
Utility Script for YAML Parsing and Validation.

This module provides a simple utility for reading and validating YAML files.
Specifically, it targets a file named 'test_rule.yaml', parsing its contents
using `yaml.safe_load` to prevent arbitrary code execution, and outputs the
resulting Python dictionary to the standard output stream. It serves as a
fundamental validation mechanism before YAML configurations are ingested
by more complex processing pipelines within the application.
"""

import yaml


def main() -> None:
    """Reads, parses, and outputs the contents of a YAML file.

    This function attempts to open 'test_rule.yaml' located in the current
    working directory. It utilizes a context manager to ensure safe file
    handling and parses the content utilizing `yaml.safe_load`. This approach
    is preferred over standard `yaml.load` because it restricts the parser
    to simple Python objects, thereby mitigating the risk of executing
    arbitrary functions that might be maliciously embedded in the YAML document.
    Finally, the resulting data structure is printed to the standard output
    for inspection and validation.

    Args:
        None: Takes no arguments.

    Returns:
        None: Prints to standard output.

    Raises:
        FileNotFoundError: If the 'test_rule.yaml' file is not found in the
            current working directory.
        yaml.YAMLError: If the specified file contains incorrectly formatted
            or invalid YAML syntax.
        IOError: If the file cannot be accessed due to underlying operating
            system constraints, such as insufficient permissions.
    """
    # Open the target YAML file in read mode.
    # We use a context manager to ensure the file is closed properly
    # even if an exception occurs during reading or parsing.
    with open("test_rule.yaml", "r") as f:
        # Parse the YAML content safely. `yaml.safe_load` is preferred over `yaml.load`
        # as it restricts the parser to simple Python objects, preventing the execution
        # of arbitrary functions potentially embedded in the YAML document.
        parsed_data = yaml.safe_load(f.read())

        # Print the resulting data structure to stdout for inspection.
        print(parsed_data)


if __name__ == "__main__":
    main()
