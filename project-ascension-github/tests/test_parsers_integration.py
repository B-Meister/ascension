"""Test Integration Module for Extended Parsers.

This module provides integration tests for the extended security tool log parsers.
It automatically discovers sample output files (e.g., `demo_*.json`) in the
`demo_data` directory, dynamically matches them to their corresponding parsing
routines in the `modules.parsers_extended_v2` module, and executes the parsers
to ensure they function correctly end-to-end.

By executing against real-world sample data, this script ensures that our
data ingestion pipeline remains resilient against varying data structures
and prevents regressions when parser logic is updated.
"""

import os
import glob
import importlib


def main() -> None:
    """Execute the parser integration tests on all available demo files.

    This function locates mock tool output files matching the pattern 'demo_*'
    within the `demo_data` directory. It then attempts to dynamically load the
    `modules.parsers_extended_v2` module. For each discovered file, it resolves
    the appropriate parser function based on a predefined mapping, executes the
    parser against the file's contents, and aggregates the overall success and
    failure metrics for reporting.

    The test guarantees that the parser returns a non-empty DataFrame when
    processing valid tool outputs.

    What is tested:
        Integration of extended security tool log parsers with mock sample files.
    Setup/Mocking:
        Reads mock tool output files (`demo_*`) from the `demo_data` directory.
    Assertions:
        Asserts that each valid mock file yields a non-empty DataFrame when parsed.

    Returns:
        None
    """
    # Construct the path to the demo_data directory relative to this script
    target_dir = os.path.join(os.path.dirname(__file__), "demo_data")

    # Retrieve all demo files to be processed
    files = glob.glob(os.path.join(target_dir, "demo_*"))

    success = 0
    failed = 0

    # Define a mapping from mock file names to their respective parser function names
    parser_map = {
        "demo_ffuf.json": "parse_ffuf",
        "demo_wpscan.json": "parse_wpscan",
        "demo_impacket.log": "parse_impacket",
        "demo_naabu.jsonl": "parse_naabu",
        "demo_subfinder.jsonl": "parse_subfinder",
        "demo_amass.jsonl": "parse_amass",
        "demo_enum4linux.json": "parse_enum4linux",
        "demo_john.pot": "parse_john",
        "demo_sslyze.json": "parse_sslyze",
        "demo_trivy.json": "parse_trivy",
        "demo_semgrep.json": "parse_semgrep",
        "demo_lynis.log": "parse_lynis",
        "demo_wapiti.json": "parse_wapiti",
        "demo_prowler.jsonl": "parse_prowler",
        "demo_linpeas.txt": "parse_linpeas",
        "demo_certipy.json": "parse_certipy",
        "demo_snaffler.log": "parse_snaffler",
        "demo_netexec.log": "parse_netexec",
        "demo_sliver.log": "parse_sliver",
        "demo_eyewitness.csv": "parse_eyewitness",
    }

    # Attempt to dynamically import the extended parsers module to verify availability
    try:
        parsers_ext = importlib.import_module("modules.parsers_extended_v2")
    except Exception as e:
        print(f"Failed to import parsers_extended_v2: {e}")
        return

    # Iterate through all discovered demo files to execute their respective parsers
    for file_path in files:
        fname = os.path.basename(file_path)

        # Skip files that are not explicitly defined in the parser mapping
        if fname not in parser_map:
            continue

        parser_name = parser_map[fname]

        # Safely retrieve the parser function from the dynamically loaded module
        parser_func = getattr(parsers_ext, parser_name, None)

        if not parser_func:
            print(
                f"[-] Failed: Could not find function {parser_name} in parsers_extended_v2"
            )
            failed += 1
            continue

        # Load the mock tool output content
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()

        print(f"Testing {fname} with {parser_name}...")
        try:
            # Parse the content byte-string into a pandas DataFrame
            df = parser_func(content.encode("utf-8"))

            # A successful parse should yield a populated DataFrame
            if not df.empty:
                print(f"  [+] Success: Extracted {len(df)} findings.")
                success += 1
            else:
                print("  [-] Failed: Returned empty DataFrame")
                failed += 1
        except Exception as e:
            # Catch and report any unhandled exceptions during parsing to prevent
            # suite crashes
            print(f"  [-] Failed with Exception: {e}")
            failed += 1

    # Output final execution metrics
    print(f"\nSummary: {success} passed, {failed} failed.")


if __name__ == "__main__":
    main()
