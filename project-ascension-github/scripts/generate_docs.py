#!/usr/bin/env python3
"""Project ASCENSION | API Documentation Generator.

This script acts as a comprehensive documentation automation tool utilizing the
`pdoc3` library. It systematically traverses the project's source tree to generate
both static HTML and Markdown representations of the API for all designated modules.

Furthermore, it programmatically constructs a central index (`index.md`) to
facilitate intuitive navigation. By continuously synchronizing the developer-facing
API documentation with the underlying codebase, it enforces rigorous software
development standards, ensuring long-term maintainability and codebase clarity.
"""

import sys
import subprocess
from pathlib import Path


def main() -> int:
    """Coordinate the end-to-end generation of API documentation.

    This function acts as the primary orchestrator for the documentation generation
    pipeline. It establishes necessary directory structures and provisions a curated
    list of system modules to process.

    It initially attempts a highly efficient bulk execution of `pdoc3` to produce
    HTML documentation. Should the bulk process encounter fatal errors (e.g., due
    to isolated dependency issues), it implements a graceful degradation strategy,
    processing modules iteratively to maximize documentation yield. Subsequently,
    it generates complementary Markdown documentation and synthesizes a unified
    index file.

    Args:
        None: Takes no arguments directly.

    Returns:
        int: The standard UNIX process exit code (0 representing successful
        execution, or 1 if the fallback generation encounters unrecoverable failures).

    Raises:
        Exception: Wraps errors generated during documentation synthesis.
    """

    # Define and resolve absolute paths based on the location of this script,
    # ensuring the script can be executed from any working directory.
    project_root = Path(__file__).parent
    docs_dir = project_root / "docs"
    api_docs_dir = docs_dir / "api"
    project_root / "modules"

    # Create docs directories
    print("Creating documentation directories...")
    api_docs_dir.mkdir(parents=True, exist_ok=True)

    # List of modules to document
    modules = [
        "modules.ai_engine",
        "modules.bridge",
        "modules.compliance",
        "modules.config",
        "modules.cvss_calculator",
        "modules.error_handling",
        "modules.exploit_runner",
        "modules.file_monitor",
        "modules.logger",
        "modules.offline_ingestor",
        "modules.parsers",
        "modules.schema",
        "modules.session_manager",
        "modules.sim_war_room",
        "modules.utils",
        "modules.reporting",
    ]

    # Generate HTML documentation
    print("\nGenerating HTML API documentation...")
    html_output = api_docs_dir / "html"

    try:
        cmd = [
            "pdoc",
            "--html",
            "--output-dir",
            str(html_output),
            "--force",
            "--skip-errors",  # Skip modules with import errors
        ] + modules

        subprocess.run(cmd, check=True, cwd=project_root)
        print(f"[OK] HTML documentation generated at: {html_output}")
    except subprocess.CalledProcessError as e:
        print(f"[ERROR] Error generating HTML documentation: {e}", file=sys.stderr)
        print("   Attempting individual module documentation...")
        return generate_individual_docs(project_root, api_docs_dir, modules)

    # Generate Markdown documentation
    print("\nGenerating Markdown API documentation...")
    markdown_output = api_docs_dir / "markdown"
    markdown_output.mkdir(parents=True, exist_ok=True)

    for module in modules:
        try:
            md_file = markdown_output / f"{module.replace('.', '_')}.md"
            cmd = ["pdoc", "--markdown", module]

            result = subprocess.run(
                cmd, check=True, cwd=project_root, capture_output=True, text=True
            )

            # Write markdown output to file
            md_file.write_text(result.stdout)
            print(f"[OK] Generated: {md_file.name}")

        except subprocess.CalledProcessError as e:
            print(
                f"[ERROR] Error generating markdown for {module}: {e}", file=sys.stderr
            )

    print(f"\n[OK] Markdown documentation generated at: {markdown_output}")

    # Create index file
    print("\nCreating documentation index...")
    create_index(docs_dir, modules)

    print("\n" + "=" * 60)
    print("Documentation generation complete!")
    print("=" * 60)
    print(f"\nView HTML docs: {html_output / 'modules' / 'index.html'}")
    print(f"View docs index: {docs_dir / 'index.md'}")

    return 0


def create_index(docs_dir: Path, modules: list) -> None:
    """Create the main documentation index file.

    This generates an `index.md` file at the root of the documentation directory.
    The index serves as the entry point for developers, compiling an overview of
    the project, dynamically generating links to the freshly compiled HTML and
    Markdown API documentation for each module, and providing static links to
    architecture documents and contribution guidelines.

    Args:
        docs_dir (Path): The `Path` object representing the root directory where
            documentation is stored.
        modules (list): A list of strings representing the fully qualified module
            names included in the current documentation build.

    Returns:
        None: Writes the index file to disk.

    Raises:
        IOError: If the index file cannot be written to the docs_dir.
    """

    index_content = """# Project ASCENSION | Documentation

## Overview

Project ASCENSION is a local, AI-driven platform designed to automate the reporting lifecycle of a penetration test.

This documentation provides comprehensive information about the system architecture, API reference, and development guidelines.

## Documentation Sections

### [API Reference](api/html/modules/index.html)

Auto-generated API documentation for all modules:

"""

    # Add module links
    for module in sorted(modules):
        module.split(".")[-1]
        index_content += f"- [`{module}`](api/markdown/{module.replace('.', '_')}.md)\n"

    index_content += (
        """
### Architecture Documentation

- [System Overview](architecture/system_overview.md) - High-level architecture and component interaction
- [Module Dependencies](architecture/module_dependencies.md) - Module relationships and dependency graph
- [RAG Pipeline](architecture/rag_pipeline.md) - Retrieval-Augmented Generation workflow
- [Data Flow](architecture/data_flow.md) - Data ingestion and processing pipeline

### Contributing

- [CONTRIBUTING.md](../CONTRIBUTING.md) - Development setup, coding standards, and workflow

### Additional Resources

- [README.md](../README.md) - System manifest and deployment instructions
- [Purpose.md](../Purpose.md) - Requirements and objectives
- [TODO.md](../TODO.md) - Development roadmap (Completed)

## Quick Start

1. **Setup**: Follow [CONTRIBUTING.md](../CONTRIBUTING.md) for development environment setup
2. **Architecture**: Review [System Overview](architecture/system_overview.md) to understand the system
3. **API Reference**: Browse [API documentation](api/html/modules/index.html) for module details
4. **Development**: Refer to coding standards in [CONTRIBUTING.md](../CONTRIBUTING.md)

## Support

For questions or issues, refer to the project documentation or contact the development team.

---

*Documentation generated on: """
        + __import__("datetime").datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        + "*"
    )

    index_file = docs_dir / "index.md"
    index_file.write_text(index_content)
    print(f"[OK] Created: {index_file}")


def generate_individual_docs(
    project_root: Path, api_docs_dir: Path, modules: list
) -> int:
    """Fallback mechanism: Generate documentation for each module individually.

    When the bulk documentation generation via `pdoc3` fails (which is often
    triggered by an `ImportError` or `SyntaxError` in a single module bringing
    down the whole batch), this function handles the recovery. It iteratively
    attempts to generate HTML documentation for each module sequentially. This
    isolates failures, allowing documentation for valid modules to succeed while
    explicitly reporting the problematic ones.

    Args:
        project_root (Path): The root directory of the project, used as the
            working directory for subprocess execution.
        api_docs_dir (Path): The target directory where the generated API docs
            should be placed.
        modules (list): A list of fully qualified module name strings to process.

    Returns:
        int: Exit status code; 0 if at least one module was successfully documented
            (partial success), or 1 if all modules failed.

    Raises:
        subprocess.SubprocessError: If any fallback command fails outright.
    """
    print("\nAttempting individual module documentation...")
    html_output = api_docs_dir / "html"
    html_output.mkdir(parents=True, exist_ok=True)

    successful = []
    failed = []

    for module in modules:
        try:
            cmd = [
                "pdoc",
                "--html",
                "--output-dir",
                str(html_output),
                "--force",
                "--skip-errors",
                module,
            ]
            subprocess.run(cmd, check=True, cwd=project_root, capture_output=True)
            successful.append(module)
            print(f"  [OK] {module}")
        except subprocess.CalledProcessError:
            failed.append(module)
            print(f"  [ERROR] {module} (skipped due to import errors)")

    print(f"\nHTML Documentation: {len(successful)}/{len(modules)} modules successful")

    if failed:
        print(f"Failed modules: {', '.join(failed)}")

    return 0 if successful else 1


if __name__ == "__main__":
    sys.exit(main())
