import os
import ast


def get_module_docstring(filepath):
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            tree = ast.parse(f.read())
            doc = ast.get_docstring(tree)
            return doc.split("\n")[0] if doc else "No docstring available."
    except Exception as e:
        return f"Error reading docstring: {e}"


def generate_summary():
    root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    target_dirs = ["modules", "ui", "tests", "scripts", "benchmarks"]

    summary_path = os.path.join(root_dir, "docs", "file_summary.md")

    with open(summary_path, "w", encoding="utf-8") as out:
        out.write("# Project ASCENSION | File Summary and Purpose\n\n")
        out.write(
            "This document provides a comprehensive summary of each file in the codebase and its architectural purpose.\n\n"
        )

        for d in target_dirs:
            dir_path = os.path.join(root_dir, d)
            if not os.path.exists(dir_path):
                continue

            out.write(f"## Directory: `{d}/`\n\n")
            out.write("| File | Purpose |\n")
            out.write("|------|---------|\n")

            for root, _, files in os.walk(dir_path):
                for file in files:
                    if file.endswith(".py"):
                        full_path = os.path.join(root, file)
                        rel_path = os.path.relpath(full_path, root_dir)
                        # Normalize path separators for markdown
                        rel_path = rel_path.replace("\\", "/")
                        doc = get_module_docstring(full_path)
                        # Escape pipes for markdown table
                        doc = doc.replace("|", "-")
                        out.write(f"| `{rel_path}` | {doc} |\n")
            out.write("\n")

    print(f"Summary successfully generated at {summary_path}")


if __name__ == "__main__":
    generate_summary()
