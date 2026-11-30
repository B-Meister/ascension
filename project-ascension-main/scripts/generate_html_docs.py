#!/usr/bin/env python3
"""Project ASCENSION | Markdown -> Static HTML Documentation Converter.

Converts every Markdown (``*.md``) file in the repository into a standalone,
self-contained HTML file that can be opened directly in a web browser
(including via a plain ``file://`` URL, with no server or network access
required — consistent with the project's air-gapped design philosophy).

Each source file gets its own output file, mirroring the original relative
directory structure under ``docs/html/`` so that relative links between
Markdown documents (e.g. ``[CONTRIBUTING.md](../CONTRIBUTING.md)``) continue
to resolve correctly after being rewritten to point at the generated ``.html``
counterparts. A generated ``docs/html/index.html`` landing page links to every
converted document, grouped by source location.

Mermaid diagram code blocks (used in the architecture docs) are rendered as
clearly labeled source blocks rather than live diagrams, since this generator
intentionally avoids pulling in any external CDN script to keep the output
100% offline-viewable.

Usage:
    python scripts/generate_html_docs.py
"""

import html as html_module
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Tuple

try:
    import markdown
except ImportError:
    print(
        "ERROR: The 'markdown' package is required. Install dev dependencies first:\n"
        "    pip install -r requirements-dev.txt",
        file=sys.stderr,
    )
    sys.exit(1)

try:
    from pygments.formatters import HtmlFormatter

    PYGMENTS_AVAILABLE = True
except ImportError:
    PYGMENTS_AVAILABLE = False

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUTPUT_ROOT = PROJECT_ROOT / "docs" / "html"
ASSETS_DIR = OUTPUT_ROOT / "assets"
CSS_FILE = ASSETS_DIR / "style.css"

# Directories that are never scanned for source Markdown files.
EXCLUDE_DIR_NAMES = {
    "venv",
    ".venv",
    "env",
    "__pycache__",
    ".git",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "_archive",
    "node_modules",
}

MD_EXTENSIONS = ["extra", "toc", "sane_lists", "codehilite", "admonition"]
MD_EXTENSION_CONFIGS = {
    "codehilite": {"guess_lang": False, "css_class": "codehilite"},
    "toc": {"permalink": "#"},
}

# Matches markdown-rendered href attributes pointing at another .md file,
# optionally with a URL fragment, e.g. href="../CONTRIBUTING.md#setup".
MD_LINK_HREF_PATTERN = re.compile(r'href="([^":]+?)\.md(#[^"]*)?"')

MERMAID_FENCE_PATTERN = re.compile(
    r"```mermaid[ \t]*\n(.*?)```[ \t]*\n?", re.DOTALL | re.IGNORECASE
)


def find_markdown_files(root: Path) -> List[Path]:
    """Recursively discover all Markdown source files eligible for conversion.

    Args:
        root: The repository root directory to scan.

    Returns:
        A sorted list of absolute paths to ``*.md`` files, excluding any file
        located under a directory named in ``EXCLUDE_DIR_NAMES``.
    """
    results = []
    for path in root.rglob("*.md"):
        rel_parts = path.relative_to(root).parts
        if any(part in EXCLUDE_DIR_NAMES for part in rel_parts):
            continue
        results.append(path)
    return sorted(results)


def extract_title(markdown_text: str, fallback: str) -> str:
    """Extracts a human-readable title from the first top-level heading.

    Args:
        markdown_text: Raw Markdown source text.
        fallback: Title to use if no ``# Heading`` is found.

    Returns:
        The extracted or fallback title string.
    """
    for line in markdown_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("# "):
            return stripped[2:].strip()
    return fallback


def rewrite_markdown_links(body_html: str) -> str:
    """Rewrites links to other Markdown files so they point at generated HTML.

    Because every source file is mirrored 1:1 under ``docs/html/`` with only
    the extension changed, swapping ``.md`` for ``.html`` (keeping any
    relative path prefix and fragment intact) is sufficient to keep
    cross-document navigation working.

    Args:
        body_html: Rendered HTML fragment for a single document.

    Returns:
        The HTML fragment with internal ``.md`` links rewritten to ``.html``.
    """

    def _replace(match: "re.Match[str]") -> str:
        path, fragment = match.group(1), match.group(2) or ""
        return f'href="{path}.html{fragment}"'

    return MD_LINK_HREF_PATTERN.sub(_replace, body_html)


def extract_mermaid_blocks(source_text: str) -> Tuple[str, dict]:
    """Replaces ```mermaid fenced code blocks with unique placeholder tokens.

    Mermaid diagram source needs special-cased rendering (a clearly labeled,
    verbatim source block) rather than being run through the Markdown
    converter's generic ``codehilite`` code-fence handling, which silently
    discards the ``mermaid`` language tag when no matching Pygments lexer
    exists. Extracting the blocks before conversion and re-inserting the
    final HTML afterwards guarantees they render correctly regardless of
    Pygments' lexer support.

    Args:
        source_text: Raw Markdown source text.

    Returns:
        A tuple of ``(modified_source_text, placeholders)`` where
        ``placeholders`` maps each inserted token to its rendered
        replacement HTML.
    """
    placeholders: dict = {}

    def _extract(match: "re.Match[str]") -> str:
        index = len(placeholders)
        token = f"MERMAIDBLOCKPLACEHOLDER{index}"
        diagram_source = match.group(1).rstrip("\n")
        replacement_html = (
            '<div class="mermaid-block">'
            '<div class="mermaid-label">Diagram source (Mermaid) &mdash; '
            "rendered as text here; paste into a Mermaid live editor "
            "(e.g. mermaid.live) to visualize.</div>"
            f"<pre class=\"mermaid-source\">{html_module.escape(diagram_source)}</pre>"
            "</div>"
        )
        placeholders[token] = replacement_html
        return f"\n\n{token}\n\n"

    modified_text = MERMAID_FENCE_PATTERN.sub(_extract, source_text)
    return modified_text, placeholders


def reinsert_mermaid_blocks(body_html: str, placeholders: dict) -> str:
    """Substitutes Mermaid placeholder tokens with their final rendered HTML.

    Args:
        body_html: Rendered HTML with placeholder tokens still present.
        placeholders: Mapping produced by :func:`extract_mermaid_blocks`.

    Returns:
        The HTML fragment with every placeholder token replaced.
    """
    for token, replacement_html in placeholders.items():
        # The token normally lands inside its own <p>...</p> after Markdown
        # conversion since it started as an isolated line of plain text.
        wrapped = f"<p>{token}</p>"
        if wrapped in body_html:
            body_html = body_html.replace(wrapped, replacement_html)
        else:
            body_html = body_html.replace(token, replacement_html)
    return body_html


def render_markdown_file(path: Path) -> Tuple[str, str]:
    """Converts a single Markdown file into a title and an HTML body fragment.

    Args:
        path: Absolute path to the source Markdown file.

    Returns:
        A tuple of ``(title, body_html)``.
    """
    source_text = path.read_text(encoding="utf-8")
    title = extract_title(source_text, fallback=path.stem)

    preprocessed_text, mermaid_placeholders = extract_mermaid_blocks(source_text)

    md = markdown.Markdown(
        extensions=MD_EXTENSIONS, extension_configs=MD_EXTENSION_CONFIGS
    )
    body_html = md.convert(preprocessed_text)
    body_html = rewrite_markdown_links(body_html)
    body_html = reinsert_mermaid_blocks(body_html, mermaid_placeholders)
    return title, body_html


PAGE_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title} | Project ASCENSION Docs</title>
<link rel="stylesheet" href="{css_rel}">
</head>
<body>
<header class="topbar">
  <a class="home-link" href="{index_rel}">&larr; Documentation Index</a>
  <span class="source-path">{rel_path}</span>
</header>
<main class="markdown-body">
{body}
</main>
<footer class="page-footer">
  Generated from <code>{rel_path}</code> on {generated_at} UTC by
  <code>scripts/generate_html_docs.py</code> &middot; Project ASCENSION
</footer>
</body>
</html>
"""

INDEX_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Documentation Index | Project ASCENSION</title>
<link rel="stylesheet" href="assets/style.css">
</head>
<body>
<main class="markdown-body index-body">
<h1>Project ASCENSION &mdash; Documentation Index</h1>
<p>{count} Markdown documents converted to standalone HTML on {generated_at} UTC.
All pages are fully self-contained and viewable offline (no network access or
local server required).</p>
{sections}
</main>
<footer class="page-footer">
  Generated by <code>scripts/generate_html_docs.py</code> &middot; Project ASCENSION
</footer>
</body>
</html>
"""


def build_index_sections(entries: List[Tuple[Path, Path, str]]) -> str:
    """Builds the grouped navigation HTML for the documentation index page.

    Args:
        entries: List of ``(source_path, output_path, title)`` tuples.

    Returns:
        HTML markup for the index page's document listing, grouped by the
        top-level directory each source file lives in.
    """
    groups: dict = {}
    for source_path, output_path, title in entries:
        rel_source = source_path.relative_to(PROJECT_ROOT)
        group_key = str(rel_source.parent) if rel_source.parent != Path(".") else "Project Root"
        groups.setdefault(group_key, []).append((rel_source, output_path, title))

    html_parts = []
    for group_key in sorted(groups.keys()):
        html_parts.append(f"<h2>{html_module.escape(group_key)}</h2>")
        html_parts.append("<ul>")
        for rel_source, output_path, title in sorted(groups[group_key], key=lambda t: t[0].name):
            rel_link = output_path.relative_to(OUTPUT_ROOT).as_posix()
            html_parts.append(
                f'<li><a href="{rel_link}">{html_module.escape(title)}</a> '
                f'<span class="src-hint">({html_module.escape(rel_source.as_posix())})</span></li>'
            )
        html_parts.append("</ul>")
    return "\n".join(html_parts)


def write_shared_css() -> None:
    """Writes the shared stylesheet used by every generated documentation page."""
    pygments_css = ""
    if PYGMENTS_AVAILABLE:
        pygments_css = HtmlFormatter(style="friendly").get_style_defs(".codehilite")

    css = f"""
:root {{
  --accent: #4f46e5;
  --accent-dark: #3730a3;
  --bg: #ffffff;
  --fg: #1f2430;
  --muted: #5b6472;
  --border: #e3e6eb;
  --code-bg: #f4f5f7;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  color: var(--fg);
  background: var(--bg);
  line-height: 1.65;
}}
.topbar {{
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 10px 24px;
  background: var(--accent);
  color: #fff;
  position: sticky;
  top: 0;
  z-index: 10;
  font-size: 0.9rem;
}}
.topbar .home-link {{
  color: #fff;
  text-decoration: none;
  font-weight: 600;
}}
.topbar .home-link:hover {{ text-decoration: underline; }}
.topbar .source-path {{
  font-family: "SFMono-Regular", Consolas, Menlo, monospace;
  opacity: 0.85;
}}
.markdown-body {{
  max-width: 900px;
  margin: 0 auto;
  padding: 32px 24px 64px;
}}
.index-body {{ max-width: 760px; }}
h1, h2, h3, h4 {{ color: var(--accent-dark); }}
h1 {{ border-bottom: 2px solid var(--border); padding-bottom: 10px; }}
h2 {{ border-bottom: 1px solid var(--border); padding-bottom: 6px; margin-top: 2.2em; }}
a {{ color: var(--accent); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
code {{
  font-family: "SFMono-Regular", Consolas, Menlo, monospace;
  background: var(--code-bg);
  padding: 0.15em 0.4em;
  border-radius: 4px;
  font-size: 0.92em;
}}
pre {{
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 14px 16px;
  overflow-x: auto;
}}
pre code {{ background: none; padding: 0; }}
table {{
  border-collapse: collapse;
  width: 100%;
  margin: 1.2em 0;
  font-size: 0.95em;
}}
th, td {{
  border: 1px solid var(--border);
  padding: 8px 12px;
  text-align: left;
}}
th {{ background: var(--code-bg); }}
blockquote {{
  border-left: 4px solid var(--accent);
  margin: 1em 0;
  padding: 0.4em 1em;
  color: var(--muted);
  background: #fafbff;
}}
img {{ max-width: 100%; }}
.mermaid-block {{ margin: 1.2em 0; }}
.mermaid-label {{
  font-size: 0.85em;
  color: var(--muted);
  font-style: italic;
  margin-bottom: 6px;
}}
.mermaid-source {{
  background: #fcfbff;
  border: 1px dashed var(--accent);
}}
.page-footer {{
  max-width: 900px;
  margin: 0 auto;
  padding: 16px 24px 48px;
  color: var(--muted);
  font-size: 0.82em;
  border-top: 1px solid var(--border);
}}
.src-hint {{ color: var(--muted); font-size: 0.85em; }}
ul {{ padding-left: 1.4em; }}
{pygments_css}
""".strip()
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    CSS_FILE.write_text(css, encoding="utf-8")


def main() -> int:
    """Converts every discovered Markdown file and writes the index page.

    Returns:
        Process exit code (0 on success).
    """
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    md_files = find_markdown_files(PROJECT_ROOT)
    if not md_files:
        print("No Markdown files found.", file=sys.stderr)
        return 1

    OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
    write_shared_css()

    entries: List[Tuple[Path, Path, str]] = []

    for source_path in md_files:
        rel_path = source_path.relative_to(PROJECT_ROOT)
        output_path = (OUTPUT_ROOT / rel_path).with_suffix(".html")
        output_path.parent.mkdir(parents=True, exist_ok=True)

        title, body_html = render_markdown_file(source_path)

        depth = len(output_path.relative_to(OUTPUT_ROOT).parent.parts)
        up_prefix = "../" * depth
        css_rel = f"{up_prefix}assets/style.css"
        index_rel = f"{up_prefix}index.html"

        page_html = PAGE_TEMPLATE.format(
            title=html_module.escape(title),
            css_rel=css_rel,
            index_rel=index_rel,
            rel_path=html_module.escape(rel_path.as_posix()),
            body=body_html,
            generated_at=generated_at,
        )
        output_path.write_text(page_html, encoding="utf-8")
        entries.append((source_path, output_path, title))
        print(f"[OK] {rel_path.as_posix()} -> {output_path.relative_to(PROJECT_ROOT).as_posix()}")

    index_html = INDEX_TEMPLATE.format(
        count=len(entries),
        generated_at=generated_at,
        sections=build_index_sections(entries),
    )
    (OUTPUT_ROOT / "index.html").write_text(index_html, encoding="utf-8")

    print(f"\n[OK] Converted {len(entries)} Markdown files.")
    print(f"[OK] Open: {(OUTPUT_ROOT / 'index.html')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
