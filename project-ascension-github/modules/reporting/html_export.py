"""HTML Export Engine Module.

Provides advanced functionality and rendering utilities for generating standalone,
executive-grade HTML reports from markdown vulnerability representations.

Key Architectural Features:
- XSS Prevention via nh3: Sanitizes all HTML output using the high-performance,
  Rust-based `nh3` library with strict tag and attribute whitelisting.
- Self-Contained Deliverable: Embeds all modern CSS tokens and typography directly
  into the document payload to guarantee air-gapped offline viewing without external CDNs.
- Executive Layout: Generates a clean cover banner, structured metadata grid,
  colored severity badges, and shaded callout blocks for remediation commands.
- Professional Standards: Strict omission of emojis in all headings, badges, and text.
"""

import html as html_escape_module
import re
from datetime import datetime, timezone
from io import BytesIO

import nh3

from modules.logger import get_logger

# Initialize logger for HTML export operations
logger = get_logger("ascension.reporting.html")


def strip_emojis(text: str) -> str:
    """Removes emoji and pictograph characters to maintain strict professional standards."""
    if not text:
        return ""
    emoji_pattern = re.compile(
        r"[\U00010000-\U0010ffff\u2600-\u26ff\u2700-\u27bf\u2300-\u23ff\u2b50-\u2b55]",
        flags=re.UNICODE,
    )
    return emoji_pattern.sub("", text)


def sanitize_text(text: str) -> str:
    """Cleans control characters and emojis from plain text strings."""
    if not text:
        return ""
    text = strip_emojis(str(text))
    text = re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]", "", text)
    return text


# --- HTML EXPORT ENGINE ---


def generate_html_doc(
    content,
    finding,
    severity,
    program_name="",
    contract_id="",
    timestamp=None,
    exec_summary=None,
    metadata=None,
    **kwargs,
):
    """Orchestrates the generation of an executive-grade, standalone HTML document.

    Constructs a responsive, modern HTML5 security deliverable featuring a dark-themed
    cover banner, enterprise metadata table, colored severity badges, and remediation
    callout blocks. All content is thoroughly sanitized using `nh3` to prevent XSS.

    Args:
        content (str): The raw markdown-formatted findings and guidance.
        finding (str): Title of the identified vulnerability.
        severity (str): Assessed risk rating ('Critical', 'High', 'Medium', 'Low', 'Info').
        program_name (str, optional): Target program name. Defaults to "".
        contract_id (str, optional): Engagement contract identifier. Defaults to "".
        timestamp (str, optional): Overriding generation date string. Defaults to None.
        exec_summary (str, optional): Narrative executive summary text. Defaults to None.
        metadata (dict, optional): Additional finding metadata (Host, Port, CVSS, etc.).
        **kwargs: Additional metadata parameters.

    Returns:
        BytesIO: An in-memory binary stream of the UTF-8 encoded HTML deliverable.
    """
    logger.debug(
        f"Starting HTML generation for finding: {finding}, severity: {severity}"
    )
    try:
        # Determine Severity Colors
        severity_colors = {
            "Critical": "#dc2626",
            "High": "#ea580c",
            "Medium": "#ca8a04",
            "Low": "#16a34a",
            "Info": "#0284c7",
        }
        sev_color = severity_colors.get(severity, "#64748b")
        sev_label = sanitize_text(severity).upper() or "INFO"

        if timestamp is None:
            timestamp = datetime.now(timezone.utc).strftime("%B %d, %Y %H:%M UTC")

        # Consolidate metadata
        meta = metadata if isinstance(metadata, dict) else {}
        host = (
            meta.get("host")
            or meta.get("Host")
            or kwargs.get("host")
            or ""
        )
        port = (
            meta.get("port")
            or meta.get("Port")
            or kwargs.get("port")
            or ""
        )
        service = (
            meta.get("service")
            or meta.get("Service")
            or kwargs.get("service")
            or ""
        )
        prog = (
            program_name
            or meta.get("program_name")
            or meta.get("program")
            or kwargs.get("program_name")
            or ""
        )
        contract = (
            contract_id
            or meta.get("contract_id")
            or meta.get("contract")
            or kwargs.get("contract_id")
            or ""
        )
        cvss_v31 = (
            meta.get("cvss")
            or meta.get("cvss_score")
            or meta.get("CVSS")
            or kwargs.get("cvss")
            or ""
        )
        cvss_v40 = (
            meta.get("cvss_v4")
            or meta.get("cvss_v4_score")
            or meta.get("CVSS_v4")
            or kwargs.get("cvss_v4")
            or ""
        )

        raw_review = (
            meta.get("review_status")
            or meta.get("verification_status")
            or kwargs.get("review_status")
            or "AI Draft — Analyst Review Required"
        )
        if str(raw_review).strip().lower() == "analyst verified":
            review_display = "Analyst Verified"
        else:
            review_display = "AI Draft — Analyst Review Required"

        raw_content = sanitize_text(content or "")

        # Fallback regex extraction from content if metadata is missing
        if not host:
            m_host = re.search(r"Host:\s*([^\n\r]+)", raw_content)
            if m_host:
                host = m_host.group(1).strip()
        if not port:
            m_port = re.search(r"Port:\s*([^\n\r]+)", raw_content)
            if m_port:
                port = m_port.group(1).strip()
        if not service:
            m_svc = re.search(r"Service:\s*([^\n\r]+)", raw_content)
            if m_svc:
                service = m_svc.group(1).strip()
        if not cvss_v31:
            m_cvss = re.search(r"CVSS(?:\s*v3\.1)?:\s*([0-9.]+)", raw_content)
            if m_cvss:
                cvss_v31 = m_cvss.group(1).strip()

        clean_finding = sanitize_text(finding) or "Unspecified Finding"

        # ---------------------------------------------------------------------
        # Markdown to Semantic HTML Parser with Code Block Callouts
        # ---------------------------------------------------------------------
        def parse_markdown_to_semantic_html(text: str) -> str:
            if not text:
                return ""

            lines = text.split("\n")
            html_lines = []
            in_list = False
            in_code_block = False
            code_block_lines: list[str] = []
            code_block_lang = "Code"

            def safe_format_line(raw_line: str) -> str:
                # 1. Escape entities first
                escaped = html_escape_module.escape(raw_line)
                # 2. Format inline bold **text**
                return re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)

            for line in lines:
                stripped = line.strip()

                # Code Block Delimiters
                if stripped.startswith("```"):
                    if in_code_block:
                        # Close code block and render callout
                        in_code_block = False
                        code_body = html_escape_module.escape("\n".join(code_block_lines))
                        code_block_lines = []
                        safe_lang = html_escape_module.escape(code_block_lang.upper())
                        callout_html = (
                            f'<div class="remediation-callout">'
                            f'<div class="callout-header">Remediation Command / Script [{safe_lang}]</div>'
                            f'<pre><code>{code_body}</code></pre>'
                            f'</div>'
                        )
                        html_lines.append(callout_html)
                    else:
                        if in_list:
                            html_lines.append("</ul>")
                            in_list = False
                        in_code_block = True
                        lang_part = stripped[3:].strip()
                        code_block_lang = lang_part if lang_part else "Remediation Script"
                    continue

                if in_code_block:
                    code_block_lines.append(line)
                    continue

                if not stripped:
                    if in_list:
                        html_lines.append("</ul>")
                        in_list = False
                    html_lines.append("<br/>")
                    continue

                # Headings
                if stripped.startswith("### "):
                    if in_list:
                        html_lines.append("</ul>")
                        in_list = False
                    html_lines.append(f"<h3>{safe_format_line(stripped[4:].strip())}</h3>")
                elif stripped.startswith("## "):
                    if in_list:
                        html_lines.append("</ul>")
                        in_list = False
                    html_lines.append(f"<h2>{safe_format_line(stripped[3:].strip())}</h2>")
                elif stripped.startswith("# "):
                    if in_list:
                        html_lines.append("</ul>")
                        in_list = False
                    html_lines.append(f"<h1>{safe_format_line(stripped[2:].strip())}</h1>")
                elif re.match(r"^\d+\.\s+[A-Z]", stripped):
                    if in_list:
                        html_lines.append("</ul>")
                        in_list = False
                    html_lines.append(f'<h2 class="section-header">{safe_format_line(stripped)}</h2>')
                elif stripped.isupper() and len(stripped) < 60:
                    if in_list:
                        html_lines.append("</ul>")
                        in_list = False
                    html_lines.append(f'<h2 class="section-header">{safe_format_line(stripped)}</h2>')
                elif stripped.startswith("- ") or stripped.startswith("* "):
                    if not in_list:
                        html_lines.append("<ul>")
                        in_list = True
                    html_lines.append(f"<li>{safe_format_line(stripped[2:].strip())}</li>")
                elif re.match(r"^\d+\.\s+", stripped):
                    if in_list:
                        html_lines.append("</ul>")
                        in_list = False
                    num_text = re.sub(r"^\d+\.\s+", "", stripped)
                    html_lines.append(f"<p><strong>{html_escape_module.escape(stripped.split('.')[0])}.</strong> {safe_format_line(num_text)}</p>")
                else:
                    if in_list:
                        html_lines.append("</ul>")
                        in_list = False
                    html_lines.append(f"<p>{safe_format_line(stripped)}</p>")

            if in_code_block and code_block_lines:
                code_body = html_escape_module.escape("\n".join(code_block_lines))
                safe_lang = html_escape_module.escape(code_block_lang.upper())
                callout_html = (
                    f'<div class="remediation-callout">'
                    f'<div class="callout-header">Remediation Command / Script [{safe_lang}]</div>'
                    f'<pre><code>{code_body}</code></pre>'
                    f'</div>'
                )
                html_lines.append(callout_html)

            if in_list:
                html_lines.append("</ul>")

            raw_html = "\n".join(html_lines)

            # Sanitize generated HTML using nh3
            allowed_tags = {
                "h1", "h2", "h3", "h4", "h5", "h6", "p", "div", "span",
                "table", "thead", "tbody", "tr", "th", "td", "ul", "ol",
                "li", "strong", "em", "code", "pre", "hr", "br", "a"
            }
            allowed_attrs = {
                "*": {"class", "style", "id"},
                "a": {"href", "title", "target"},
                "td": {"colspan", "rowspan"},
                "th": {"colspan", "rowspan"},
            }
            clean_html = nh3.clean(
                raw_html,
                tags=allowed_tags,
                attributes=allowed_attrs,
                url_schemes={"http", "https", "mailto"},
                link_rel="noopener noreferrer",
            )
            return clean_html

        parsed_content = parse_markdown_to_semantic_html(raw_content)

        exec_summary_html = ""
        if exec_summary:
            parsed_summary = parse_markdown_to_semantic_html(sanitize_text(exec_summary))
            exec_summary_html = f"""
            <div class="executive-summary-block">
                <h2>Executive Summary</h2>
                <div>{parsed_summary}</div>
            </div>
            """

        # Build Metadata Block Table
        metadata_table_html = f"""
        <table class="metadata-table">
            <tbody>
                <tr>
                    <td class="meta-key">Risk Rating</td>
                    <td class="meta-val"><span class="severity-badge-inline" style="background-color: {sev_color}; color: #ffffff;">{html_escape_module.escape(sev_label)}</span></td>
                    <td class="meta-key">Target Host</td>
                    <td class="meta-val">{html_escape_module.escape(host or "Not Specified")}</td>
                </tr>
                <tr>
                    <td class="meta-key">CVSS v3.1</td>
                    <td class="meta-val">{html_escape_module.escape(cvss_v31 or "N/A")}</td>
                    <td class="meta-key">Port / Protocol</td>
                    <td class="meta-val">{html_escape_module.escape(port or "Not Specified")}</td>
                </tr>
                <tr>
                    <td class="meta-key">CVSS v4.0</td>
                    <td class="meta-val">{html_escape_module.escape(cvss_v40 or "N/A")}</td>
                    <td class="meta-key">Service Name</td>
                    <td class="meta-val">{html_escape_module.escape(service or "Not Specified")}</td>
                </tr>
                <tr>
                    <td class="meta-key">Program</td>
                    <td class="meta-val">{html_escape_module.escape(prog or "ASCENSION Security Program")}</td>
                    <td class="meta-key">Contract ID</td>
                    <td class="meta-val">{html_escape_module.escape(contract or "CTR-ASC-2026")}</td>
                </tr>
                <tr>
                    <td class="meta-key">Assessment Date</td>
                    <td class="meta-val">{html_escape_module.escape(timestamp)}</td>
                    <td class="meta-key">Status</td>
                    <td class="meta-val">{html_escape_module.escape(review_display)}</td>
                </tr>
            </tbody>
        </table>
        """

        # Generate Complete Air-Gapped Executive HTML5 Document
        html_output = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Assessment Report - {html_escape_module.escape(clean_finding)}</title>
    <style>
        :root {{
            --primary-color: #1e293b;
            --primary-dark: #0f172a;
            --secondary-color: #334155;
            --accent-color: #0284c7;
            --severity-color: {sev_color};
            --bg-color: #f8fafc;
            --surface-color: #ffffff;
            --surface-muted: #f1f5f9;
            --text-color: #1e293b;
            --text-muted: #64748b;
            --border-color: #e2e8f0;
            --font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            --font-mono: 'Cascadia Code', 'SF Mono', Consolas, 'Liberation Mono', Menlo, Courier, monospace;
        }}

        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: var(--font-family);
            line-height: 1.6;
            color: var(--text-color);
            background-color: var(--bg-color);
            padding: 30px 16px;
        }}

        .report-container {{
            max-width: 960px;
            margin: 0 auto;
            background: var(--surface-color);
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.08), 0 2px 4px -1px rgba(0, 0, 0, 0.04);
            border-radius: 8px;
            overflow: hidden;
            border: 1px solid var(--border-color);
        }}

        /* Executive Header Banner */
        .header-banner {{
            background: linear-gradient(135deg, var(--primary-color), var(--primary-dark));
            color: #ffffff;
            padding: 36px 40px;
            position: relative;
        }}

        .header-banner .doc-subtitle {{
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 2px;
            color: #94a3b8;
            font-weight: 700;
            margin-bottom: 8px;
        }}

        .header-banner h1 {{
            font-size: 22px;
            color: #ffffff;
            margin-bottom: 12px;
            letter-spacing: 0.5px;
            font-weight: 700;
        }}

        .header-banner .finding-headline {{
            font-size: 15px;
            color: #e2e8f0;
            font-weight: 500;
            word-wrap: break-word;
            line-height: 1.4;
            margin-bottom: 16px;
        }}

        .header-banner .meta-bar {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
            padding-top: 14px;
            border-top: 1px solid rgba(255, 255, 255, 0.15);
        }}

        .header-banner .meta-info {{
            font-size: 12px;
            color: #cbd5e1;
        }}

        .severity-badge-header {{
            display: inline-block;
            background-color: var(--severity-color);
            color: #ffffff;
            padding: 6px 18px;
            border-radius: 4px;
            font-weight: 700;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}

        .severity-badge-inline {{
            display: inline-block;
            padding: 3px 10px;
            border-radius: 4px;
            font-weight: 700;
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}

        /* Main Content Body */
        .content-body {{
            padding: 36px 40px;
        }}

        /* Executive Metadata Table */
        .metadata-table {{
            width: 100%;
            border-collapse: collapse;
            margin-bottom: 30px;
            font-size: 13px;
            border: 1px solid var(--border-color);
        }}

        .metadata-table td {{
            padding: 9px 14px;
            border: 1px solid var(--border-color);
        }}

        .metadata-table td.meta-key {{
            width: 22%;
            font-weight: 700;
            color: var(--text-muted);
            background-color: var(--surface-muted);
            text-transform: uppercase;
            font-size: 11px;
            letter-spacing: 0.5px;
        }}

        .metadata-table td.meta-val {{
            width: 28%;
            color: var(--text-color);
            background-color: var(--surface-color);
        }}

        /* Executive Summary Callout Block */
        .executive-summary-block {{
            background: var(--surface-muted);
            padding: 20px 24px;
            border-left: 4px solid var(--accent-color);
            border-radius: 0 6px 6px 0;
            margin-bottom: 28px;
        }}

        .executive-summary-block h2 {{
            margin-top: 0;
            padding-bottom: 0;
            border-bottom: none;
            font-size: 16px;
            color: var(--primary-color);
        }}

        /* Typography & Headings */
        h1, h2, h3, h4 {{
            color: var(--primary-color);
            margin-top: 24px;
            margin-bottom: 10px;
            font-weight: 700;
        }}

        h2 {{
            font-size: 18px;
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 6px;
        }}

        h2.section-header {{
            background: var(--surface-muted);
            padding: 10px 14px;
            border-left: 4px solid var(--accent-color);
            border-bottom: none;
            margin-top: 28px;
            font-size: 16px;
        }}

        h3 {{
            font-size: 15px;
            color: var(--secondary-color);
        }}

        p {{
            margin-bottom: 12px;
            text-align: left;
            font-size: 14px;
            line-height: 1.6;
        }}

        ul, ol {{
            margin: 10px 0 14px 22px;
            font-size: 14px;
        }}

        li {{
            margin-bottom: 6px;
        }}

        strong {{
            color: var(--primary-dark);
            font-weight: 600;
        }}

        /* Shaded Callout Blocks for Remediation Commands */
        .remediation-callout {{
            margin: 20px 0;
            padding: 16px 20px;
            background-color: var(--surface-muted);
            border-left: 4px solid var(--accent-color);
            border-radius: 0 6px 6px 0;
            border-top: 1px solid var(--border-color);
            border-right: 1px solid var(--border-color);
            border-bottom: 1px solid var(--border-color);
        }}

        .remediation-callout .callout-header {{
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 1px;
            font-weight: 700;
            color: var(--accent-color);
            margin-bottom: 8px;
        }}

        .remediation-callout pre {{
            margin: 0;
            padding: 12px 16px;
            background-color: #0f172a;
            color: #e2e8f0;
            border-radius: 4px;
            overflow-x: auto;
            font-family: var(--font-mono);
            font-size: 12.5px;
            line-height: 1.45;
        }}

        .remediation-callout code {{
            font-family: var(--font-mono);
        }}

        /* Formal Document Footer */
        .report-footer {{
            background: var(--surface-muted);
            padding: 20px 40px;
            text-align: center;
            font-size: 11.5px;
            color: var(--text-muted);
            border-top: 1px solid var(--border-color);
        }}

        .report-footer .disclaimer {{
            font-style: italic;
            margin-bottom: 6px;
        }}

        .report-footer .branding {{
            font-weight: 600;
            color: var(--secondary-color);
        }}

        @media print {{
            body {{
                padding: 0;
                background: white;
            }}
            .report-container {{
                box-shadow: none;
                border: none;
                border-radius: 0;
            }}
            .header-banner {{
                -webkit-print-color-adjust: exact;
                print-color-adjust: exact;
            }}
            .severity-badge-header,
            .severity-badge-inline {{
                -webkit-print-color-adjust: exact;
                print-color-adjust: exact;
            }}
        }}
    </style>
</head>
<body>
    <div class="report-container">
        <header class="header-banner">
            <div class="doc-subtitle">PROJECT ASCENSION | SECURITY ASSESSMENT DELIVERABLE</div>
            <h1>SECURITY ASSESSMENT REPORT</h1>
            <div class="finding-headline">VULNERABILITY FINDING: {html_escape_module.escape(clean_finding)}</div>
            <div class="meta-bar">
                <div class="meta-info">
                    {f"Program: {html_escape_module.escape(prog)} | " if prog else ""}
                    {f"Contract: {html_escape_module.escape(contract)} | " if contract else ""}
                    Generated: {html_escape_module.escape(timestamp)}
                </div>
                <span class="severity-badge-header">{html_escape_module.escape(sev_label)}</span>
            </div>
        </header>

        <main class="content-body">
            {metadata_table_html}
            {exec_summary_html}
            {parsed_content}
        </main>

        <footer class="report-footer">
            <div class="disclaimer">Confidential Security Document - Authorized Personnel Only</div>
            <div class="branding">Generated by Project ASCENSION Security Automation Platform</div>
        </footer>
    </div>
</body>
</html>"""

        buffer = BytesIO(html_output.encode("utf-8"))
        buffer.seek(0)
        logger.debug(f"HTML generation completed successfully for finding: {finding}")
        return buffer
    except Exception as e:
        logger.error(f"Error generating HTML for finding '{finding}': {e}")
        raise
