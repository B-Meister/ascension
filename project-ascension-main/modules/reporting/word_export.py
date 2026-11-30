"""Microsoft Office Open XML (.docx) Export Engine.

Provides comprehensive functionality for programmatic generation of Microsoft Word
documents utilizing the `python-docx` library. This module translates internal
vulnerability data structures and markdown-styled text into an executive-grade,
enterprise-styled Word document.

Key Architectural Features:
- XML Sanitization & Emoji Stripping: Filters non-printable control characters and
  removes emojis to maintain formal reporting standards and prevent XML schema corruption.
- Enterprise Table Styling & Cell Shading: Applies native XML cell background shading (w:shd)
  and border styling for formal metadata and executive summary presentations.
- Callout Blocks for Remediation: Renders shell commands and technical remediation code
  in dedicated shaded callout boxes with monospaced typography.
- Structured Hierarchy: Maps markdown headings, lists, bold runs, and metadata cleanly.
"""

import re
from io import BytesIO

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import parse_xml
from docx.oxml.ns import nsdecls
from docx.shared import Pt, RGBColor

from modules.config import Config
from modules.logger import get_logger
from modules.utils import get_current_date

# Initialize logger for Word export operations
logger = get_logger("ascension.reporting.word")


def strip_emojis(text: str) -> str:
    """Removes emoji and pictograph characters to maintain strict professional standards."""
    if not text:
        return ""
    emoji_pattern = re.compile(
        r"[\U00010000-\U0010ffff\u2600-\u26ff\u2700-\u27bf\u2300-\u23ff\u2b50-\u2b55]",
        flags=re.UNICODE,
    )
    return emoji_pattern.sub("", text)


def sanitize_text_for_word(text):
    """Sanitizes strings to strictly conform with XML 1.0 specifications and styling rules.

    The `.docx` format is a zipped archive of XML files. Injecting control characters
    or null bytes will corrupt the XML schema, rendering the document unreadable.
    This function strips emojis and removes illegal control characters while preserving
    valid newlines and tabs.

    Args:
        text (str): The raw text payload.

    Returns:
        str: Clean string safe for python-docx text runs.
    """
    if not text:
        return ""
    text = strip_emojis(str(text))
    # Remove control characters except newlines and tabs
    text = re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]", "", text)
    return text


def set_cell_background(cell, hex_color: str) -> None:
    """Applies XML cell background shading (w:shd) to a table cell."""
    tcPr = cell._tc.get_or_add_tcPr()
    clean_hex = hex_color.lstrip("#")
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{clean_hex}"/>')
    tcPr.append(shd)


def set_cell_margins(
    cell, top: int = 120, bottom: int = 120, left: int = 180, right: int = 180
) -> None:
    """Sets internal padding (in twentieths of a point / dxa) for a table cell."""
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = parse_xml(
        f'<w:tcMar {nsdecls("w")}>'
        f'<w:top w:w="{top}" w:type="dxa"/>'
        f'<w:bottom w:w="{bottom}" w:type="dxa"/>'
        f'<w:left w:w="{left}" w:type="dxa"/>'
        f'<w:right w:w="{right}" w:type="dxa"/>'
        f"</w:tcMar>"
    )
    tcPr.append(tcMar)


def set_callout_border(cell, color_hex: str = "0284C7", sz: str = "36") -> None:
    """Sets a prominent accent border on the left edge of a callout cell."""
    tcPr = cell._tc.get_or_add_tcPr()
    clean_hex = color_hex.lstrip("#")
    borders = parse_xml(
        f'<w:tcBorders {nsdecls("w")}>'
        f'<w:left w:val="single" w:sz="{sz}" w:space="0" w:color="{clean_hex}"/>'
        f'<w:top w:val="none"/>'
        f'<w:right w:val="none"/>'
        f'<w:bottom w:val="none"/>'
        f"</w:tcBorders>"
    )
    tcPr.append(borders)


def add_formatted_paragraph(doc, text: str, style: str = "Normal"):
    """Adds a paragraph parsing inline bold markdown syntax (**text**)."""
    p = doc.add_paragraph(style=style)
    clean = sanitize_text_for_word(text)
    parts = re.split(r"(\*\*.*?\*\*)", clean)
    for part in parts:
        if part.startswith("**") and part.endswith("**") and len(part) >= 4:
            run = p.add_run(part[2:-2])
            run.bold = True
        else:
            p.add_run(part)
    return p


# --- PROFESSIONAL WORD EXPORT ENGINE ---


def generate_word_doc(
    content,
    finding,
    severity,
    program_name="",
    contract_id="",
    metadata=None,
    **kwargs,
):
    """Orchestrates the assembly of an executive-grade Microsoft Word Document (.docx).

    Constructs a formal deliverable featuring an executive cover banner, an enterprise
    metadata block with shaded cell styling, structured findings, and shaded callout
    blocks for technical remediation commands.

    Args:
        content (str): The primary report findings payload.
        finding (str): Title of the identified vulnerability.
        severity (str): Assessed severity level ('Critical', 'High', 'Medium', 'Low', 'Info').
        program_name (str, optional): Target engagement or program identifier.
        contract_id (str, optional): Applicable contract or authorization code.
        metadata (dict, optional): Contextual metadata (Host, Port, Service, CVSS, etc.).
        **kwargs: Arbitrary fallback metadata overrides.

    Returns:
        BytesIO: A memory-resident byte stream of the zipped XML `.docx` structure.
    """
    logger.debug(
        f"Starting Word document generation for finding: {finding}, severity: {severity}"
    )
    try:
        doc = Document()

        # Consolidate metadata from parameters, dict, and kwargs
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
            or "ASCENSION Security Program"
        )
        contract = (
            contract_id
            or meta.get("contract_id")
            or meta.get("contract")
            or kwargs.get("contract_id")
            or "CTR-ASC-2026"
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

        # Fallback inspection of content if metadata fields are missing
        if not host:
            m_host = re.search(r"Host:\s*([^\n\r]+)", content or "")
            if m_host:
                host = m_host.group(1).strip()
        if not port:
            m_port = re.search(r"Port:\s*([^\n\r]+)", content or "")
            if m_port:
                port = m_port.group(1).strip()
        if not service:
            m_svc = re.search(r"Service:\s*([^\n\r]+)", content or "")
            if m_svc:
                service = m_svc.group(1).strip()
        if not cvss_v31:
            m_cvss = re.search(r"CVSS(?:\s*v3\.1)?:\s*([0-9.]+)", content or "")
            if m_cvss:
                cvss_v31 = m_cvss.group(1).strip()

        # Clean string inputs
        clean_finding = sanitize_text_for_word(finding) or "Unspecified Finding"
        sev_label = sanitize_text_for_word(severity).upper() or "INFO"
        cur_date = get_current_date()

        # Map Severity Hex Colors
        sev_hex = Config.SEVERITY_COLORS.get(severity, "#1E293B").lstrip("#")
        header_dark_hex = "1E293B"
        key_bg_hex = "F1F5F9"

        # ---------------------------------------------------------------------
        # 1. TITLE PAGE / COVER SECTION
        # ---------------------------------------------------------------------
        title_p = doc.add_paragraph()
        title_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        title_run = title_p.add_run("PROJECT ASCENSION\nSECURITY ASSESSMENT REPORT")
        title_run.font.size = Pt(22)
        title_run.bold = True
        title_run.font.color.rgb = RGBColor(30, 41, 59)

        subtitle_p = doc.add_paragraph()
        subtitle_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        sub_run = subtitle_p.add_run("VULNERABILITY REMEDIATION DELIVERABLE\n")
        sub_run.font.size = Pt(13)
        sub_run.font.color.rgb = RGBColor(100, 116, 139)

        # Prominent Finding Box on Title Page
        finding_p = doc.add_paragraph()
        finding_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        f_run = finding_p.add_run(f"\n{clean_finding}\n")
        f_run.font.size = Pt(16)
        f_run.bold = True
        f_run.font.color.rgb = RGBColor.from_string(sev_hex)

        # Metadata subtitle
        date_p = doc.add_paragraph(f"Generated Date: {cur_date}\n")
        date_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        date_p.style.font.size = Pt(10)
        date_p.style.font.color.rgb = RGBColor(100, 116, 139)

        doc.add_page_break()

        # ---------------------------------------------------------------------
        # 2. EXECUTIVE SUMMARY & ENTERPRISE METADATA TABLE
        # ---------------------------------------------------------------------
        doc.add_heading("Executive Summary", level=1)

        # Enterprise 4-column Metadata Table
        table = doc.add_table(rows=6, cols=4)
        table.style = "Table Grid"
        table.alignment = WD_TABLE_ALIGNMENT.CENTER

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

        headers_spec = [
            ("Risk Rating", sev_label, "Target Host", host or "Not Specified"),
            ("CVSS v3.1", cvss_v31 or "N/A", "Port / Protocol", port or "Not Specified"),
            ("CVSS v4.0", cvss_v40 or "N/A", "Service", service or "Not Specified"),
            ("Program", prog, "Contract ID", contract),
            ("Assessment Date", cur_date, "Verification Status", review_display),
        ]

        # Top Header Row of Table
        cell_top0 = table.cell(0, 0)
        cell_top1 = table.cell(0, 1)
        cell_top2 = table.cell(0, 2)
        cell_top3 = table.cell(0, 3)

        # Merge for unified section banner
        cell_top0.merge(cell_top1)
        cell_top2.merge(cell_top3)

        cell_top0.text = "VULNERABILITY PROFILE"
        cell_top2.text = "TARGET ENGAGEMENT CONTEXT"

        for c in (cell_top0, cell_top2):
            set_cell_background(c, header_dark_hex)
            set_cell_margins(c, top=140, bottom=140, left=180, right=180)
            for p in c.paragraphs:
                p.alignment = WD_ALIGN_PARAGRAPH.LEFT
                for r in p.runs:
                    r.bold = True
                    r.font.size = Pt(10)
                    r.font.color.rgb = RGBColor(255, 255, 255)

        # Populate rows 1 to 5
        for r_idx, (k1, v1, k2, v2) in enumerate(headers_spec, start=1):
            row_cells = table.rows[r_idx].cells
            # Cell 0: Key 1
            row_cells[0].text = k1
            set_cell_background(row_cells[0], key_bg_hex)
            set_cell_margins(row_cells[0], top=100, bottom=100, left=140, right=140)
            if row_cells[0].paragraphs[0].runs:
                row_cells[0].paragraphs[0].runs[0].bold = True
                row_cells[0].paragraphs[0].runs[0].font.size = Pt(9.5)

            # Cell 1: Value 1
            row_cells[1].text = v1
            set_cell_margins(row_cells[1], top=100, bottom=100, left=140, right=140)
            if row_cells[1].paragraphs[0].runs:
                r_val = row_cells[1].paragraphs[0].runs[0]
                r_val.font.size = Pt(9.5)
                if k1 == "Risk Rating":
                    r_val.bold = True
                    r_val.font.color.rgb = RGBColor.from_string(sev_hex)

            # Cell 2: Key 2
            row_cells[2].text = k2
            set_cell_background(row_cells[2], key_bg_hex)
            set_cell_margins(row_cells[2], top=100, bottom=100, left=140, right=140)
            if row_cells[2].paragraphs[0].runs:
                row_cells[2].paragraphs[0].runs[0].bold = True
                row_cells[2].paragraphs[0].runs[0].font.size = Pt(9.5)

            # Cell 3: Value 2
            row_cells[3].text = v2
            set_cell_margins(row_cells[3], top=100, bottom=100, left=140, right=140)
            if row_cells[3].paragraphs[0].runs:
                row_cells[3].paragraphs[0].runs[0].font.size = Pt(9.5)

        doc.add_paragraph("\n")  # Spacer

        # ---------------------------------------------------------------------
        # 3. CONTENT PARSING (Headings, Callouts, Lists)
        # ---------------------------------------------------------------------
        clean_content = sanitize_text_for_word(content) if content else ""

        in_code_block = False
        code_block_lines = []
        code_block_lang = "Code"

        for line in clean_content.split("\n"):
            stripped = line.strip()

            # Handle Markdown Code Block delimiters (```)
            if stripped.startswith("```"):
                if in_code_block:
                    # Closing code block: flush to callout box
                    in_code_block = False
                    callout_text = "\n".join(code_block_lines)
                    code_block_lines = []

                    # Render shaded callout box
                    callout_table = doc.add_table(rows=1, cols=1)
                    callout_table.style = "Table Grid"
                    c_cell = callout_table.cell(0, 0)
                    set_cell_background(c_cell, "F1F5F9")
                    set_callout_border(c_cell, color_hex="0284C7", sz="36")
                    set_cell_margins(c_cell, top=140, bottom=140, left=200, right=200)

                    # Header for callout
                    cp = c_cell.paragraphs[0]
                    hrun = cp.add_run(f"REMEDIATION COMMAND / CODE [{code_block_lang.upper()}]:\n")
                    hrun.bold = True
                    hrun.font.size = Pt(8.5)
                    hrun.font.color.rgb = RGBColor(2, 132, 199)

                    # Monospace code lines
                    code_run = cp.add_run(callout_text)
                    code_run.font.name = "Consolas"
                    code_run.font.size = Pt(9)
                    code_run.font.color.rgb = RGBColor(15, 23, 42)

                    doc.add_paragraph()  # Spacer after callout
                else:
                    # Opening code block
                    in_code_block = True
                    lang_spec = stripped[3:].strip()
                    code_block_lang = lang_spec if lang_spec else "Remediation Script"
                continue

            if in_code_block:
                code_block_lines.append(line)
                continue

            if not stripped:
                continue

            # Detect Markdown Headings
            if stripped.startswith("### "):
                doc.add_heading(stripped[4:].strip(), level=3)
            elif stripped.startswith("## "):
                doc.add_heading(stripped[3:].strip(), level=2)
            elif stripped.startswith("# "):
                doc.add_heading(stripped[2:].strip(), level=1)
            elif re.match(r"^\d+\.\s+[A-Z]", stripped):
                # Numbered section header e.g. "1. Technical Details"
                doc.add_heading(stripped, level=2)
            elif stripped.isupper() and len(stripped) < 60:
                doc.add_heading(stripped, level=2)
            elif stripped.startswith("- ") or stripped.startswith("* "):
                # Bullet list
                bullet_text = stripped[2:].strip()
                add_formatted_paragraph(doc, bullet_text, style="List Bullet")
            elif re.match(r"^\d+\.\s+", stripped):
                # Numbered list
                num_text = re.sub(r"^\d+\.\s+", "", stripped)
                add_formatted_paragraph(doc, num_text, style="List Number")
            else:
                # Regular paragraph
                add_formatted_paragraph(doc, stripped, style="Normal")

        # Flush any unclosed code blocks
        if in_code_block and code_block_lines:
            callout_table = doc.add_table(rows=1, cols=1)
            callout_table.style = "Table Grid"
            c_cell = callout_table.cell(0, 0)
            set_cell_background(c_cell, "F1F5F9")
            set_callout_border(c_cell, color_hex="0284C7", sz="36")
            set_cell_margins(c_cell, top=140, bottom=140, left=200, right=200)
            cp = c_cell.paragraphs[0]
            hrun = cp.add_run(f"REMEDIATION COMMAND / CODE [{code_block_lang.upper()}]:\n")
            hrun.bold = True
            hrun.font.size = Pt(8.5)
            hrun.font.color.rgb = RGBColor(2, 132, 199)
            crun = cp.add_run("\n".join(code_block_lines))
            crun.font.name = "Consolas"
            crun.font.size = Pt(9)
            crun.font.color.rgb = RGBColor(15, 23, 42)

        # ---------------------------------------------------------------------
        # 4. DISCLAIMER FOOTER
        # ---------------------------------------------------------------------
        doc.add_paragraph("\n" + "_" * 54)
        footer_p = doc.add_paragraph(Config.WORD_REPORT_FOOTER)
        footer_p.style.font.size = Pt(8)
        footer_p.style.font.italic = True
        footer_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        if footer_p.runs:
            footer_p.runs[0].font.color.rgb = RGBColor(100, 116, 139)

        # Save to memory buffer
        buffer = BytesIO()
        doc.save(buffer)
        buffer.seek(0)
        logger.debug(
            f"Word document generation completed successfully for finding: {finding}"
        )
        return buffer
    except Exception as e:
        logger.error(f"Error generating Word document for finding '{finding}': {e}")
        raise
