"""Portable Document Format (PDF) Generation Engine.

Provides robust functionality and layout orchestration for rendering professional,
multi-page PDF reports via the `reportlab` library. This module transforms security
findings and markdown technical guidance into executive-grade PDF deliverables.

Key Architectural Features:
- Executive Cover Banner: Renders a formal executive header with document classification,
  finding title, and colored severity indicator.
- Enterprise Metadata Block: Formats Host, Port, Service, Severity, CVSS v3.1 / v4.0,
  Program, and Contract identifiers into a structured, styled grid.
- Syntax-Highlighted Callout Blocks: Renders code and remediation commands inside shaded,
  monospaced callout containers with keyword highlighting.
- Dynamic Two-Pass Page Numbering: Employs a custom NumberedCanvas to accurately compute
  and render running page numbers ("Page X of Y") and confidentiality markings on all pages.
- Professional Standards: Strict omission of emojis and XML sanitization to prevent parsing errors.
"""

import re
from datetime import datetime, timezone
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from modules.config import Config
from modules.logger import get_logger

# Initialize logger for PDF export operations
logger = get_logger("ascension.reporting.pdf")


def strip_emojis(text: str) -> str:
    """Removes emoji and pictograph characters for strict executive compliance."""
    if not text:
        return ""
    emoji_pattern = re.compile(
        r"[\U00010000-\U0010ffff\u2600-\u26ff\u2700-\u27bf\u2300-\u23ff\u2b50-\u2b55]",
        flags=re.UNICODE,
    )
    return emoji_pattern.sub("", text)


def sanitize_text_for_pdf(text: str) -> str:
    """Sanitizes text for ReportLab Paragraph insertion.

    Strips emojis, removes illegal control characters, and escapes XML entities
    to prevent ReportLab XML markup parser errors.
    """
    if not text:
        return ""
    text = strip_emojis(str(text))
    # Remove control characters except newlines and tabs
    text = re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]", "", text)
    # Escape XML entities
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text


class NumberedCanvas(canvas.Canvas):
    """Two-pass canvas that dynamically calculates and renders total page count and running footers."""

    _pageNumber: int

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, page_count: int):
        self.saveState()
        page_w, page_h = letter
        margin = 54  # 0.75 inch

        # Running Header on page 2+
        if self._pageNumber > 1:
            self.setFont("Helvetica-Bold", 7.5)
            self.setFillColor(colors.HexColor("#64748B"))
            self.drawString(margin, page_h - 36, "PROJECT ASCENSION | SECURITY ASSESSMENT REPORT")
            self.setFont("Helvetica", 7.5)
            self.drawRightString(page_w - margin, page_h - 36, "CONFIDENTIAL")
            self.setStrokeColor(colors.HexColor("#E2E8F0"))
            self.setLineWidth(0.5)
            self.line(margin, page_h - 42, page_w - margin, page_h - 42)

        # Running Footer on all pages
        self.setStrokeColor(colors.HexColor("#CBD5E1"))
        self.setLineWidth(0.5)
        self.line(margin, 42, page_w - margin, 42)

        self.setFont("Helvetica-Bold", 7.5)
        self.setFillColor(colors.HexColor("#64748B"))
        self.drawString(margin, 28, "CONFIDENTIAL - AUTHORIZED SECURITY DELIVERABLE")

        self.setFont("Helvetica", 7.5)
        self.drawRightString(page_w - margin, 28, f"Page {self._pageNumber} of {page_count}")

        self.restoreState()


def highlight_code_line(line: str) -> str:
    """Applies basic syntax highlighting markup for common shell, PowerShell, and script keywords."""
    clean = sanitize_text_for_pdf(line)
    stripped = clean.strip()
    if stripped.startswith("#") or stripped.startswith("//"):
        return f'<font color="#64748B"><i>{clean}</i></font>'

    # Highlight common security commands and scripting keywords
    keywords = [
        "sudo", "systemctl", "chmod", "chown", "iptables", "ufw",
        "Set-ItemProperty", "Get-Service", "Restart-Service", "New-Item",
        "Select-Object", "Where-Object", "Stop-Service", "Start-Process",
        "def", "class", "import", "from", "return", "if", "else", "try", "except"
    ]
    pattern = r"\b(" + "|".join(re.escape(k) for k in keywords) + r")\b"
    highlighted = re.sub(
        pattern,
        r'<font color="#0284C7"><b>\1</b></font>',
        clean,
        flags=re.IGNORECASE,
    )
    return highlighted


# --- PDF EXPORT ENGINE ---


def generate_pdf_doc(
    content,
    finding,
    severity,
    program_name="",
    contract_id="",
    metadata=None,
    **kwargs,
):
    """Coordinates the layout and rendering of an executive-grade PDF document.

    Builds an executive security deliverable using ReportLab PLATYPUS elements.
    Includes a formal cover banner, a comprehensive metadata block with cell shading,
    structured markdown content, syntax-highlighted remediation callouts, and
    dynamic two-pass page numbers.

    Args:
        content (str): The body of the report findings and guidance.
        finding (str): The headline vulnerability name.
        severity (str): Evaluated risk rating ('Critical', 'High', 'Medium', 'Low', 'Info').
        program_name (str, optional): Target program name.
        contract_id (str, optional): Engagement contract identifier.
        metadata (dict, optional): Contextual metadata (Host, Port, Service, CVSS, etc.).
        **kwargs: Fallback keyword parameters.

    Returns:
        BytesIO: A memory-resident byte stream of the generated PDF document.
    """
    logger.debug(
        f"Starting PDF generation for finding: {finding}, severity: {severity}"
    )
    try:
        buffer = BytesIO()
        # 0.75 in margins = 54 pt; printable width = 612 - 108 = 504 pt
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            leftMargin=54,
            rightMargin=54,
            topMargin=54,
            bottomMargin=54,
        )
        printable_width = 504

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

        # Content regex fallback for metadata
        raw_content = content or ""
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

        clean_finding = sanitize_text_for_pdf(finding) or "Unspecified Vulnerability"
        sev_label = sanitize_text_for_pdf(severity).upper() or "INFO"
        timestamp_str = datetime.now(timezone.utc).strftime("%B %d, %Y %H:%M UTC")

        # Severity color tokens
        sev_hex = Config.SEVERITY_COLORS.get(severity, "#1E293B")
        sev_color = colors.HexColor(sev_hex)

        story = []

        # ---------------------------------------------------------------------
        # 1. EXECUTIVE COVER BANNER (Top of Page 1)
        # ---------------------------------------------------------------------
        banner_sub_style = ParagraphStyle(
            "BannerSub",
            fontName="Helvetica-Bold",
            fontSize=8,
            leading=10,
            textColor=colors.HexColor("#94A3B8"),
            alignment=TA_LEFT,
        )
        banner_title_style = ParagraphStyle(
            "BannerTitle",
            fontName="Helvetica-Bold",
            fontSize=16,
            leading=20,
            textColor=colors.white,
            alignment=TA_LEFT,
        )
        banner_finding_style = ParagraphStyle(
            "BannerFinding",
            fontName="Helvetica",
            fontSize=11,
            leading=15,
            textColor=colors.HexColor("#E2E8F0"),
            alignment=TA_LEFT,
        )
        badge_style = ParagraphStyle(
            "BannerBadge",
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=12,
            textColor=colors.white,
            alignment=TA_CENTER,
        )

        banner_text_elements = [
            Paragraph("PROJECT ASCENSION | SECURITY DELIVERABLE", banner_sub_style),
            Spacer(1, 4),
            Paragraph("VULNERABILITY REMEDIATION REPORT", banner_title_style),
            Spacer(1, 6),
            Paragraph(f"<b>FINDING:</b> {clean_finding}", banner_finding_style),
        ]

        badge_p = Paragraph(f"<b>{sev_label}</b>", badge_style)
        badge_table = Table([[badge_p]], colWidths=[110])
        badge_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), sev_color),
                    ("TOPPADDING", (0, 0), (-1, -1), 8),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ]
            )
        )

        banner_data = [[banner_text_elements, badge_table]]
        banner_table = Table(banner_data, colWidths=[380, 124])
        banner_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#1E293B")),
                    ("TOPPADDING", (0, 0), (-1, -1), 16),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 16),
                    ("LEFTPADDING", (0, 0), (-1, -1), 16),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 16),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ]
            )
        )
        story.append(banner_table)
        story.append(Spacer(1, 16))

        # ---------------------------------------------------------------------
        # 2. FORMAL METADATA BLOCK
        # ---------------------------------------------------------------------
        meta_label_style = ParagraphStyle(
            "MetaLabel",
            fontName="Helvetica-Bold",
            fontSize=8,
            leading=10,
            textColor=colors.HexColor("#475569"),
        )
        meta_val_style = ParagraphStyle(
            "MetaValue",
            fontName="Helvetica",
            fontSize=8.5,
            leading=11,
            textColor=colors.HexColor("#0F172A"),
        )
        meta_sev_val_style = ParagraphStyle(
            "MetaSevValue",
            fontName="Helvetica-Bold",
            fontSize=8.5,
            leading=11,
            textColor=sev_color,
        )

        meta_rows = [
            [
                Paragraph("SEVERITY", meta_label_style),
                Paragraph(sev_label, meta_sev_val_style),
                Paragraph("TARGET HOST", meta_label_style),
                Paragraph(sanitize_text_for_pdf(host) or "Not Specified", meta_val_style),
            ],
            [
                Paragraph("CVSS v3.1", meta_label_style),
                Paragraph(sanitize_text_for_pdf(cvss_v31) or "N/A", meta_val_style),
                Paragraph("PORT / PROTOCOL", meta_label_style),
                Paragraph(sanitize_text_for_pdf(port) or "Not Specified", meta_val_style),
            ],
            [
                Paragraph("CVSS v4.0", meta_label_style),
                Paragraph(sanitize_text_for_pdf(cvss_v40) or "N/A", meta_val_style),
                Paragraph("SERVICE NAME", meta_label_style),
                Paragraph(sanitize_text_for_pdf(service) or "Not Specified", meta_val_style),
            ],
            [
                Paragraph("PROGRAM", meta_label_style),
                Paragraph(sanitize_text_for_pdf(prog), meta_val_style),
                Paragraph("CONTRACT ID", meta_label_style),
                Paragraph(sanitize_text_for_pdf(contract), meta_val_style),
            ],
            [
                Paragraph("DATE", meta_label_style),
                Paragraph(timestamp_str, meta_val_style),
                Paragraph("STATUS", meta_label_style),
                Paragraph(sanitize_text_for_pdf(review_display), meta_val_style),
            ],
        ]

        meta_table = Table(meta_rows, colWidths=[90, 162, 90, 162])
        meta_table.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                    ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#F1F5F9")),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ]
            )
        )
        story.append(meta_table)
        story.append(Spacer(1, 18))

        # ---------------------------------------------------------------------
        # 3. CONTENT PARSING (Headings, Lists, Code Callouts)
        # ---------------------------------------------------------------------
        h1_style = ParagraphStyle(
            "PDF_H1",
            fontName="Helvetica-Bold",
            fontSize=14,
            leading=18,
            textColor=colors.HexColor("#1E293B"),
            spaceBefore=14,
            spaceAfter=6,
            keepWithNext=True,
        )
        h2_style = ParagraphStyle(
            "PDF_H2",
            fontName="Helvetica-Bold",
            fontSize=11.5,
            leading=15,
            textColor=colors.HexColor("#334155"),
            spaceBefore=12,
            spaceAfter=4,
            keepWithNext=True,
        )
        h3_style = ParagraphStyle(
            "PDF_H3",
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=13,
            textColor=colors.HexColor("#475569"),
            spaceBefore=8,
            spaceAfter=3,
            keepWithNext=True,
        )
        body_style = ParagraphStyle(
            "PDF_Body",
            fontName="Helvetica",
            fontSize=9.5,
            leading=13.5,
            textColor=colors.HexColor("#1E293B"),
            spaceAfter=4,
            alignment=TA_LEFT,
        )
        bullet_style = ParagraphStyle(
            "PDF_Bullet",
            fontName="Helvetica",
            fontSize=9.5,
            leading=13.5,
            textColor=colors.HexColor("#1E293B"),
            leftIndent=14,
            firstLineIndent=-10,
            spaceAfter=3,
        )
        code_header_style = ParagraphStyle(
            "PDF_CodeHeader",
            fontName="Helvetica-Bold",
            fontSize=8,
            leading=10,
            textColor=colors.HexColor("#0284C7"),
            spaceAfter=4,
        )
        code_line_style = ParagraphStyle(
            "PDF_CodeLine",
            fontName="Courier",
            fontSize=8,
            leading=10.5,
            textColor=colors.HexColor("#0F172A"),
        )

        def make_bold_runs(text: str) -> str:
            """Converts **text** to <b>text</b> after escaping XML entities."""
            escaped = sanitize_text_for_pdf(text)
            return re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", escaped)

        in_code_block = False
        code_block_lines = []
        code_block_lang = "Code"

        for line in raw_content.split("\n"):
            stripped = line.strip()

            if stripped.startswith("```"):
                if in_code_block:
                    in_code_block = False
                    # Render shaded callout box for code
                    callout_paragraphs = [
                        Paragraph(
                            f"REMEDIATION COMMAND / CODE [{code_block_lang.upper()}]:",
                            code_header_style,
                        )
                    ]
                    for c_line in code_block_lines:
                        hl = highlight_code_line(c_line)
                        callout_paragraphs.append(Paragraph(hl, code_line_style))

                    code_block_lines = []
                    callout_cell = [callout_paragraphs]
                    callout_tbl = Table(callout_cell, colWidths=[printable_width])
                    callout_tbl.setStyle(
                        TableStyle(
                            [
                                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
                                ("LINEBEFORE", (0, 0), (0, -1), 3.0, colors.HexColor("#0284C7")),
                                ("TOPPADDING", (0, 0), (-1, -1), 8),
                                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                            ]
                        )
                    )
                    story.append(KeepTogether(callout_tbl))
                    story.append(Spacer(1, 8))
                else:
                    in_code_block = True
                    lang = stripped[3:].strip()
                    code_block_lang = lang if lang else "Remediation Script"
                continue

            if in_code_block:
                code_block_lines.append(line)
                continue

            if not stripped:
                story.append(Spacer(1, 4))
                continue

            if stripped.startswith("### "):
                title_text = make_bold_runs(stripped[4:].strip())
                story.append(Paragraph(title_text, h3_style))
            elif stripped.startswith("## "):
                title_text = make_bold_runs(stripped[3:].strip())
                story.append(Paragraph(title_text, h2_style))
            elif stripped.startswith("# "):
                title_text = make_bold_runs(stripped[2:].strip())
                story.append(Paragraph(title_text, h1_style))
            elif re.match(r"^\d+\.\s+[A-Z]", stripped):
                title_text = make_bold_runs(stripped)
                story.append(Paragraph(title_text, h2_style))
            elif stripped.isupper() and len(stripped) < 60:
                title_text = make_bold_runs(stripped)
                story.append(Paragraph(title_text, h2_style))
            elif stripped.startswith("- ") or stripped.startswith("* "):
                bullet_text = make_bold_runs(stripped[2:].strip())
                story.append(Paragraph(f"&bull; {bullet_text}", bullet_style))
            elif re.match(r"^\d+\.\s+", stripped):
                num_text = make_bold_runs(stripped)
                story.append(Paragraph(num_text, bullet_style))
            else:
                p_text = make_bold_runs(stripped)
                story.append(Paragraph(p_text, body_style))

        # Flush any unclosed code blocks
        if in_code_block and code_block_lines:
            callout_paragraphs = [
                Paragraph(
                    f"REMEDIATION COMMAND / CODE [{code_block_lang.upper()}]:",
                    code_header_style,
                )
            ]
            for c_line in code_block_lines:
                hl = highlight_code_line(c_line)
                callout_paragraphs.append(Paragraph(hl, code_line_style))
            callout_cell = [callout_paragraphs]
            callout_tbl = Table(callout_cell, colWidths=[printable_width])
            callout_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
                        ("LINEBEFORE", (0, 0), (0, -1), 3.0, colors.HexColor("#0284C7")),
                        ("TOPPADDING", (0, 0), (-1, -1), 8),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                        ("LEFTPADDING", (0, 0), (-1, -1), 10),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                    ]
                )
            )
            story.append(KeepTogether(callout_tbl))

        # ---------------------------------------------------------------------
        # 4. FORMAL DISCLAIMER FOOTNOTE
        # ---------------------------------------------------------------------
        story.append(Spacer(1, 16))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#CBD5E1"), spaceAfter=6))
        footer_style = ParagraphStyle(
            "PDFFooter",
            fontName="Helvetica-Oblique",
            fontSize=7.5,
            leading=10,
            textColor=colors.HexColor("#64748B"),
            alignment=TA_CENTER,
        )
        story.append(Paragraph(sanitize_text_for_pdf(Config.WORD_REPORT_FOOTER), footer_style))

        # Build PDF with two-pass NumberedCanvas
        doc.build(story, canvasmaker=NumberedCanvas)
        buffer.seek(0)
        logger.debug(f"PDF generation completed successfully for finding: {finding}")
        return buffer
    except Exception as e:
        logger.error(f"Error generating PDF for finding '{finding}': {e}")
        raise
