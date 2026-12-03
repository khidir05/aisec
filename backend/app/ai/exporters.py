"""Document exporters: writes Markdown, PDF (ReportLab), and DOCX (python-docx)."""

from __future__ import annotations

import re
from pathlib import Path

from docx import Document
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

EXPORTS_DIR = Path("exports")


def _escape_xml(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def export_markdown_file(doc_id: str, content_md: str) -> Path:
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = EXPORTS_DIR / f"{doc_id}.md"
    out_path.write_text(content_md, encoding="utf-8")
    return out_path


def export_pdf_file(doc_id: str, content_md: str) -> Path:
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = EXPORTS_DIR / f"{doc_id}.pdf"

    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
    )
    styles = getSampleStyleSheet()
    code_style = ParagraphStyle("CodeLine", parent=styles["Normal"], fontName="Courier", fontSize=8.5, leading=11)
    story = []

    for raw_line in content_md.splitlines():
        line = raw_line.strip()
        if not line:
            story.append(Spacer(1, 4))
            continue
        if line.startswith("# "):
            story.append(Paragraph(_escape_xml(line[2:]), styles["Title"]))
            story.append(Spacer(1, 6))
        elif line.startswith("## "):
            story.append(Spacer(1, 6))
            story.append(Paragraph(_escape_xml(line[3:]), styles["Heading2"]))
        elif line.startswith("### "):
            story.append(Paragraph(_escape_xml(line[4:]), styles["Heading3"]))
        elif line.startswith("```") or line.startswith("|"):
            story.append(Paragraph(_escape_xml(line), code_style))
        else:
            cleaned = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", _escape_xml(line))
            story.append(Paragraph(cleaned, styles["Normal"]))

    doc.build(story)
    return out_path


def export_docx_file(doc_id: str, content_md: str) -> Path:
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = EXPORTS_DIR / f"{doc_id}.docx"

    document = Document()
    for raw_line in content_md.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("# "):
            document.add_heading(line[2:], level=0)
        elif line.startswith("## "):
            document.add_heading(line[3:], level=1)
        elif line.startswith("### "):
            document.add_heading(line[4:], level=2)
        elif line.startswith("- "):
            document.add_paragraph(line[2:], style="List Bullet")
        else:
            document.add_paragraph(line)

    document.save(str(out_path))
    return out_path
