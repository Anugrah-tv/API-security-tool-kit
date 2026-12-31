"""Reporting module - JSON and text report output."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any


def build_report(target: str, endpoints: list[dict], auth_findings: list[dict],
                 rate_results: list[dict], checklist_summary: dict,
                 checklist_items: list[dict]) -> dict[str, Any]:
    return {
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "endpoints": endpoints,
        "auth_findings": auth_findings,
        "rate_limiting": rate_results,
        "checklist": {
            "summary": checklist_summary,
            "items": checklist_items,
        },
    }


def write_json(report: dict[str, Any], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)


def write_pdf(report: dict[str, Any], path: str) -> None:
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.units import inch
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CustomTitle", parent=styles["Title"], fontSize=18, spaceAfter=12,
        textColor=colors.HexColor("#1a237e"),
    )
    heading_style = ParagraphStyle(
        "CustomHeading", parent=styles["Heading2"], fontSize=13, spaceBefore=12,
        spaceAfter=6, textColor=colors.HexColor("#1a237e"),
    )
    body_style = styles["Normal"]

    doc = SimpleDocTemplate(path, pagesize=letter,
                            leftMargin=0.7 * inch, rightMargin=0.7 * inch,
                            topMargin=0.7 * inch, bottomMargin=0.7 * inch)
    elements = []

    elements.append(Paragraph("API Security Assessment Report", title_style))
    elements.append(Spacer(1, 6))
    elements.append(Paragraph(f"<b>Target:</b> {report.get('target', 'N/A')}", body_style))
    elements.append(Paragraph(f"<b>Generated:</b> {report.get('generated_at', 'N/A')}", body_style))
    elements.append(Spacer(1, 12))

    # Endpoints section
    elements.append(Paragraph("1. Discovered Endpoints", heading_style))
    endpoints = report.get("endpoints", [])
    if endpoints:
        data = [["Method", "URL", "Path", "Auth Required", "Category", "Source"]]
        for ep in endpoints:
            data.append([
                ep.get("method", "-"),
                ep.get("url", "-"),
                ep.get("path", "-"),
                "Yes" if ep.get("requires_auth") else "No",
                ep.get("category", "-"),
                ep.get("source", "-"),
            ])
        table = Table(data, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a237e")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f5f5")]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        elements.append(table)
    else:
        elements.append(Paragraph("No endpoints discovered.", body_style))
    elements.append(Spacer(1, 12))

    # Auth findings section
    elements.append(Paragraph("2. Authentication Security Findings", heading_style))
    findings = report.get("auth_findings", [])
    if findings:
        data = [["Test", "Endpoint", "Method", "Vulnerable", "Severity", "Detail"]]
        for f in findings:
            data.append([
                f.get("test", "-"),
                f.get("endpoint", "-"),
                f.get("method", "-"),
                "Yes" if f.get("vulnerable") else "No",
                f.get("severity", "-"),
                f.get("detail", "-"),
            ])
        table = Table(data, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a237e")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f5f5")]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        elements.append(table)
    else:
        elements.append(Paragraph("No authentication findings.", body_style))
    elements.append(Spacer(1, 12))

    # Rate limiting section
    elements.append(Paragraph("3. Rate Limiting Results", heading_style))
    rate_results = report.get("rate_limiting", [])
    if rate_results:
        data = [["Endpoint", "Method", "Requests Sent", "Rate Limited", "Detail"]]
        for r in rate_results:
            data.append([
                r.get("endpoint", "-"),
                r.get("method", "-"),
                str(r.get("requests_sent", 0)),
                "Yes" if r.get("rate_limited") else "No",
                r.get("detail", "-"),
            ])
        table = Table(data, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a237e")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f5f5")]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        elements.append(table)
    else:
        elements.append(Paragraph("No rate limiting results.", body_style))
    elements.append(Spacer(1, 12))

    # Checklist section
    elements.append(Paragraph("4. OWASP API Security Top 10 Checklist", heading_style))
    cl_summary = report.get("checklist", {}).get("summary", {})
    if cl_summary:
        data = [
            ["Metric", "Value"],
            ["Total Checks", str(cl_summary.get("total", 0))],
            ["Passed", str(cl_summary.get("passed", 0))],
            ["Failed", str(cl_summary.get("failed", 0))],
            ["N/A", str(cl_summary.get("na", 0))],
            ["Score", f"{cl_summary.get('score', 0)}%"],
        ]
        table = Table(data)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a237e")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f5f5")]),
        ]))
        elements.append(table)
        elements.append(Spacer(1, 8))

    cl_items = report.get("checklist", {}).get("items", [])
    if cl_items:
        data = [["Category", "Check", "Status", "Evidence", "Remediation"]]
        for item in cl_items:
            data.append([
                item.get("category", "-"),
                item.get("check", "-"),
                item.get("status", "-"),
                item.get("evidence", "-"),
                item.get("remediation", "-"),
            ])
        table = Table(data, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a237e")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f5f5")]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        elements.append(table)
    else:
        elements.append(Paragraph("No checklist items.", body_style))

    doc.build(elements)
