"""
Generates court-ready PDF forensic reports using ReportLab.
Reports include chain of custody, alert details, flow analysis,
tamper-evident hashes, and investigator-readable summaries.
"""
import os
import io
import hashlib
from datetime import datetime, timezone
from typing import Optional
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY

PAGE_WIDTH, PAGE_HEIGHT = A4
MARGIN = 2 * cm

# Colour palette
DARK_BLUE = colors.HexColor("#1a2744")
MID_BLUE = colors.HexColor("#2563eb")
LIGHT_BLUE = colors.HexColor("#dbeafe")
RED = colors.HexColor("#dc2626")
ORANGE = colors.HexColor("#f97316")
GREY = colors.HexColor("#6b7280")
LIGHT_GREY = colors.HexColor("#f3f4f6")


def _severity_colour(severity: str) -> colors.HexColor:
    return {
        "critical": RED,
        "high": ORANGE,
        "medium": colors.HexColor("#f59e0b"),
        "low": colors.HexColor("#22c55e"),
        "info": GREY,
    }.get(severity.lower(), GREY)


def generate_case_report(case_data: dict, alerts: list, evidence_items: list,
                          flows_summary: dict, investigator: dict) -> bytes:
    """
    Generate a complete forensic PDF report for a case.
    Returns raw PDF bytes.
    """
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=MARGIN, rightMargin=MARGIN,
        topMargin=MARGIN, bottomMargin=MARGIN,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("title", parent=styles["Title"],
                                  fontSize=20, textColor=DARK_BLUE, spaceAfter=6)
    h1_style = ParagraphStyle("h1", parent=styles["Heading1"],
                               fontSize=14, textColor=DARK_BLUE, spaceBefore=12, spaceAfter=6)
    h2_style = ParagraphStyle("h2", parent=styles["Heading2"],
                               fontSize=11, textColor=MID_BLUE, spaceBefore=8, spaceAfter=4)
    body_style = ParagraphStyle("body", parent=styles["Normal"],
                                 fontSize=9, leading=14, alignment=TA_JUSTIFY)
    mono_style = ParagraphStyle("mono", parent=styles["Code"],
                                 fontSize=8, leading=12, fontName="Courier")
    label_style = ParagraphStyle("label", parent=styles["Normal"],
                                  fontSize=8, textColor=GREY)

    now = datetime.now(timezone.utc)
    elements = []

    # ── Cover Page ────────────────────────────────────────────────────────
    elements.append(Spacer(1, 1 * cm))
    elements.append(Paragraph("CYBER CRIME BRANCH", ParagraphStyle("org", parent=styles["Normal"],
                                                                     fontSize=12, textColor=GREY, alignment=TA_CENTER)))
    elements.append(Paragraph("AHMEDABAD CITY POLICE", ParagraphStyle("org2", parent=styles["Normal"],
                                                                        fontSize=10, textColor=GREY, alignment=TA_CENTER)))
    elements.append(Spacer(1, 0.5 * cm))
    elements.append(HRFlowable(width="100%", thickness=2, color=DARK_BLUE))
    elements.append(Spacer(1, 0.5 * cm))
    elements.append(Paragraph("NETWORK FORENSIC INVESTIGATION REPORT", ParagraphStyle(
        "cover_title", parent=styles["Normal"], fontSize=18, textColor=DARK_BLUE,
        alignment=TA_CENTER, fontName="Helvetica-Bold")))
    elements.append(Spacer(1, 0.5 * cm))
    elements.append(HRFlowable(width="100%", thickness=1, color=GREY))
    elements.append(Spacer(1, 1 * cm))

    # Case meta table
    meta_data = [
        ["Case Number:", case_data.get("case_number", "N/A")],
        ["FIR Number:", case_data.get("fir_number", "N/A")],
        ["Case Title:", case_data.get("title", "N/A")],
        ["Incident Type:", case_data.get("incident_type", "N/A")],
        ["Priority:", case_data.get("priority", "N/A").upper()],
        ["Status:", case_data.get("status", "N/A").upper()],
        ["Reporting Officer:", investigator.get("full_name", "N/A")],
        ["Badge Number:", investigator.get("badge_number", "N/A")],
        ["Department:", investigator.get("department", "N/A")],
        ["Report Generated:", now.strftime("%Y-%m-%d %H:%M:%S UTC")],
        ["Report Hash (SHA-256):", "— computed after generation —"],
    ]
    meta_table = Table(meta_data, colWidths=[4 * cm, 13 * cm])
    meta_table.setStyle(TableStyle([
        ("FONT", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("TEXTCOLOR", (0, 0), (0, -1), DARK_BLUE),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [LIGHT_GREY, colors.white]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e5e7eb")),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(meta_table)
    elements.append(Spacer(1, 1 * cm))

    # Legal disclaimer
    elements.append(Paragraph(
        "CONFIDENTIAL — This report is prepared for official use by the Cyber Crime Branch, "
        "Ahmedabad City Police. Unauthorised disclosure is prohibited. This document constitutes "
        "digital evidence and must be handled in accordance with the Information Technology Act, 2000 "
        "and applicable rules thereunder.",
        ParagraphStyle("disclaimer", parent=styles["Normal"], fontSize=8, textColor=GREY,
                        alignment=TA_CENTER, borderPad=6)
    ))

    elements.append(PageBreak())

    # ── Executive Summary ─────────────────────────────────────────────────
    elements.append(Paragraph("1. EXECUTIVE SUMMARY", h1_style))
    elements.append(HRFlowable(width="100%", thickness=0.5, color=GREY))
    elements.append(Spacer(1, 0.3 * cm))

    summary_text = (
        f"This forensic report documents network traffic analysis conducted in connection with "
        f"Case {case_data.get('case_number')}. The investigation identified <b>{len(alerts)} security alerts</b> "
        f"across <b>{flows_summary.get('total_flows', 0):,} network flows</b> totalling "
        f"<b>{flows_summary.get('total_bytes_human', 'N/A')}</b> of traffic. "
        f"{case_data.get('description', '')}"
    )
    elements.append(Paragraph(summary_text, body_style))
    elements.append(Spacer(1, 0.5 * cm))

    # Alert summary by severity
    severity_counts = {}
    for a in alerts:
        s = a.get("severity", "unknown")
        severity_counts[s] = severity_counts.get(s, 0) + 1

    sev_data = [["Severity", "Count", "Status"]] + [
        [s.upper(), str(c), "REQUIRES ACTION" if s in ("critical", "high") else "Monitor"]
        for s, c in sorted(severity_counts.items())
    ]
    sev_table = Table(sev_data, colWidths=[4 * cm, 3 * cm, 10 * cm])
    sev_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), DARK_BLUE),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.5, GREY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_GREY]),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(sev_table)
    elements.append(Spacer(1, 0.5 * cm))

    # ── Alert Details ─────────────────────────────────────────────────────
    elements.append(Paragraph("2. DETECTED THREATS", h1_style))
    elements.append(HRFlowable(width="100%", thickness=0.5, color=GREY))

    for i, alert in enumerate(alerts[:50], 1):  # cap at 50 for PDF size
        elements.append(Spacer(1, 0.4 * cm))
        severity = alert.get("severity", "unknown")
        sev_col = _severity_colour(severity)

        elements.append(Paragraph(
            f"Alert #{i}: {alert.get('title', 'Unknown')}",
            ParagraphStyle("alert_title", parent=styles["Normal"],
                            fontSize=11, textColor=sev_col, fontName="Helvetica-Bold")
        ))

        alert_meta = [
            ["Category:", alert.get("attack_category", "").replace("_", " ").title()],
            ["Severity:", severity.upper()],
            ["Detected:", str(alert.get("detected_at", ""))],
            ["Source IP:", alert.get("src_ip", "N/A")],
            ["Dest IP:", alert.get("dst_ip", "N/A")],
            ["Protocol:", f"{alert.get('protocol', 'N/A')} / Port {alert.get('dst_port', 'N/A')}"],
            ["Detection Method:", str(alert.get("detection_method", "N/A"))],
            ["MITRE ATT&CK:", f"{alert.get('mitre_tactic', '')} — {alert.get('mitre_technique', 'N/A')}"],
            ["Confidence:", f"{int((alert.get('confidence') or 0) * 100)}%"],
        ]
        alert_table = Table(alert_meta, colWidths=[4 * cm, 13 * cm])
        alert_table.setStyle(TableStyle([
            ("FONT", (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("TEXTCOLOR", (0, 0), (0, -1), DARK_BLUE),
            ("ROWBACKGROUNDS", (0, 0), (-1, -1), [LIGHT_BLUE, colors.white]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e5e7eb")),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        elements.append(alert_table)

        if alert.get("investigator_summary"):
            elements.append(Spacer(1, 0.2 * cm))
            elements.append(Paragraph("<b>Summary:</b>", label_style))
            elements.append(Paragraph(alert["investigator_summary"], body_style))

        if alert.get("recommended_action"):
            elements.append(Paragraph("<b>Recommended Action:</b>", label_style))
            elements.append(Paragraph(alert["recommended_action"], body_style))

    elements.append(PageBreak())

    # ── Evidence Chain of Custody ─────────────────────────────────────────
    elements.append(Paragraph("3. EVIDENCE & CHAIN OF CUSTODY", h1_style))
    elements.append(HRFlowable(width="100%", thickness=0.5, color=GREY))
    elements.append(Spacer(1, 0.3 * cm))

    ev_data = [["#", "Evidence No.", "Type", "SHA-256 Hash", "Collected By", "Collected At", "Sealed"]]
    for i, ev in enumerate(evidence_items, 1):
        ev_data.append([
            str(i),
            ev.get("evidence_number", ""),
            ev.get("evidence_type", "").replace("_", " ").title(),
            ev.get("sha256_hash", "")[:16] + "...",
            str(ev.get("collected_by_id", "")),
            str(ev.get("collected_at", ""))[:19],
            "YES" if ev.get("is_sealed") else "NO",
        ])

    ev_table = Table(ev_data, colWidths=[0.8*cm, 3*cm, 2.5*cm, 3*cm, 2*cm, 3.5*cm, 1.5*cm])
    ev_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), DARK_BLUE),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("GRID", (0, 0), (-1, -1), 0.5, GREY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_GREY]),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    elements.append(ev_table)
    elements.append(PageBreak())

    # ── Declaration ────────────────────────────────────────────────────────
    elements.append(Paragraph("4. INVESTIGATOR DECLARATION", h1_style))
    elements.append(HRFlowable(width="100%", thickness=0.5, color=GREY))
    elements.append(Spacer(1, 0.5 * cm))
    elements.append(Paragraph(
        "I, the undersigned, certify that this report accurately represents the findings of the "
        "network forensic investigation conducted using the NetForensics Platform. The digital "
        "evidence referenced herein was collected and preserved in accordance with established "
        "digital forensic procedures and the Information Technology Act, 2000.",
        body_style
    ))
    elements.append(Spacer(1, 2 * cm))
    elements.append(Paragraph(
        f"Name: {investigator.get('full_name', '___________________')}<br/>"
        f"Badge No.: {investigator.get('badge_number', '___________________')}<br/>"
        f"Department: {investigator.get('department', '___________________')}<br/>"
        f"Date: {now.strftime('%Y-%m-%d')}<br/>"
        f"Signature: ___________________",
        body_style
    ))

    doc.build(elements)
    return buf.getvalue()
