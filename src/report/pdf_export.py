import io
from datetime import datetime
from typing import List, Dict, Any

from reportlab.lib.pagesizes  import letter
from reportlab.lib.styles     import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units      import inch
from reportlab.lib             import colors
from reportlab.platypus       import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak
)


# SECTION 1 — COLORS AND STYLES

COLOR_DARK_BLUE  = colors.HexColor("#1A3C5E")
COLOR_MID_BLUE   = colors.HexColor("#2E6DA4")
COLOR_LIGHT_BLUE = colors.HexColor("#EEF4FB")
COLOR_WHITE      = colors.white
COLOR_GREY       = colors.HexColor("#666666")
COLOR_LIGHT_GREY = colors.HexColor("#F5F5F5")

# Severity colors
SEVERITY_COLORS = {
    "CRITICAL": colors.HexColor("#D32F2F"),   # red
    "HIGH":     colors.HexColor("#F57C00"),   # orange
    "MEDIUM":   colors.HexColor("#F9A825"),   # yellow
    "LOW":      colors.HexColor("#388E3C"),   # green
}

SEVERITY_BG = {
    "CRITICAL": colors.HexColor("#FFEBEE"),
    "HIGH":     colors.HexColor("#FFF3E0"),
    "MEDIUM":   colors.HexColor("#FFFDE7"),
    "LOW":      colors.HexColor("#E8F5E9"),
}


def _build_styles():
    """
    Create all paragraph styles used in the report.

    ReportLab Paragraph styles control:
    - Font family and size
    - Color
    - Spacing before/after
    - Alignment
    """
    base = getSampleStyleSheet()

    styles = {}

    # Report title (large, dark blue)
    styles["title"] = ParagraphStyle(
        "ReportTitle",
        parent    = base["Title"],
        fontSize  = 26,
        textColor = COLOR_DARK_BLUE,
        spaceAfter = 6,
        fontName  = "Helvetica-Bold",
    )

    # Section heading (medium, blue)
    styles["heading"] = ParagraphStyle(
        "SectionHeading",
        parent    = base["Heading1"],
        fontSize  = 14,
        textColor = COLOR_DARK_BLUE,
        spaceBefore = 16,
        spaceAfter  = 6,
        fontName    = "Helvetica-Bold",
    )

    # Sub-heading
    styles["subheading"] = ParagraphStyle(
        "SubHeading",
        parent    = base["Heading2"],
        fontSize  = 11,
        textColor = COLOR_MID_BLUE,
        spaceBefore = 10,
        spaceAfter  = 4,
        fontName    = "Helvetica-Bold",
    )

    # Normal body text
    styles["body"] = ParagraphStyle(
        "BodyText",
        parent    = base["Normal"],
        fontSize  = 9,
        textColor = colors.black,
        spaceAfter = 4,
        leading   = 13,    # line height
    )

    # Small grey caption text
    styles["caption"] = ParagraphStyle(
        "Caption",
        parent    = base["Normal"],
        fontSize  = 8,
        textColor = COLOR_GREY,
        spaceAfter = 3,
        fontName  = "Helvetica-Oblique",
    )

    # Severity badge text (white, bold)
    styles["badge"] = ParagraphStyle(
        "Badge",
        parent   = base["Normal"],
        fontSize = 9,
        textColor = COLOR_WHITE,
        fontName  = "Helvetica-Bold",
        alignment = 1,   # center
    )

    return styles


# =============================================================
# SECTION 2 — REUSABLE TABLE BUILDER
# =============================================================

def _make_table(headers: List[str],
                rows:    List[List[str]],
                col_widths: List[float]) -> Table:
    """
    Build a styled ReportLab Table.

    Args:
        headers    : column header strings
        rows       : list of row data (list of strings per row)
        col_widths : width of each column in inches

    Returns:
        Styled Table flowable

    How ReportLab Tables work:
        Table([header_row, row1, row2, ...], colWidths=[...])
        TableStyle defines colors, borders, padding, alignment.
        ('BACKGROUND', (col,row), (col,row), color)
        (0,0) = first column, first row
        (-1,-1) = last column, last row
    """
    data       = [headers] + rows
    col_widths = [w * inch for w in col_widths]

    table = Table(data, colWidths=col_widths, repeatRows=1)

    style = TableStyle([
        # Header row styling
        ("BACKGROUND",  (0, 0), (-1, 0),  COLOR_DARK_BLUE),
        ("TEXTCOLOR",   (0, 0), (-1, 0),  COLOR_WHITE),
        ("FONTNAME",    (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",    (0, 0), (-1, 0),  9),
        ("ALIGN",       (0, 0), (-1, 0),  "CENTER"),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 8),
        ("TOPPADDING",    (0, 0), (-1, 0), 8),

        # Alternating row colors
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [COLOR_WHITE, COLOR_LIGHT_BLUE]),

        # Cell padding
        ("TOPPADDING",    (0, 1), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 5),
        ("LEFTPADDING",   (0, 0), (-1, -1), 6),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 6),

        # Borders
        ("GRID",     (0, 0), (-1, -1), 0.5, colors.HexColor("#CCCCCC")),
        ("BOX",      (0, 0), (-1, -1), 1.0, COLOR_MID_BLUE),
        ("LINEBELOW",(0, 0), (-1, 0),  1.5, COLOR_DARK_BLUE),

        # Font for data rows
        ("FONTNAME",  (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE",  (0, 1), (-1, -1), 8),
        ("VALIGN",    (0, 0), (-1, -1), "MIDDLE"),
    ])

    table.setStyle(style)
    return table


# =============================================================
# SECTION 3 — REPORT SECTIONS (builder functions)
# Each function builds one section of the report.
# =============================================================

def _section_header(styles: dict,
                    log_file: str,
                    total_entries: int) -> List:
    """
    Build the report title and metadata section.
    Returns a list of flowable elements.
    """
    elements = []

    # Decorative top bar (drawn as a colored paragraph)
    elements.append(HRFlowable(
        width="100%", thickness=4,
        color=COLOR_DARK_BLUE, spaceAfter=10
    ))

    elements.append(Paragraph("LOG ANOMALY DETECTOR", styles["title"]))
    elements.append(Paragraph(
        "Cybersecurity Log Analysis Report", styles["subheading"]
    ))

    elements.append(HRFlowable(
        width="100%", thickness=1,
        color=COLOR_MID_BLUE, spaceBefore=6, spaceAfter=10
    ))

    # Report metadata table
    generated = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    meta_data = [
        ["Generated",   generated],
        ["Log File",    log_file or "N/A"],
        ["Total Entries", str(total_entries)],
        ["Tool Version", "1.0.0"],
    ]
    meta_table = Table(meta_data, colWidths=[1.5*inch, 5.5*inch])
    meta_table.setStyle(TableStyle([
        ("FONTNAME",  (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE",  (0, 0), (-1,-1), 9),
        ("TEXTCOLOR", (0, 0), (0, -1), COLOR_MID_BLUE),
        ("BOTTOMPADDING", (0,0), (-1,-1), 3),
        ("TOPPADDING",    (0,0), (-1,-1), 3),
    ]))
    elements.append(meta_table)
    elements.append(Spacer(1, 12))

    return elements


def _section_summary(styles: dict,
                     summary: Dict[str, Any]) -> List:
    """
    Build the Executive Summary section showing threat counts.
    """
    elements = []
    elements.append(Paragraph("Executive Summary", styles["heading"]))
    elements.append(HRFlowable(
        width="100%", thickness=1,
        color=COLOR_MID_BLUE, spaceAfter=8
    ))

    total = summary.get("total_ips", 0)
    elements.append(Paragraph(
        f"Analysis identified <b>{total} unique source IPs</b> in the log file. "
        f"The following threat distribution was found:",
        styles["body"]
    ))
    elements.append(Spacer(1, 6))

    # Severity count boxes in a row
    sev_data = [[
        f"CRITICAL\n{summary.get('critical_count', 0)}",
        f"HIGH\n{summary.get('high_count', 0)}",
        f"MEDIUM\n{summary.get('medium_count', 0)}",
        f"LOW\n{summary.get('low_count', 0)}",
    ]]
    sev_table = Table(sev_data, colWidths=[1.6*inch] * 4)
    sev_table.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (0,0), SEVERITY_COLORS["CRITICAL"]),
        ("BACKGROUND",    (1,0), (1,0), SEVERITY_COLORS["HIGH"]),
        ("BACKGROUND",    (2,0), (2,0), SEVERITY_COLORS["MEDIUM"]),
        ("BACKGROUND",    (3,0), (3,0), SEVERITY_COLORS["LOW"]),
        ("TEXTCOLOR",     (0,0), (-1,-1), COLOR_WHITE),
        ("FONTNAME",      (0,0), (-1,-1), "Helvetica-Bold"),
        ("FONTSIZE",      (0,0), (-1,-1), 14),
        ("ALIGN",         (0,0), (-1,-1), "CENTER"),
        ("VALIGN",        (0,0), (-1,-1), "MIDDLE"),
        ("TOPPADDING",    (0,0), (-1,-1), 12),
        ("BOTTOMPADDING", (0,0), (-1,-1), 12),
        ("BOX",           (0,0), (-1,-1), 1, COLOR_WHITE),
        ("INNERGRID",     (0,0), (-1,-1), 1, COLOR_WHITE),
    ]))
    elements.append(sev_table)
    elements.append(Spacer(1, 10))

    # Rules fired summary
    rules_fired = summary.get("rules_fired", {})
    if rules_fired:
        elements.append(Paragraph("Rules Triggered:", styles["subheading"]))
        rules_rows = [
            [rule.replace("_", " ").title(), str(count)]
            for rule, count in sorted(
                rules_fired.items(), key=lambda x: x[1], reverse=True
            )
        ]
        elements.append(_make_table(
            ["Rule Name", "Times Fired"],
            rules_rows,
            [4.5, 1.5]
        ))
        elements.append(Spacer(1, 8))

    return elements


def _section_top_threats(styles: dict,
                          scored_results: List[Dict[str, Any]]) -> List:
    """
    Build the Top Threats section with detailed IP analysis.
    """
    elements = []
    elements.append(Paragraph("Threat Analysis", styles["heading"]))
    elements.append(HRFlowable(
        width="100%", thickness=1,
        color=COLOR_MID_BLUE, spaceAfter=8
    ))

    # Filter out LOW severity for main table
    threats = [r for r in scored_results if r.get("severity") != "LOW"]
    all_ips = scored_results   # include all for the full table

    # Summary threat table
    if threats:
        elements.append(Paragraph(
            f"The following {len(threats)} IP(s) were identified as threats:",
            styles["body"]
        ))
        elements.append(Spacer(1, 6))

        rows = []
        for r in threats[:20]:   # top 20
            sev  = r.get("severity", "LOW")
            rows.append([
                r.get("ip", "-"),
                sev,
                str(r.get("total_score", 0)),
                r.get("if_severity", "-"),
                r.get("lof_severity", "-"),
                str(r.get("rule_count", 0)),
            ])

        elements.append(_make_table(
            ["IP Address", "Severity", "Score", "IF Result", "LOF Result", "Rules"],
            rows,
            [1.8, 0.8, 0.6, 0.9, 0.9, 0.7]
        ))
        elements.append(Spacer(1, 10))

    # Detailed breakdown for each threat IP
    for r in scored_results[:10]:   # detail for top 10
        sev = r.get("severity", "LOW")
        if sev == "LOW":
            continue

        elements.append(Paragraph(
            f"{r.get('emoji', '')} IP: {r.get('ip')} — {sev}",
            styles["subheading"]
        ))

        # Info row
        info_data = [
            ["Risk Score",    str(r.get("total_score", 0))],
            ["IF Anomaly",    f"{r.get('if_severity')} (score: {r.get('if_score')})"],
            ["LOF Anomaly",   f"{r.get('lof_severity')} (score: {r.get('lof_score')})"],
            ["Rules Fired",   ", ".join(r.get("rule_hits", [])) or "None"],
            ["Description",   r.get("description", "-")],
            ["Recommendation",r.get("recommendation", "-")],
        ]
        info_table = Table(info_data, colWidths=[1.5*inch, 5.0*inch])
        info_table.setStyle(TableStyle([
            ("FONTNAME",      (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTSIZE",      (0, 0), (-1,-1), 8),
            ("TEXTCOLOR",     (0, 0), (0, -1), COLOR_MID_BLUE),
            ("BACKGROUND",    (0, 0), (-1,-1), SEVERITY_BG.get(sev, COLOR_LIGHT_GREY)),
            ("TOPPADDING",    (0, 0), (-1,-1), 4),
            ("BOTTOMPADDING", (0, 0), (-1,-1), 4),
            ("LEFTPADDING",   (0, 0), (-1,-1), 6),
            ("BOX",           (0, 0), (-1,-1), 0.5, COLOR_MID_BLUE),
            ("LINEBELOW",     (0, 0), (-1,-2), 0.3, colors.HexColor("#DDDDDD")),
        ]))
        elements.append(info_table)

        # Rule alerts detail
        rule_alerts = r.get("rule_alerts", [])
        if rule_alerts:
            alert_rows = [
                [
                    a.get("rule", "-").replace("_", " ").title(),
                    a.get("severity", "-"),
                    a.get("description", "-")[:70],
                ]
                for a in rule_alerts
            ]
            elements.append(_make_table(
                ["Rule", "Severity", "Description"],
                alert_rows,
                [1.5, 0.8, 4.2]
            ))

        elements.append(Spacer(1, 10))

    return elements


def _section_all_ips(styles: dict,
                     scored_results: List[Dict[str, Any]]) -> List:
    """
    Build the complete IP list table (all IPs, all severities).
    """
    elements = []
    elements.append(PageBreak())
    elements.append(Paragraph("Complete IP Analysis", styles["heading"]))
    elements.append(HRFlowable(
        width="100%", thickness=1,
        color=COLOR_MID_BLUE, spaceAfter=8
    ))

    rows = [
        [
            r.get("ip", "-"),
            r.get("severity", "LOW"),
            str(r.get("total_score", 0)),
            str(r.get("rule_count", 0)),
            r.get("recommendation", "-")[:55],
        ]
        for r in scored_results
    ]

    elements.append(_make_table(
        ["IP Address", "Severity", "Score", "Rules", "Recommendation"],
        rows,
        [1.4, 0.8, 0.6, 0.5, 3.2]
    ))

    return elements


# =============================================================
# SECTION 4 — MAIN EXPORT FUNCTION
# =============================================================

def generate_pdf(scored_results: List[Dict[str, Any]],
                 summary:        Dict[str, Any],
                 log_file:       str = "",
                 total_entries:  int = 0) -> bytes:
    """
    Generate the complete PDF report as bytes.

    Returns bytes so it works both for:
    - Writing to a file: open("report.pdf","wb").write(pdf_bytes)
    - Streamlit download: st.download_button(data=pdf_bytes)

    Args:
        scored_results : list of risk-scored IP dicts from risk_scorer.py
        summary        : summary stats dict from risk_scorer.compute_summary()
        log_file       : name of the analyzed log file
        total_entries  : total number of log lines processed

    Returns:
        PDF file contents as bytes
    """

    # Use BytesIO as an in-memory file — no disk I/O needed
    # This is perfect for Streamlit which serves files in memory
    buffer = io.BytesIO()

    # Create the document template
    # SimpleDocTemplate handles page layout, margins, page breaks
    doc = SimpleDocTemplate(
        buffer,
        pagesize    = letter,
        rightMargin = 0.75 * inch,
        leftMargin  = 0.75 * inch,
        topMargin   = 0.75 * inch,
        bottomMargin = 0.75 * inch,
    )

    # Build styles
    styles = _build_styles()

    # Collect all flowable elements
    # Platypus renders them top-to-bottom, breaking pages as needed
    elements = []

    # 1. Title / header section
    elements.extend(_section_header(styles, log_file, total_entries))

    # 2. Executive summary
    elements.extend(_section_summary(styles, summary))

    # 3. Threat analysis
    elements.extend(_section_top_threats(styles, scored_results))

    # 4. Complete IP list
    if scored_results:
        elements.extend(_section_all_ips(styles, scored_results))

    # 5. Footer note
    elements.append(Spacer(1, 20))
    elements.append(HRFlowable(
        width="100%", thickness=1,
        color=COLOR_MID_BLUE, spaceAfter=6
    ))
    elements.append(Paragraph(
        "Generated by Log Anomaly Detector — Cybersecurity Project 2026. "
        "This report is for informational purposes. Always verify findings manually.",
        styles["caption"]
    ))

    # Build the PDF — this writes all elements into the buffer
    doc.build(elements)

    # Get the bytes from the buffer
    pdf_bytes = buffer.getvalue()
    buffer.close()

    return pdf_bytes


def save_pdf(scored_results: List[Dict[str, Any]],
             summary:        Dict[str, Any],
             output_path:    str,
             log_file:       str = "",
             total_entries:  int = 0) -> str:
    """
    Generate and save PDF to a file path.

    Args:
        output_path : where to save the PDF (e.g., "report.pdf")

    Returns:
        The output path (for confirmation)
    """
    pdf_bytes = generate_pdf(scored_results, summary, log_file, total_entries)
    with open(output_path, "wb") as f:
        f.write(pdf_bytes)
    return output_path


# =============================================================
# SECTION 5 — QUICK TEST
# =============================================================

if __name__ == "__main__":
    from src.scorer.risk_scorer import compute_summary

    # Sample scored results
    scored_results = [
        {
            "ip": "45.33.32.156", "total_score": 115,
            "severity": "CRITICAL", "emoji": "🔴",
            "if_severity": "HIGH",   "if_score": -0.45,
            "lof_severity": "CRITICAL", "lof_score": 3.5,
            "rule_hits": ["brute_force", "root_login_attempt"],
            "rule_count": 2,
            "rule_alerts": [
                {"rule": "brute_force", "severity": "CRITICAL",
                 "description": "20 failed logins in 60 seconds targeting root"},
                {"rule": "root_login_attempt", "severity": "HIGH",
                 "description": "SSH login attempt as root"},
            ],
            "contributing": ["LOF(CRITICAL)+25pts", "brute_force(CRITICAL)+40pts"],
            "description": "Brute force + root login + ML anomaly",
            "recommendation": "Block IP immediately.",
        },
        {
            "ip": "192.168.1.5", "total_score": 0,
            "severity": "LOW", "emoji": "🟢",
            "if_severity": "LOW", "if_score": -0.05,
            "lof_severity": "LOW", "lof_score": 1.1,
            "rule_hits": [], "rule_count": 0, "rule_alerts": [],
            "contributing": [],
            "description": "No significant threats detected",
            "recommendation": "No action required.",
        },
    ]

    summary = compute_summary(scored_results)
    path    = save_pdf(scored_results, summary,
                       "test_report.pdf",
                       "access.log", 1500)
    print(f"PDF saved to: {path}")
    print(f"File size: {len(open(path,'rb').read())} bytes")
