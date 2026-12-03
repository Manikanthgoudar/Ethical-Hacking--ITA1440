"""
Report Export Module
--------------------
Generates PDF (ReportLab) and structured JSON reports for completed scans.
"""
from datetime import datetime, timezone
from io import BytesIO
from typing import Optional

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak,
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT

SEVERITY_COLORS = {
    "critical": colors.HexColor("#EF4444"),
    "high":     colors.HexColor("#F97316"),
    "medium":   colors.HexColor("#EAB308"),
    "low":      colors.HexColor("#3B82F6"),
}


def _safe_str(value, default="—") -> str:
    if value is None:
        return default
    return str(value)


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(colors.HexColor("#64748B"))
    canvas.drawString(
        2 * cm, 1 * cm,
        "DNSGuard – DNS Security Auditor"
    )
    canvas.drawRightString(19 * cm, 1 * cm, f"Page {doc.page}")
    canvas.restoreState()


def generate_pdf(scan: dict) -> bytes:
    """Generate a PDF report for a completed scan."""
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=2 * cm, rightMargin=2 * cm, topMargin=2 * cm, bottomMargin=2 * cm,
        title=f"DNSGuard Audit Report – {scan.get('domain')}",
        author="DNSGuard",
    )

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("H1", parent=styles["Title"], fontSize=24)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], textColor=colors.HexColor("#22D3EE"))
    h3 = ParagraphStyle("H3", parent=styles["Heading3"], fontSize=11)
    body = ParagraphStyle("Body", parent=styles["BodyText"], fontSize=9)
    mono = ParagraphStyle("Mono", parent=body, fontName="Courier", fontSize=7.5)
    center = ParagraphStyle("Center", parent=body, alignment=TA_CENTER)
    grade_style = ParagraphStyle(
        "Grade", parent=h1, textColor=colors.HexColor("#22D3EE"), fontSize=60, alignment=TA_CENTER, spaceAfter=30
    )

    story = []

    # ---------------- Cover ----------------
    story.append(Spacer(1, 3 * cm))
    story.append(Paragraph("DNS Security Audit Report", h1))
    if scan.get("is_demo"):
        story.append(Spacer(1, 0.3 * cm))
        story.append(Paragraph(
            "DEMO MODE — fixture data, no live DNS queries were performed.",
            ParagraphStyle("Demo", parent=center, textColor=colors.HexColor("#EAB308"))
        ))
    story.append(Spacer(1, 0.5 * cm))
    story.append(Paragraph(f"<b>Domain:</b> {scan.get('domain')}", center))
    story.append(Paragraph(
        f"<b>Scan ID:</b> {scan.get('id')[:8]}…", center
    ))
    story.append(Paragraph(
        f"<b>Generated:</b> {datetime.now(timezone.utc).isoformat()}", center
    ))
    story.append(Spacer(1, 2 * cm))
    story.append(Paragraph(f"{scan.get('grade', 'N/A')}", grade_style))
    story.append(Paragraph(f"Security Score: {scan.get('score', 0)} / 100", center))
    story.append(PageBreak())

    # ---------------- Executive Summary ----------------
    story.append(Paragraph("Executive Summary", h2))
    findings = scan.get("findings", [])
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    story.append(Paragraph(
        f"This audit tested <b>{scan.get('domain')}</b> for zone-transfer exposure (AXFR), "
        f"DNSSEC deployment and nameserver configuration. "
        f"The overall security score is <b>{scan.get('score', 0)}/100</b> (grade {scan.get('grade')}). "
        f"{len(findings)} findings were recorded: "
        f"{counts['critical']} critical, {counts['high']} high, "
        f"{counts['medium']} medium, {counts['low']} low.", body
    ))
    story.append(Spacer(1, 0.5 * cm))

    # Severity table
    sev_table = Table(
        [[k.capitalize(), str(v)] for k, v in counts.items()] + [["<b>Score</b>", f"<b>{scan.get('score')}/100 ({scan.get('grade')})</b>"]],
        colWidths=[6 * cm, 6 * cm],
    )
    sev_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("PADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(sev_table)
    story.append(Spacer(1, 1 * cm))

    # ---------------- Methodology ----------------
    story.append(Paragraph("Methodology", h2))
    story.append(Paragraph(
        "1. <b>NS Discovery</b> – Resolve NS records and their A/AAAA addresses.<br/>"
        "2. <b>Zone Transfer Test</b> – AXFR over TCP to every nameserver IP.<br/>"
        "3. <b>DNSSEC Validation</b> – DNSKEY, DS and RRSIG checks against the resolver.<br/>"
        "4. <b>Risk Scoring</b> – Weighted deductions from 100 per finding.<br/>"
        "5. <b>Report</b> – Findings with remediation guidance and RFC references.<br/>"
        "Tooling: dnspython; scanner by DNSGuard.", body
    ))
    story.append(Spacer(1, 1 * cm))

    # ---------------- Nameservers table ----------------
    ns_records = scan.get("ns_records") or []
    if ns_records:
        story.append(Paragraph("Nameservers", h2))
        ns_data = [["Nameserver", "IPv4", "IPv6", "RTT (ms)", "Status"]]
        for ns in ns_records:
            soa = ns.get("soa_status_label")
            if ns.get("responsive") or ns.get("reachable"):
                status_txt = f"Responsive — {soa or 'answered DNS query'}"
            elif ns.get("dns_resolved") is False:
                status_txt = "IP unresolved"
            else:
                status_txt = f"No DNS response — {soa or ns.get('error') or 'unresponsive'}"
            ns_data.append([
                ns.get("hostname", ""),
                ", ".join(ns.get("ipv4", [])) or "—",
                ", ".join(ns.get("ipv6", [])) or "—",
                str(ns.get("response_time_ms", "—")),
                status_txt,
            ])
        ns_table = Table(ns_data, colWidths=[4*cm, 3.5*cm, 3.5*cm, 2*cm, 2.5*cm])
        ns_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1220")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(ns_table)
        story.append(Spacer(1, 1 * cm))

    # ---------------- Zone Transfer ----------------
    axfr = scan.get("axfr_results") or []
    if axfr:
        story.append(Paragraph("Zone Transfer (AXFR) Test", h2))
        ax_data = [["Nameserver", "IP", "Result", "Records"]]
        for a in axfr:
            if a.get("vulnerable") or a.get("status") in ("vulnerable", "success"):
                status_label = "VULNERABLE (full transfer)"
            elif a.get("status") == "refused":
                status_label = "Refused (secure)"
            else:
                status_label = a.get("status", "—").replace("_", " ").capitalize()
            ax_data.append([
                a.get("nameserver", ""),
                a.get("ip", ""),
                status_label,
                str(a.get("record_count", "—")),
            ])
        ax_table = Table(ax_data, colWidths=[5*cm, 3.5*cm, 4*cm, 2.5*cm])
        ax_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1220")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(ax_table)
        story.append(Spacer(1, 1 * cm))

    # ---------------- DNSSEC ----------------
    dnssec = scan.get("dnssec_results") or {}
    if dnssec:
        story.append(Paragraph("DNSSEC Validation", h2))
        dnssec_rows = [
            ["Check", "Result"],
            ["Validation Status", _safe_str(dnssec.get("validation_status"), "indeterminate").upper()
                + (f" — {dnssec.get('validation_status_label')}" if dnssec.get("validation_status_label") else "")],
            ["DNSSEC Enabled", "Yes" if dnssec.get("enabled") else "No"],
            ["DNSKEY Present", "Yes" if dnssec.get("dnskey_present") else "No"],
            ["DS at Parent", {
                "present": "Present", "missing": "Missing (unsigned delegation)",
                "error": "Lookup error", "unknown": "Unknown",
            }.get(dnssec.get("ds_status"), "No")],
            ["DS Matches DNSKEY", "—" if dnssec.get("ds_matched_dnskey") is None
                else ("Yes" if dnssec.get("ds_matched_dnskey") else "No")],
            ["RRSIG Present", "Yes" if dnssec.get("rrsig_present") else "No / not returned"],
            ["Expired RRSIGs", str(len(dnssec.get("rrsig_expired", [])))],
            ["NSEC/NSEC3", dnssec.get("nsec_type") or "None detected"],
            ["Algorithm Issues", str(len(dnssec.get("algorithm_issues", [])))],
        ]
        d_table = Table(dnssec_rows, colWidths=[6*cm, 10*cm])
        d_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1220")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(d_table)
        story.append(Spacer(1, 1 * cm))

    # ---------------- Findings ----------------
    if findings:
        story.append(Paragraph("Detailed Findings & Remediation", h2))
        for i, f in enumerate(findings, start=1):
            color = SEVERITY_COLORS.get(f["severity"], colors.black)
            story.append(Paragraph(
                f"{i}. [{f['severity'].upper()}] {f['title']}", h3
            ))
            story.append(Paragraph(f"<b>Affected:</b> {f['affected']}", body))
            story.append(Paragraph(f"<b>Evidence:</b> {f['evidence']}", body))
            story.append(Paragraph(f"<b>Explanation:</b> {f['explanation']}", body))
            story.append(Paragraph(f"<b>Remediation:</b> {f['remediation']}", body))
            if f.get("rfc"):
                story.append(Paragraph(f"<b>Reference:</b> {f['rfc']}", body))
            story.append(Spacer(1, 0.3 * cm))

    # ---------------- Disclaimer ----------------
    story.append(PageBreak())
    story.append(Paragraph("Disclaimer", h2))
    story.append(Paragraph(
        "This report was generated by DNSGuard, an automated DNS security auditing tool. "
        "The checks performed are non-intrusive DNS queries (NS, A/AAAA, DNSKEY, DS, RRSIG lookups and a single "
        "zone-transfer attempt per nameserver). No exploitation, brute-force or intrusive testing was performed. "
        "The tool should only be used on domains you own or have explicit written permission to test. "
        "Scan results are point-in-time and may not reflect live configuration.", body
    ))
    story.append(Spacer(1, 0.5 * cm))
    story.append(Paragraph(
        "References: RFC 1035, RFC 4033/4034/4035 (DNSSEC), RFC 5936 (AXFR), RFC 9364 (BCP 237), "
        "RFC 2845 (TSIG), RFC 8624 (algorithm recommendations), RFC 6840, RFC 5155 (NSEC3), "
        "RFC 7583 (key rollover), RFC 6781, RFC 2182, RFC 8932, dnspython.org.", body
    ))

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    pdf_bytes = buf.getvalue()
    buf.close()
    return pdf_bytes


def generate_json(scan: dict) -> dict:
    """Generate a machine-readable JSON report for a scan."""
    return {
        "schema_version": "1.1",
        "domain": scan.get("domain"),
        "scan_id": scan.get("id"),
        "scan_mode": scan.get("scan_mode") or "live",
        "is_demo": bool(scan.get("is_demo")),
        "timestamp": scan.get("created_at"),
        "duration_seconds": scan.get("duration_seconds"),
        "score": scan.get("score"),
        "grade": scan.get("grade"),
        "nameservers": scan.get("ns_records") or [],
        "axfr": scan.get("axfr_results") or [],
        "dnssec": scan.get("dnssec_results") or {},
        "findings": scan.get("findings") or [],
    }
