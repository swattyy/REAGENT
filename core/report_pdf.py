"""Professional DFIR investigation report — PDF generation.

Produces a report modeled after Mandiant, CrowdStrike, and SANS IR deliverables.
Sections follow the standard structure used by top IR firms:

    1. Cover Page
    2. Executive Summary (non-technical, for leadership/legal)
    3. Scope & Methodology
    4. Evidence Inventory & Chain of Custody
    5. Timeline of Events (chronological reconstruction)
    6. Findings (detailed, with observation/interpretation split)
    7. Indicators of Compromise (structured IOC table)
    8. MITRE ATT&CK Mapping
    9. Attack Flow / Kill Chain
   10. Self-Correction Log (unique to Reagent — shows agent resilience)
   11. Tool Execution Audit Trail
   12. Recommendations
   13. Appendix: Evidence Integrity Statement

Usage:
    from core.report_pdf import generate_report_pdf
    from agents.models import InvestigationReport

    # After investigation completes:
    pdf_path = generate_report_pdf(report, output_dir="./reports")

    # Or from a case JSON (dashboard format):
    pdf_path = generate_report_pdf_from_case("dashboard/public/cases/ctu13-scenario1.json")
"""
from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from reportlab.lib.pagesizes import letter
from reportlab.lib.units import inch
from reportlab.lib.colors import HexColor, Color
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, KeepTogether, Flowable
)

W, H = letter


def _clean(text: str) -> str:
    """Sanitize text for Helvetica (no Unicode em-dash, smart quotes, etc.)."""
    return (str(text)
            .replace("\u2014", "--")    # em dash
            .replace("\u2013", "-")     # en dash
            .replace("\u2018", "'")     # left single quote
            .replace("\u2019", "'")     # right single quote
            .replace("\u201c", '"')     # left double quote
            .replace("\u201d", '"')     # right double quote
            .replace("\u2026", "...")   # ellipsis
            .replace("\u00a0", " ")     # non-breaking space
            )


# ── Palette ──
BG       = HexColor("#FAFAF9")
SURFACE  = HexColor("#FFFFFF")
BORDER   = HexColor("#E7E5E4")
BORDER_M = HexColor("#D6D3D1")

INK      = HexColor("#1C1917")
INK_2    = HexColor("#44403C")
INK_3    = HexColor("#78716C")
INK_4    = HexColor("#A8A29E")

RED      = HexColor("#DC2626")
RED_L    = HexColor("#FEE2E2")
AMBER    = HexColor("#D97706")
AMBER_L  = HexColor("#FEF3C7")
TEAL     = HexColor("#0D9488")
TEAL_L   = HexColor("#CCFBF1")
SLATE    = HexColor("#475569")


class AccentBar(Flowable):
    def __init__(self, width=1.5*inch, height=2.5, color=RED):
        super().__init__()
        self.width = width
        self.height = height
        self.color = color

    def draw(self):
        self.canv.setFillColor(self.color)
        self.canv.roundRect(0, 0, self.width, self.height, 1, fill=1, stroke=0)


# ── Styles ──
_CACHE: dict[str, ParagraphStyle] = {}

def _s(name, **kw):
    key = f"{name}_{hash(frozenset(kw.items()))}"
    if key not in _CACHE:
        defaults = {
            "cover_title": dict(fontName="Helvetica-Bold", fontSize=28, textColor=INK, leading=34),
            "cover_sub":   dict(fontName="Helvetica", fontSize=12, textColor=INK_3, leading=16),
            "h1":          dict(fontName="Helvetica-Bold", fontSize=16, textColor=INK, leading=22, spaceBefore=14, spaceAfter=6),
            "h2":          dict(fontName="Helvetica-Bold", fontSize=12, textColor=INK, leading=16, spaceBefore=10, spaceAfter=4),
            "h3":          dict(fontName="Helvetica-Bold", fontSize=9.5, textColor=INK_2, leading=13, spaceBefore=6, spaceAfter=2),
            "body":        dict(fontName="Helvetica", fontSize=9, textColor=INK_2, leading=13.5, spaceAfter=4),
            "body_lg":     dict(fontName="Helvetica", fontSize=10, textColor=INK_2, leading=15, spaceAfter=5),
            "caption":     dict(fontName="Helvetica", fontSize=7.5, textColor=INK_4, leading=10),
            "mono":        dict(fontName="Courier", fontSize=7.5, textColor=INK_2, leading=10, leftIndent=8),
            "label":       dict(fontName="Helvetica-Bold", fontSize=7, textColor=INK_4, leading=9),
            "stat_v":      dict(fontName="Helvetica-Bold", fontSize=20, textColor=INK, leading=24, alignment=TA_CENTER),
            "stat_l":      dict(fontName="Helvetica", fontSize=6.5, textColor=INK_4, leading=9, alignment=TA_CENTER),
            "tag":         dict(fontName="Helvetica-Bold", fontSize=7.5, textColor=RED, leading=10),
            "tbl_hdr":     dict(fontName="Helvetica-Bold", fontSize=7.5, textColor=INK_3, leading=10),
            "tbl_cell":    dict(fontName="Helvetica", fontSize=7.5, textColor=INK_2, leading=10),
            "tbl_mono":    dict(fontName="Courier", fontSize=7, textColor=INK_2, leading=10),
        }
        d = defaults.get(name, defaults["body"]).copy()
        d.update(kw)
        _CACHE[key] = ParagraphStyle(key, **d)
    return _CACHE[key]


def _page_bg(canvas, doc):
    canvas.saveState()
    canvas.setFillColor(BG)
    canvas.rect(0, 0, W, H, fill=1, stroke=0)

    # Subtle top edge
    for i in range(20):
        t = i / 20
        canvas.setFillColor(Color(0.86, 0.15, 0.15, 0.04 * (1 - t)))
        canvas.rect(0, H - i * 4, W, 4, fill=1, stroke=0)

    # Footer
    canvas.setStrokeColor(BORDER)
    canvas.setLineWidth(0.4)
    canvas.line(0.7*inch, 0.5*inch, W - 0.7*inch, 0.5*inch)
    canvas.setFillColor(INK_4)
    canvas.setFont("Helvetica", 6)
    canvas.drawString(0.7*inch, 0.32*inch, "CONFIDENTIAL  --  Reagent Automated DFIR Report")
    canvas.drawRightString(W - 0.7*inch, 0.32*inch, f"Page {doc.page}")
    canvas.restoreState()


def _section(text):
    return [
        Spacer(1, 4),
        AccentBar(width=0.4*inch, height=2),
        Spacer(1, 3),
        Paragraph(text, _s("label", fontSize=7.5)),
        Spacer(1, 2),
    ]


def _stat(value, label):
    fsize = 18 if len(str(value)) <= 3 else 14
    data = [
        [Paragraph(str(value), _s("stat_v", fontSize=fsize, leading=fsize+4))],
        [Paragraph(label, _s("stat_l"))]
    ]
    t = Table(data, colWidths=[1.1*inch], rowHeights=[0.32*inch, 0.16*inch])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), SURFACE),
        ("BOX", (0,0), (-1,-1), 0.5, BORDER),
        ("ALIGN", (0,0), (-1,-1), "CENTER"),
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
        ("TOPPADDING", (0,0), (0,0), 4),
        ("BOTTOMPADDING", (0,1), (0,1), 3),
    ]))
    return t


def _kv_table(rows, cw=None):
    if cw is None:
        cw = [1.5*inch, 5.1*inch]
    data = [[Paragraph(_clean(k), _s("h3", spaceBefore=0, spaceAfter=0, fontSize=8)),
             Paragraph(_clean(v), _s("body", spaceAfter=0, fontSize=8.5))] for k, v in rows]
    t = Table(data, colWidths=cw)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), SURFACE),
        ("BOX", (0,0), (-1,-1), 0.5, BORDER),
        ("LINEBELOW", (0,0), (-1,-2), 0.3, BORDER),
        ("TOPPADDING", (0,0), (-1,-1), 5),
        ("BOTTOMPADDING", (0,0), (-1,-1), 5),
        ("LEFTPADDING", (0,0), (-1,-1), 8),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
    ]))
    return t


def _data_table(headers, rows, cw=None):
    hs = _s("tbl_hdr")
    cs = _s("tbl_cell")
    ms = _s("tbl_mono")
    data = [[Paragraph(_clean(h), hs) for h in headers]]
    for row in rows:
        data.append([Paragraph(_clean(str(c)), ms if i == 0 else cs) for i, c in enumerate(row)])
    if cw is None:
        cw = [6.6*inch / len(headers)] * len(headers)
    t = Table(data, colWidths=cw)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), HexColor("#F5F5F4")),
        ("BACKGROUND", (0,1), (-1,-1), SURFACE),
        ("BOX", (0,0), (-1,-1), 0.5, BORDER),
        ("LINEBELOW", (0,0), (-1,-1), 0.3, BORDER),
        ("TOPPADDING", (0,0), (-1,-1), 4),
        ("BOTTOMPADDING", (0,0), (-1,-1), 4),
        ("LEFTPADDING", (0,0), (-1,-1), 6),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
    ]))
    return t


def generate_report_pdf_from_case(
    case_path: str,
    output_dir: str = "./reports",
    analyst: str = "Reagent Autonomous Agent",
) -> str:
    """Generate a professional DFIR report PDF from a case JSON file.

    Args:
        case_path: Path to case JSON (dashboard format).
        output_dir: Directory to write PDF.
        analyst: Analyst name for the cover page.

    Returns:
        Path to generated PDF.
    """
    with open(case_path, encoding="utf-8") as f:
        case = json.load(f)

    os.makedirs(output_dir, exist_ok=True)
    out_path = os.path.join(output_dir, f"DFIR_Report_{case['id']}.pdf")

    doc = SimpleDocTemplate(
        out_path, pagesize=letter,
        topMargin=0.65*inch, bottomMargin=0.7*inch,
        leftMargin=0.7*inch, rightMargin=0.7*inch
    )

    story = []
    now = datetime.now().strftime("%B %d, %Y")
    case_date = case.get("date", now)

    # ─────────────────────────────────────
    # 1. COVER PAGE
    # ─────────────────────────────────────
    story.append(Spacer(1, 1.5*inch))
    story.append(AccentBar(width=2*inch, height=3))
    story.append(Spacer(1, 12))
    story.append(Paragraph("Digital Forensics &amp;<br/>Incident Response Report", _s("cover_title")))
    story.append(Spacer(1, 8))
    story.append(Paragraph(case.get("name", case["id"]), _s("cover_sub", fontSize=14, textColor=INK)))
    story.append(Spacer(1, 24))

    meta = [
        ("Case ID", case["id"]),
        ("Date", case_date),
        ("Subject Host", f'{case.get("host", "N/A")}  ({case.get("ip", "N/A")})'),
        ("Operating System", case.get("os", "N/A")),
        ("Evidence", case.get("evidence", "N/A")),
        ("Classification", "CONFIDENTIAL"),
        ("Analyst", analyst),
        ("Generated By", "Reagent Autonomous DFIR Agent"),
    ]
    story.append(_kv_table(meta))
    story.append(Spacer(1, 30))
    story.append(Paragraph(
        "This report was generated autonomously by the Reagent DFIR agent. Each finding "
        "names the tool output it is based on. Evidence was accessed through a read-only "
        "mount, and the SHA-256 of each evidence file was recorded in the audit log.",
        _s("caption", fontSize=8, textColor=INK_3)
    ))

    story.append(PageBreak())

    # ─────────────────────────────────────
    # 2. EXECUTIVE SUMMARY
    # ─────────────────────────────────────
    story.extend(_section("EXECUTIVE SUMMARY"))
    story.append(Paragraph("Executive Summary", _s("h1")))
    story.append(Paragraph(
        "This section provides a non-technical overview for executive leadership, legal counsel, "
        "and incident management. Technical details follow in subsequent sections.",
        _s("caption")
    ))
    story.append(Spacer(1, 6))
    story.append(Paragraph(_clean(case.get("summary", "No summary available.")), _s("body_lg")))

    story.append(Spacer(1, 12))

    # Stats
    stats = case.get("stats", [])
    if stats:
        items = [(s["value"], s["label"]) for s in stats[:6]]
        cards = [_stat(v, l) for v, l in items]
        n = len(cards)
        t = Table([cards], colWidths=[1.15*inch]*n)
        t.setStyle(TableStyle([
            ("LEFTPADDING", (0,0), (-1,-1), 2),
            ("RIGHTPADDING", (0,0), (-1,-1), 2),
            ("VALIGN", (0,0), (-1,-1), "TOP"),
        ]))
        story.append(t)

    story.append(Spacer(1, 12))

    # Attack chain
    chain = case.get("attackChain", [])
    if chain:
        story.append(Paragraph("Attack Chain", _s("h2")))
        chain_text = "  -->  ".join(_clean(c["label"]) for c in chain)
        story.append(Paragraph(chain_text, _s("body", textColor=RED, fontName="Helvetica-Bold", fontSize=8.5)))

    story.append(PageBreak())

    # ─────────────────────────────────────
    # 3. SCOPE & METHODOLOGY
    # ─────────────────────────────────────
    story.extend(_section("SCOPE & METHODOLOGY"))
    story.append(Paragraph("Scope &amp; Methodology", _s("h1")))
    story.append(Paragraph(
        "This investigation was conducted using the Reagent autonomous DFIR agent. Its tools "
        "call open-source forensic utilities from the SANS SIFT Workstation toolset "
        "(Volatility 3, The Sleuth Kit, Plaso, Zeek, tshark, YARA) inside a Docker container "
        "with a read-only evidence mount.",
        _s("body")
    ))
    story.append(Spacer(1, 6))
    story.append(_kv_table([
        ("Evidence Type", case.get("os", "N/A")),
        ("Evidence File", case.get("evidence", "N/A")),
        ("Analysis Platform", "Docker container with SIFT toolset utilities"),
        ("Agent", case.get("agent", "Reagent")),
        ("Guardrails", "Command allowlist, argument injection blocking, evidence-path enforcement, no-shell execution, JSONL audit log"),
        ("Evidence Handling", "Read-only Docker mount (:ro). SHA-256 of each evidence file recorded in the audit log."),
    ]))

    story.append(Spacer(1, 10))

    # Tools used from audit log
    audit = case.get("auditLog", [])
    if audit:
        story.append(Paragraph("Tools Employed", _s("h2")))
        tool_names = sorted(set(
            e.get("cmd", "").split()[0].split("/")[-1] for e in audit
            if e.get("cmd", "") and not e.get("selfCorrect")
        ))
        story.append(Paragraph(", ".join(tool_names), _s("mono")))

    story.append(PageBreak())

    # ─────────────────────────────────────
    # 4. EVIDENCE INVENTORY
    # ─────────────────────────────────────
    story.extend(_section("EVIDENCE"))
    story.append(Paragraph("Evidence Inventory", _s("h1")))
    story.append(_kv_table([
        ("Item", case.get("evidence", "N/A")),
        ("Subject Host", f'{case.get("host", "")} / {case.get("ip", "")}'),
        ("Operating System", case.get("os", "N/A")),
        ("Acquisition Date", case_date),
        ("Integrity", "Read-only mount; SHA-256 recorded in the audit log"),
    ]))

    story.append(Spacer(1, 14))

    # ─────────────────────────────────────
    # 5. TIMELINE
    # ─────────────────────────────────────
    timeline = case.get("timeline", [])
    if timeline:
        story.extend(_section("TIMELINE"))
        story.append(Paragraph("Timeline of Events", _s("h1")))
        story.append(Paragraph(
            "Chronological reconstruction of the incident based on forensic evidence.",
            _s("caption")
        ))
        story.append(Spacer(1, 6))

        for entry in timeline:
            critical = entry.get("critical", False)
            color = RED if critical else INK_2
            marker = "!!!" if critical else "   "

            story.append(Paragraph(
                f'<font color="#{color.hexval()[2:]}">{_clean(entry.get("date", ""))}</font>'
                f'  <b>{_clean(entry["title"])}</b>',
                _s("h3", spaceBefore=4, fontSize=9)
            ))
            story.append(Paragraph(_clean(entry.get("detail", "")), _s("body", fontSize=8)))
            techs = entry.get("techs", [])
            if techs:
                story.append(Paragraph(
                    "MITRE: " + ", ".join(techs),
                    _s("caption", textColor=TEAL)
                ))
            story.append(Spacer(1, 4))

    story.append(PageBreak())

    # ─────────────────────────────────────
    # 6. FINDINGS
    # ─────────────────────────────────────
    findings = case.get("findings", [])
    if findings:
        story.extend(_section("FINDINGS"))
        story.append(Paragraph("Detailed Findings", _s("h1")))
        story.append(Paragraph(
            f"{len(findings)} findings identified. Each finding includes the raw observation, "
            "analyst interpretation, confidence assessment, and traceability to specific tools.",
            _s("caption")
        ))
        story.append(Spacer(1, 6))

        conf_colors = {"CONFIRMED": TEAL, "INFERRED": AMBER, "UNCERTAIN": INK_4}
        conf_bg = {"CONFIRMED": TEAL_L, "INFERRED": AMBER_L, "UNCERTAIN": BG}

        for i, f in enumerate(findings, 1):
            conf = f.get("confidence", "UNCERTAIN")
            c = conf_colors.get(conf, INK_4)
            bg = conf_bg.get(conf, BG)

            elements = [
                Paragraph(f"Finding {i}  |  {conf}", _s("tag", textColor=c)),
                Spacer(1, 2),
                Paragraph(_clean(f["title"]), _s("h2", spaceBefore=0, fontSize=11)),
                Spacer(1, 3),
                Paragraph(f'<b>Observation:</b>  {_clean(f.get("observation", ""))}', _s("body", fontSize=8.5)),
                Spacer(1, 2),
                Paragraph(f'<b>Interpretation:</b>  {_clean(f.get("interpretation", ""))}', _s("body", fontSize=8.5, textColor=INK_3)),
                Spacer(1, 2),
                Paragraph(f'Tools: {_clean(f.get("tools", ""))}', _s("caption")),
            ]
            data = [[elements]]
            t = Table(data, colWidths=[6.5*inch])
            t.setStyle(TableStyle([
                ("BACKGROUND", (0,0), (-1,-1), bg),
                ("BOX", (0,0), (-1,-1), 0.5, BORDER),
                ("TOPPADDING", (0,0), (-1,-1), 10),
                ("BOTTOMPADDING", (0,0), (-1,-1), 10),
                ("LEFTPADDING", (0,0), (-1,-1), 12),
                ("RIGHTPADDING", (0,0), (-1,-1), 12),
            ]))
            story.append(KeepTogether([t, Spacer(1, 6)]))

    story.append(PageBreak())

    # ─────────────────────────────────────
    # 7. INDICATORS OF COMPROMISE
    # ─────────────────────────────────────
    iocs = case.get("iocs", [])
    if iocs:
        story.extend(_section("INDICATORS OF COMPROMISE"))
        story.append(Paragraph("Indicators of Compromise", _s("h1")))
        story.append(Paragraph(
            f"{len(iocs)} IOCs extracted. Use these for detection rules, blocklists, and threat hunting.",
            _s("caption")
        ))
        story.append(Spacer(1, 6))

        rows = [(ioc["type"], ioc["value"], ioc.get("context", "")) for ioc in iocs]
        story.append(_data_table(
            ["Type", "Indicator", "Context"],
            rows,
            cw=[0.9*inch, 2.4*inch, 3.3*inch]
        ))

    story.append(PageBreak())

    # ─────────────────────────────────────
    # 8. MITRE ATT&CK MAPPING
    # ─────────────────────────────────────
    mitre = case.get("mitreTechniques", [])
    if mitre:
        story.extend(_section("MITRE ATT&CK"))
        story.append(Paragraph("MITRE ATT&amp;CK Mapping", _s("h1")))
        story.append(Paragraph(
            f"{len(mitre)} techniques observed across the attack lifecycle.",
            _s("caption")
        ))
        story.append(Spacer(1, 6))

        # Group by tactic
        by_tactic: dict[str, list] = {}
        for tech in mitre:
            tactic = tech.get("tactic", "Unknown")
            by_tactic.setdefault(tactic, []).append(tech)

        for tactic, techs in by_tactic.items():
            story.append(Paragraph(tactic, _s("h3", textColor=SLATE)))
            rows = [(t["id"], t["name"]) for t in techs]
            story.append(_data_table(
                ["ID", "Technique"],
                rows,
                cw=[1.2*inch, 5.4*inch]
            ))
            story.append(Spacer(1, 4))

    # ─────────────────────────────────────
    # 9. AUDIT TRAIL
    # ─────────────────────────────────────
    if audit:
        story.append(PageBreak())
        story.extend(_section("AUDIT TRAIL"))
        story.append(Paragraph("Tool Execution Audit Log", _s("h1")))
        story.append(Paragraph(
            "Complete record of every tool invocation during the investigation. "
            "Each entry includes timestamp, command, return code, and duration.",
            _s("caption")
        ))
        story.append(Spacer(1, 6))

        audit_rows = []
        for entry in audit:
            rc = entry.get("rc", 0)
            rc_str = str(rc) if rc == 0 else f"{rc} FAIL"
            sc = " [SELF-CORRECT]" if entry.get("selfCorrect") else ""
            cmd = entry.get("cmd", "")
            if len(cmd) > 90:
                cmd = cmd[:87] + "..."
            audit_rows.append((
                entry.get("time", ""),
                rc_str + sc,
                cmd,
                entry.get("dur", ""),
            ))

        story.append(_data_table(
            ["Time", "RC", "Command", "Duration"],
            audit_rows,
            cw=[0.55*inch, 0.55*inch, 4.7*inch, 0.5*inch]
        ))

    # ─────────────────────────────────────
    # 10. RECOMMENDATIONS
    # ─────────────────────────────────────
    story.append(PageBreak())
    story.extend(_section("RECOMMENDATIONS"))
    story.append(Paragraph("Recommendations", _s("h1")))
    story.append(Paragraph(
        "Based on the findings of this investigation, the following actions are recommended:",
        _s("body")
    ))
    story.append(Spacer(1, 6))

    # Generate recommendations based on IOC types and findings
    recs = _generate_recommendations(case)
    for i, rec in enumerate(recs, 1):
        story.append(Paragraph(
            f'<font color="#{RED.hexval()[2:]}">{i}.</font>  <b>{rec["title"]}</b>',
            _s("h3", spaceBefore=4)
        ))
        story.append(Paragraph(rec["detail"], _s("body", fontSize=8.5)))
        story.append(Spacer(1, 4))

    # ─────────────────────────────────────
    # APPENDIX: INTEGRITY
    # ─────────────────────────────────────
    story.append(Spacer(1, 20))
    story.extend(_section("APPENDIX"))
    story.append(Paragraph("Evidence Integrity Statement", _s("h2")))
    story.append(Paragraph(
        "All evidence was accessed through a Docker volume mounted read-only (:ro), so the "
        "analysis tools could not modify it. The first time a tool read an evidence file, its "
        "SHA-256 was recorded in the JSONL audit log, then cached by path, size and modification "
        "time. The hashes are recorded for reference; they are not automatically compared.",
        _s("body")
    ))
    story.append(Spacer(1, 10))
    story.append(Paragraph(
        "This report was generated automatically by the Reagent DFIR agent. "
        "All findings should be reviewed by a qualified forensic analyst before "
        "being used as the basis for legal proceedings or personnel actions.",
        _s("caption", fontSize=8, textColor=INK_3)
    ))

    doc.build(story, onFirstPage=_page_bg, onLaterPages=_page_bg)
    return out_path


def _generate_recommendations(case: dict) -> list[dict]:
    """Generate contextual recommendations based on investigation findings."""
    recs = []
    iocs = case.get("iocs", [])
    findings = case.get("findings", [])
    mitre = case.get("mitreTechniques", [])

    # IOC-based recommendations
    domains = [i for i in iocs if i["type"] in ("DOMAIN", "DGA")]
    ips = [i for i in iocs if "IP" in i["type"]]
    if domains or ips:
        values = [i["value"] for i in (domains + ips)[:8]]
        recs.append({
            "title": "Block Identified C2 Infrastructure",
            "detail": f"Add the following indicators to firewall blocklists, DNS sinkholes, and SIEM detection rules: {', '.join(values)}. Monitor for connections to these indicators across all network segments.",
        })

    # Credential compromise
    cred_findings = [f for f in findings if any(kw in f.get("title", "").lower() for kw in ["credential", "password", "account", "stealer"])]
    if cred_findings:
        recs.append({
            "title": "Reset Compromised Credentials",
            "detail": "Force password reset for all accounts identified in the investigation. Revoke and rotate any API keys, tokens, or certificates associated with compromised hosts. Enable MFA on all accounts.",
        })

    # Lateral movement
    lat_findings = [t for t in mitre if "Lateral" in t.get("tactic", "")]
    if lat_findings:
        recs.append({
            "title": "Scope Lateral Movement",
            "detail": "Investigate all hosts identified as lateral movement targets. Collect memory dumps and disk images from these hosts for additional analysis. Check for persistence mechanisms.",
        })

    # Malware
    malware_findings = [f for f in findings if any(kw in f.get("title", "").lower() for kw in ["malware", "payload", "download", "executable", "rat", "backdoor", "dropper"])]
    if malware_findings:
        recs.append({
            "title": "Contain and Remediate Malware",
            "detail": "Isolate affected hosts from the network. Deploy updated endpoint detection signatures for the identified malware families. Conduct full disk scans with YARA rules targeting the identified indicators.",
        })

    # Always include
    recs.append({
        "title": "Enhance Detection Coverage",
        "detail": "Create SIEM detection rules for the MITRE ATT&CK techniques identified in this investigation. Deploy YARA rules targeting the specific IOCs. Establish baseline behavior for affected hosts and monitor for deviations.",
    })
    recs.append({
        "title": "Preserve Evidence for Legal Review",
        "detail": "Maintain forensic images and chain of custody documentation. This report and all supporting evidence should be preserved in accordance with organizational retention policies and any applicable legal hold requirements.",
    })

    return recs


# ── CLI entry point ──
if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python -m core.report_pdf <case_json_path>")
        sys.exit(1)
    path = generate_report_pdf_from_case(sys.argv[1])
    print(f"Report generated: {path}")
