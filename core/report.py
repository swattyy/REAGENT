"""Structured report generation from investigation findings.

Outputs both JSON (for audit trail), human-readable text, and
dashboard-format case JSON (for PDF generation via report_pdf).
"""
from __future__ import annotations

import os
import re
from datetime import timezone
from typing import Any

from agents.models import InvestigationReport, Finding


def to_json(report: InvestigationReport) -> str:
    """Serialize report to JSON for audit trail."""
    return report.model_dump_json(indent=2)


def to_text(
    report: InvestigationReport,
    cross_case_hits: list[dict] | None = None,
    kb_summary: dict | None = None,
) -> str:
    """Generate human-readable investigation summary.

    Args:
        report: The investigation report.
        cross_case_hits: IOC matches from prior cases (from coordinator).
        kb_summary: Knowledge base ingest summary (from coordinator).
    """
    lines = []
    summary = report.summary()

    lines.append(f"{'=' * 60}")
    lines.append(f"INVESTIGATION REPORT: {report.case_id}")
    lines.append(f"Investigation ID: {report.investigation_id}")
    if report.evidence_path:
        lines.append(f"Evidence: {report.evidence_path} ({report.evidence_type})")
    lines.append(f"Started: {report.started_at.isoformat()}")
    if report.completed_at:
        lines.append(f"Completed: {report.completed_at.isoformat()}")
    lines.append(f"{'=' * 60}")
    lines.append("")

    lines.append("SUMMARY")
    lines.append(f"  Findings:         {summary['total']}")
    lines.append(f"    Confirmed:      {summary['confirmed']}")
    lines.append(f"    Inferred:       {summary['inferred']}")
    lines.append(f"    Uncertain:      {summary['uncertain']}")
    lines.append(f"  Tools executed:   {summary['tools_run']}")
    lines.append(f"  Self-corrections: {summary['self_corrections']}")
    lines.append(f"  Errors:           {summary['errors']}")
    lines.append("")

    if not report.findings and not report.errors:
        lines.append("ASSESSMENT")
        lines.append("  No suspicious findings were extracted from the evidence.")
        lines.append("  All planned investigation steps completed; the capture may be benign.")
        lines.append("")

    # Cross-case intelligence
    if cross_case_hits:
        lines.append("CROSS-CASE INTELLIGENCE")
        lines.append("-" * 60)
        for hit in cross_case_hits:
            lines.append(
                f"  {hit['value']} ({hit['ioc_type']}) — "
                f"previously seen in {hit['prior_case']}: {hit.get('prior_context', '')}"
            )
        lines.append("")

    if report.self_corrections:
        lines.append("SELF-CORRECTIONS")
        for i, sc in enumerate(report.self_corrections, 1):
            lines.append(f"  {i}. [Tier {sc.tier}] {sc.step_name}")
            lines.append(f"     {sc.original_tool}({sc.original_args}) -> {sc.corrected_tool}({sc.corrected_args})")
            lines.append(f"     Reason: {sc.reason}")
        lines.append("")

    if report.findings:
        lines.append("FINDINGS")
        lines.append("-" * 60)
        # Build finding->tool_run reverse index
        finding_to_tools: dict[str, list[str]] = {}
        for tr in report.tools_run:
            for fid in tr.finding_ids:
                finding_to_tools.setdefault(fid, []).append(f"{tr.tool}({tr.args})")

        # Collect MITRE techniques for summary
        all_mitre: set[str] = set()

        for i, f in enumerate(report.findings, 1):
            lines.append(f"  [{f.confidence.value.upper()}] {i}. {f.title}")
            lines.append(f"    ID: {f.id}")
            lines.append(f"    {f.description}")
            lines.append(f"    Tool: {f.tool_used} | Args: {f.tool_args}")
            if f.mitre_attack:
                lines.append(f"    MITRE ATT&CK: {', '.join(f.mitre_attack)}")
                all_mitre.update(f.mitre_attack)
            if f.supporting_findings:
                for sf in f.supporting_findings:
                    lines.append(f"    >> {sf}")
            tool_chain = finding_to_tools.get(f.id, [])
            if tool_chain:
                lines.append(f"    Traced to: {' -> '.join(tool_chain)}")
            lines.append("")

        # MITRE ATT&CK summary
        if all_mitre:
            lines.append("MITRE ATT&CK COVERAGE")
            lines.append(f"  Techniques observed: {', '.join(sorted(all_mitre))}")
            lines.append("")

    # Tool execution timeline
    if report.tools_run:
        lines.append("TOOL EXECUTION LOG")
        lines.append("-" * 60)
        for tr in report.tools_run:
            retry_tag = f" (retry of {tr.retry_of[:8]}...)" if tr.retry_of else ""
            finding_tag = f" -> {len(tr.finding_ids)} finding(s)" if tr.finding_ids else ""
            lines.append(
                f"  [{tr.step_index}] {tr.tool} | {tr.result_summary}{retry_tag}{finding_tag}"
            )
        lines.append("")

    if report.errors:
        lines.append("ERRORS")
        for e in report.errors:
            lines.append(f"  - {e}")
        lines.append("")

    # Knowledge base ingest summary
    if kb_summary:
        lines.append("KNOWLEDGE BASE UPDATE")
        lines.append(f"  Findings saved:  {kb_summary.get('findings_saved', 0)}")
        lines.append(f"  IOCs extracted:  {kb_summary.get('iocs_extracted', 0)}")
        lines.append(f"  TTPs recorded:   {kb_summary.get('ttps_saved', 0)}")
        lines.append("")

    lines.append(f"{'=' * 60}")
    lines.append("END OF REPORT")
    return "\n".join(lines)


def write_case_artifacts(
    report: InvestigationReport,
    case_dir: str,
    cross_case_hits: list[dict] | None = None,
    kb_summary: dict | None = None,
) -> dict[str, str]:
    """Persist the standard CLI artifacts for a completed investigation."""
    os.makedirs(case_dir, exist_ok=True)

    report_json_path = os.path.join(case_dir, "report.json")
    report_text_path = os.path.join(case_dir, "report.txt")

    with open(report_json_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(to_json(report))
        f.write("\n")

    with open(report_text_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(to_text(report, cross_case_hits=cross_case_hits, kb_summary=kb_summary))
        f.write("\n")

    return {
        "report_json": report_json_path,
        "report_text": report_text_path,
    }


# ── Conversion: InvestigationReport → dashboard case JSON ──

# Regex to pull MITRE technique IDs like T1071.001 from free-text strings
_MITRE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")

# Mapping from technique ID to (name, tactic) — extended as needed.
_MITRE_CATALOG: dict[str, tuple[str, str]] = {
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1071.001": ("Web Protocols", "Command and Control"),
    "T1071.004": ("DNS", "Command and Control"),
    "T1568.002": ("Domain Generation Algorithms", "Command and Control"),
    "T1573": ("Encrypted Channel", "Command and Control"),
    "T1573.001": ("Symmetric Cryptography", "Command and Control"),
    "T1571": ("Non-Standard Port", "Command and Control"),
    "T1090.003": ("Multi-hop Proxy", "Command and Control"),
    "T1008": ("Fallback Channels", "Command and Control"),
    "T1132": ("Data Encoding", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
    "T1048.003": ("Exfiltration Over Unencrypted Non-C2 Protocol", "Exfiltration"),
    "T1496": ("Resource Hijacking", "Impact"),
    "T1016": ("System Network Configuration Discovery", "Discovery"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.001": ("PowerShell", "Execution"),
    "T1059.003": ("Windows Command Shell", "Execution"),
    "T1204": ("User Execution", "Execution"),
    "T1547.001": ("Registry Run Keys / Startup Folder", "Persistence"),
    "T1053": ("Scheduled Task/Job", "Persistence"),
    "T1078": ("Valid Accounts", "Persistence"),
    "T1555": ("Credentials from Password Stores", "Credential Access"),
    "T1003": ("OS Credential Dumping", "Credential Access"),
    "T1566": ("Phishing", "Initial Access"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1055": ("Process Injection", "Defense Evasion"),
    "T1070": ("Indicator Removal", "Defense Evasion"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1021.001": ("Remote Desktop Protocol", "Lateral Movement"),
    "T1570": ("Lateral Tool Transfer", "Lateral Movement"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
}


def _extract_iocs_from_finding(finding: Finding) -> list[dict[str, str]]:
    """Best-effort IOC extraction from a finding's text fields."""
    iocs: list[dict[str, str]] = []
    text = f"{finding.title} {finding.description} {finding.raw_output}"

    # IP addresses (simple v4)
    for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        # Skip common non-IOC IPs
        if ip.startswith(("0.", "127.", "255.")):
            continue
        iocs.append({"type": "IP", "value": ip, "context": finding.title})

    # Domains — word.word.tld patterns (skip common ones)
    skip_domains = {"github.com", "google.com", "microsoft.com", "python.org"}
    for domain in re.findall(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", text.lower()):
        if domain in skip_domains or domain.endswith((".local", ".internal")):
            continue
        # Only include if it looks like an actual domain (has at least one dot)
        parts = domain.split(".")
        if len(parts) >= 2 and len(parts[-1]) >= 2:
            iocs.append({"type": "DOMAIN", "value": domain, "context": finding.title})

    # File hashes (MD5, SHA1, SHA256)
    for h in re.findall(r"\b[a-fA-F0-9]{32,64}\b", text):
        if len(h) == 32:
            iocs.append({"type": "MD5", "value": h, "context": finding.title})
        elif len(h) == 40:
            iocs.append({"type": "SHA1", "value": h, "context": finding.title})
        elif len(h) == 64:
            iocs.append({"type": "SHA256", "value": h, "context": finding.title})

    return iocs


def _build_timeline_from_findings(findings: list[Finding]) -> list[dict[str, Any]]:
    """Build a timeline from findings sorted by timestamp."""
    entries = []
    for f in sorted(findings, key=lambda x: x.timestamp):
        techs = []
        for tid in f.mitre_attack:
            name_tactic = _MITRE_CATALOG.get(tid)
            if name_tactic:
                techs.append(f"{tid} {name_tactic[0]}")
            else:
                techs.append(tid)

        is_critical = f.confidence.value == "confirmed"
        entries.append({
            "date": f.timestamp.strftime("%H:%M:%S"),
            "title": f.title,
            "detail": f.description,
            "techs": techs,
            "critical": is_critical,
        })
    return entries


def _build_mitre_techniques(findings: list[Finding]) -> list[dict[str, str]]:
    """Collect unique MITRE techniques from all findings."""
    seen: set[str] = set()
    techniques: list[dict[str, str]] = []
    for f in findings:
        for tid in f.mitre_attack:
            if tid in seen:
                continue
            seen.add(tid)
            name_tactic = _MITRE_CATALOG.get(tid)
            if name_tactic:
                techniques.append({
                    "id": tid,
                    "name": name_tactic[0],
                    "tactic": name_tactic[1],
                })
            else:
                techniques.append({
                    "id": tid,
                    "name": tid,
                    "tactic": "Unknown",
                })
    return techniques


def investigation_report_to_case_json(
    report: InvestigationReport,
    case_name: str | None = None,
    host: str = "",
    ip: str = "",
    os_name: str = "",
) -> dict[str, Any]:
    """Convert an InvestigationReport to dashboard-format case JSON.

    The returned dict matches the schema expected by
    ``core.report_pdf.generate_report_pdf_from_case`` and the dashboard
    frontend (dashboard/public/cases/*.json).

    Args:
        report: Completed investigation report (Pydantic model).
        case_name: Human-readable case name. Defaults to case_id.
        host: Subject hostname (optional, for cover page).
        ip: Subject IP address (optional).
        os_name: Operating system description (optional).

    Returns:
        dict suitable for ``json.dumps()`` or passing directly to
        ``generate_report_pdf_from_case`` (write to a temp file first).
    """
    summary = report.summary()

    # ── Stats row ──
    stats = [
        {"value": str(summary["total"]), "label": "Findings"},
        {"value": str(summary["confirmed"]), "label": "Confirmed"},
        {"value": str(summary["inferred"]), "label": "Inferred"},
        {"value": str(summary["tools_run"]), "label": "Tools Run"},
        {"value": str(summary["self_corrections"]), "label": "Self-Corrections"},
        {"value": str(summary["errors"]), "label": "Errors"},
    ]

    # ── Findings (observation/interpretation split) ──
    dashboard_findings: list[dict[str, Any]] = []
    for f in report.findings:
        dashboard_findings.append({
            "confidence": f.confidence.value.upper(),
            "title": f.title,
            "observation": f.description,
            "interpretation": "; ".join(f.supporting_findings) if f.supporting_findings else f.description,
            "tools": f"{f.tool_used}({', '.join(f'{k}={v}' for k, v in f.tool_args.items())})" if f.tool_args else f.tool_used,
        })

    # ── IOCs (deduplicated) ──
    ioc_seen: set[str] = set()
    iocs: list[dict[str, str]] = []
    for f in report.findings:
        for ioc in _extract_iocs_from_finding(f):
            key = f"{ioc['type']}:{ioc['value']}"
            if key not in ioc_seen:
                ioc_seen.add(key)
                iocs.append(ioc)

    # ── MITRE ATT&CK ──
    mitre_techniques = _build_mitre_techniques(report.findings)

    # ── Attack chain (unique MITRE tactics in order of appearance) ──
    attack_chain: list[dict[str, str]] = []
    seen_labels: set[str] = set()
    for f in report.findings:
        for tid in f.mitre_attack:
            name_tactic = _MITRE_CATALOG.get(tid)
            label = name_tactic[0] if name_tactic else tid
            if label not in seen_labels:
                seen_labels.add(label)
                attack_chain.append({
                    "label": label,
                    "color": "bg-red-500/10 text-red-400 border-red-500/30",
                })

    # ── Timeline ──
    timeline = _build_timeline_from_findings(report.findings)

    # ── Audit log ──
    audit_log: list[dict[str, Any]] = []
    for tr in report.tools_run:
        args_str = ", ".join(f"{k}={v}" for k, v in tr.args.items())
        cmd = f"{tr.tool} {args_str}".strip()
        is_self_correct = tr.retry_of is not None
        audit_log.append({
            "time": tr.timestamp.strftime("%H:%M:%S"),
            "rc": 0,
            "cmd": cmd,
            "dur": "",
            "selfCorrect": is_self_correct,
        })

    # ── Date ──
    date_str = report.started_at.strftime("%Y-%m-%d")

    case: dict[str, Any] = {
        "id": report.case_id,
        "name": case_name or report.case_id,
        "host": host,
        "ip": ip,
        "os": os_name or report.evidence_type,
        "evidence": report.evidence_path,
        "date": date_str,
        "stats": stats,
        "summary": (
            f"Investigation {report.case_id}: {summary['total']} findings "
            f"({summary['confirmed']} confirmed, {summary['inferred']} inferred, "
            f"{summary['uncertain']} uncertain). {summary['tools_run']} tools executed "
            f"with {summary['self_corrections']} self-corrections."
        ),
        "attackChain": attack_chain,
        "timeline": timeline,
        "findings": dashboard_findings,
        "iocs": iocs,
        "mitreTechniques": mitre_techniques,
        "yaraRules": [],
        "auditLog": audit_log,
        "liveEvents": [],
        "agent": "Reagent playbook coordinator (agents.cli)",
    }
    return case
