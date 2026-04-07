"""Structured report generation from investigation findings.

Outputs both JSON (for audit trail) and human-readable text.
"""
from __future__ import annotations

from agents.models import InvestigationReport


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
