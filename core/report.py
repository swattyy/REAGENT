"""Structured report generation from investigation findings.

Outputs both JSON (for audit trail) and human-readable text.
"""
from __future__ import annotations

from agents.models import InvestigationReport


def to_json(report: InvestigationReport) -> str:
    """Serialize report to JSON for audit trail."""
    return report.model_dump_json(indent=2)


def to_text(report: InvestigationReport) -> str:
    """Generate human-readable investigation summary."""
    lines = []
    summary = report.summary()

    lines.append(f"{'=' * 60}")
    lines.append(f"INVESTIGATION REPORT: {report.case_id}")
    lines.append(f"Started: {report.started_at.isoformat()}")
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

    if report.self_corrections:
        lines.append("SELF-CORRECTIONS")
        for i, sc in enumerate(report.self_corrections, 1):
            lines.append(f"  {i}. {sc}")
        lines.append("")

    if report.findings:
        lines.append("FINDINGS")
        lines.append("-" * 60)
        for i, f in enumerate(report.findings, 1):
            lines.append(f"  [{f.confidence.value.upper()}] {i}. {f.title}")
            lines.append(f"    {f.description}")
            lines.append(f"    Tool: {f.tool_used} | Args: {f.tool_args}")
            if f.supporting_findings:
                lines.append(f"    Supporting: {', '.join(f.supporting_findings)}")
            lines.append("")

    if report.errors:
        lines.append("ERRORS")
        for e in report.errors:
            lines.append(f"  - {e}")
        lines.append("")

    lines.append(f"{'=' * 60}")
    lines.append("END OF REPORT")
    return "\n".join(lines)
