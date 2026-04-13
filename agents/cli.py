"""CLI entry point for running investigations.

Usage:
    python -m agents.cli /path/to/evidence.img --case TEST-001
    python -m agents.cli C:/path/to/evidence.img --case TEST-001  # Windows OK
"""
from __future__ import annotations

import argparse
import asyncio
import os
import re
import sys

from agents.coordinator import Coordinator
from core.report import to_json, to_text, write_case_artifacts


def normalize_evidence_path(path: str) -> str:
    """Undo Git Bash MSYS path mangling.

    REAGENT runs everything inside the Docker container, so evidence paths
    should always be container-absolute (e.g. ``/evidence/foo.img``). On
    Windows, Git Bash's MSYS layer rewrites any leading-slash argument to
    ``C:\\Program Files\\Git\\<original>`` before Python sees it, which
    breaks the path. Prefixing the command with ``MSYS_NO_PATHCONV=1`` is
    the canonical fix, but this function also strips the prefix defensively
    so a user who forgot the env var still gets a working invocation.

    Examples:
        /evidence/foo.img                              → unchanged
        C:/Program Files/Git/evidence/foo.img          → /evidence/foo.img
        C:\\Program Files\\Git\\evidence\\foo.img      → /evidence/foo.img
    """
    msys_prefix = re.match(
        r"^[A-Za-z]:[/\\]Program Files[/\\]Git[/\\](.*)$",
        path,
    )
    if msys_prefix:
        return "/" + msys_prefix.group(1).replace("\\", "/")
    return path


async def main(evidence_path: str, case_id: str, output_format: str) -> None:
    evidence_path = normalize_evidence_path(evidence_path)
    coordinator = Coordinator(case_id=case_id)

    print(f"Starting investigation: {case_id}")
    print(f"Evidence: {evidence_path}")
    print(f"{'=' * 60}")
    print()

    report = await coordinator.investigate(evidence_path)
    write_case_artifacts(
        report,
        os.path.join("cases", case_id),
        cross_case_hits=coordinator.cross_case_hits,
        kb_summary=coordinator.kb_summary,
    )

    if output_format == "json":
        print(to_json(report))
    else:
        print(to_text(report))


def cli():
    parser = argparse.ArgumentParser(description="Reagent Investigation Agent")
    parser.add_argument("evidence", help="Path to evidence file")
    parser.add_argument("--case", default="CASE-001", help="Case ID")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    args = parser.parse_args()

    asyncio.run(main(args.evidence, args.case, args.format))


if __name__ == "__main__":
    cli()
