"""CLI entry point for running investigations.

Usage:
    python -m agents.cli /path/to/evidence.img --case TEST-001
    python -m agents.cli C:/path/to/evidence.img --case TEST-001  # Windows OK
"""
from __future__ import annotations

import argparse
import asyncio
import re
import sys

from agents.coordinator import Coordinator
from core.report import to_json, to_text


def normalize_evidence_path(path: str) -> str:
    """Normalize Windows-style paths to WSL /mnt/c/... format.

    The agent's tools run inside WSL via wsl.exe, so any Windows-style
    path passed on the command line needs to be translated. Examples:
        C:\\Users\\foo\\bar.img      → /mnt/c/Users/foo/bar.img
        C:/Users/foo/bar.img        → /mnt/c/Users/foo/bar.img
        /mnt/c/Users/foo/bar.img    → unchanged
        /home/user/bar.img          → unchanged

    Also strips Git Bash's MSYS auto-prepended root (e.g. when bash sees
    /mnt/c/... it sometimes munges it to C:/Program Files/Git/mnt/c/...).
    """
    # Strip MSYS prefix if present
    msys_prefix = re.match(r"^[A-Za-z]:[/\\]Program Files[/\\]Git[/\\](mnt[/\\].*)$", path)
    if msys_prefix:
        path = "/" + msys_prefix.group(1).replace("\\", "/")

    # Windows drive letter → /mnt/<lowercase>/
    drive_match = re.match(r"^([A-Za-z]):[/\\](.*)$", path)
    if drive_match:
        drive = drive_match.group(1).lower()
        rest = drive_match.group(2).replace("\\", "/")
        return f"/mnt/{drive}/{rest}"

    return path


async def main(evidence_path: str, case_id: str, output_format: str) -> None:
    evidence_path = normalize_evidence_path(evidence_path)
    coordinator = Coordinator(case_id=case_id)

    print(f"Starting investigation: {case_id}")
    print(f"Evidence: {evidence_path}")
    print(f"{'=' * 60}")
    print()

    report = await coordinator.investigate(evidence_path)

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
