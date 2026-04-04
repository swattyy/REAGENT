"""CLI entry point for running investigations.

Usage:
    python -m agents.cli /path/to/evidence.img --case TEST-001
"""
from __future__ import annotations

import argparse
import asyncio
import sys

from agents.coordinator import Coordinator
from core.report import to_json, to_text


async def main(evidence_path: str, case_id: str, output_format: str) -> None:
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
    parser = argparse.ArgumentParser(description="FIND EVIL! Investigation Agent")
    parser.add_argument("evidence", help="Path to evidence file")
    parser.add_argument("--case", default="CASE-001", help="Case ID")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    args = parser.parse_args()

    asyncio.run(main(args.evidence, args.case, args.format))


if __name__ == "__main__":
    cli()
