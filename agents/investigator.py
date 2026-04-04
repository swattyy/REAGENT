"""LLM-driven investigation agent using Anthropic SDK tool_runner.

This replaces the fixed-playbook coordinator with Claude driving
the entire investigation autonomously. Claude decides what tools
to run, interprets enriched results, self-corrects on failures,
and records structured findings.

Usage:
    investigator = Investigator(api_key="sk-ant-...")
    report = investigator.run("/evidence/memory.img", case_id="CASE-001")

Or from CLI:
    python -m agents.investigator /evidence/memory.img --case CASE-001
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone

from anthropic import Anthropic

from agents.prompts import INVESTIGATOR_SYSTEM_PROMPT
from agents.tools import ALL_TOOLS
from agents.models import (
    Confidence,
    Finding,
    InvestigationReport,
)
from core.evidence import detect_evidence_type


class Investigator:
    """LLM-driven forensic investigator.

    Uses the Anthropic SDK tool_runner to let Claude autonomously
    investigate evidence. Claude sees enriched tool output with
    forensic domain knowledge and decides what to do next.
    """

    def __init__(self, api_key: str | None = None, model: str = "claude-sonnet-4-20250514"):
        self.client = Anthropic(api_key=api_key or os.environ.get("ANTHROPIC_API_KEY"))
        self.model = model
        self.findings: list[dict] = []

    def _build_task_message(self, evidence_path: str, case_id: str) -> str:
        """Build the initial task message for the agent."""
        evidence_type = detect_evidence_type(evidence_path)

        return (
            f"Investigate the following evidence for signs of compromise.\n\n"
            f"**Case ID**: {case_id}\n"
            f"**Evidence file**: {evidence_path}\n"
            f"**Detected type**: {evidence_type.value}\n"
            f"**Investigation started**: {datetime.now(timezone.utc).isoformat()}\n\n"
            f"Conduct a thorough investigation. Follow the methodology in your instructions. "
            f"Use the record_finding tool for every significant finding. "
            f"When you're done, provide a final summary of the investigation.\n\n"
            f"Remember:\n"
            f"- Start with triage (identify the system)\n"
            f"- Follow evidence chains (don't just run every tool blindly)\n"
            f"- Cross-validate important findings with multiple tools\n"
            f"- Record findings with proper confidence levels\n"
            f"- Separate observation from interpretation\n"
            f"- End with a narrative: what happened, what evidence supports it, what's uncertain"
        )

    def _capture_findings(self, final_message) -> list[dict]:
        """Extract recorded findings from the tool_runner conversation."""
        findings = []
        # The tool_runner returns the final message, but findings are
        # recorded via the record_finding tool during the conversation.
        # We capture them by inspecting tool calls.
        for block in final_message.content:
            if hasattr(block, "text"):
                # The final text contains Claude's summary
                pass
        return findings

    def run(self, evidence_path: str, case_id: str = "CASE-001",
            max_iterations: int = 30, stream: bool = False) -> dict:
        """Run a full investigation.

        Args:
            evidence_path: Path to evidence file
            case_id: Case identifier
            max_iterations: Max tool-call iterations (safety limit)
            stream: Whether to stream output

        Returns:
            dict with: summary (str), model, iterations, duration_ms
        """
        task = self._build_task_message(evidence_path, case_id)
        start_time = time.monotonic()

        print(f"[FIND EVIL] Starting investigation: {case_id}")
        print(f"[FIND EVIL] Evidence: {evidence_path}")
        print(f"[FIND EVIL] Model: {self.model}")
        print(f"[FIND EVIL] Max iterations: {max_iterations}")
        print(f"{'=' * 60}")
        print()

        runner = self.client.beta.messages.tool_runner(
            model=self.model,
            max_tokens=8192,
            system=INVESTIGATOR_SYSTEM_PROMPT,
            tools=ALL_TOOLS,
            messages=[{"role": "user", "content": task}],
            max_iterations=max_iterations,
        )

        if stream:
            final_message = None
            iteration = 0
            for stream_response in runner:
                iteration += 1
                print(f"[FIND EVIL] Iteration {iteration}...")
                for event in stream_response:
                    if hasattr(event, "type"):
                        if event.type == "content_block_start":
                            if hasattr(event.content_block, "name"):
                                print(f"  Tool call: {event.content_block.name}")
                        elif event.type == "content_block_delta":
                            if hasattr(event.delta, "text"):
                                sys.stdout.write(event.delta.text)
                                sys.stdout.flush()
                final_message = stream_response.get_final_message()
            print()
        else:
            final_message = runner.until_done()

        duration_ms = (time.monotonic() - start_time) * 1000

        # Extract the final text summary
        summary = ""
        for block in final_message.content:
            if hasattr(block, "text"):
                summary += block.text

        print()
        print(f"{'=' * 60}")
        print(f"[FIND EVIL] Investigation complete")
        print(f"[FIND EVIL] Duration: {duration_ms/1000:.1f}s")
        print(f"[FIND EVIL] Stop reason: {final_message.stop_reason}")
        print(f"{'=' * 60}")
        print()
        print(summary)

        return {
            "summary": summary,
            "case_id": case_id,
            "evidence_path": evidence_path,
            "model": self.model,
            "duration_ms": round(duration_ms, 2),
            "stop_reason": final_message.stop_reason,
            "usage": {
                "input_tokens": final_message.usage.input_tokens,
                "output_tokens": final_message.usage.output_tokens,
            },
        }


def main():
    parser = argparse.ArgumentParser(
        description="FIND EVIL! LLM-driven forensic investigation agent"
    )
    parser.add_argument("evidence", help="Path to evidence file")
    parser.add_argument("--case", default="CASE-001", help="Case ID")
    parser.add_argument("--model", default="claude-sonnet-4-20250514",
                        help="Claude model to use")
    parser.add_argument("--max-iterations", type=int, default=30,
                        help="Max tool-call iterations")
    parser.add_argument("--stream", action="store_true",
                        help="Stream output as it's generated")
    parser.add_argument("--json", action="store_true",
                        help="Output result as JSON")
    args = parser.parse_args()

    investigator = Investigator(model=args.model)
    result = investigator.run(
        args.evidence,
        case_id=args.case,
        max_iterations=args.max_iterations,
        stream=args.stream,
    )

    if args.json:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
