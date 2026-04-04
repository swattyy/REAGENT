"""LLM-driven investigation agent using OpenAI-compatible API.

Works with any OpenAI-compatible provider: OpenRouter, NVIDIA NIM,
Ollama, or direct OpenAI/Anthropic APIs.

Default: OpenRouter with NVIDIA Nemotron 3 Super 120B (free).

Usage:
    python -m agents.investigator /evidence/memory.img --case CASE-001

Env vars:
    OPENROUTER_API_KEY  — API key for OpenRouter
    OPENROUTER_BASE_URL — API base URL (default: https://openrouter.ai/api/v1)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from openai import OpenAI

from agents.prompts import INVESTIGATOR_SYSTEM_PROMPT
from agents.tools import (
    TOOL_SCHEMAS,
    TOOL_FUNCTIONS,
    get_findings,
    clear_findings,
)
from core.evidence import detect_evidence_type


DEFAULT_MODEL = "nvidia/nemotron-3-super-120b-a12b:free"


class Investigator:
    """LLM-driven forensic investigator.

    Uses the OpenAI-compatible chat completions API with tool calling
    to let the LLM autonomously investigate evidence.
    """

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str = DEFAULT_MODEL,
    ):
        self.client = OpenAI(
            api_key=api_key or os.environ.get("OPENROUTER_API_KEY"),
            base_url=base_url or os.environ.get(
                "OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"
            ),
        )
        self.model = model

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
            f"When you're done, provide a final summary.\n\n"
            f"Key guidance:\n"
            f"- Start with triage (psscan for processes, netscan for connections)\n"
            f"- Use search_evidence_strings to hunt for C2 domains, encoded commands, credentials\n"
            f"- Decode any base64 PowerShell payloads you find\n"
            f"- Cross-validate findings with multiple tools\n"
            f"- Record findings with proper confidence levels\n"
            f"- Build a narrative: what happened, what evidence supports it, what's uncertain"
        )

    def _execute_tool_call(self, tool_call) -> str:
        """Execute a single tool call and return the result."""
        fn_name = tool_call.function.name
        try:
            args = json.loads(tool_call.function.arguments)
        except json.JSONDecodeError:
            return f"Error: Invalid JSON arguments: {tool_call.function.arguments[:200]}"

        fn = TOOL_FUNCTIONS.get(fn_name)
        if not fn:
            return f"Error: Unknown tool '{fn_name}'"

        try:
            result = fn(**args)
            # Truncate very large results to stay within context
            if len(result) > 15000:
                result = result[:15000] + "\n\n[OUTPUT TRUNCATED — use more specific queries]"
            return result
        except Exception as e:
            return f"Error executing {fn_name}: {e}"

    def run(
        self,
        evidence_path: str,
        case_id: str = "CASE-001",
        max_iterations: int = 40,
    ) -> dict:
        """Run a full investigation.

        The LLM autonomously calls tools in a loop until it produces
        a final text response (no more tool calls) or hits the iteration limit.
        """
        clear_findings()
        task = self._build_task_message(evidence_path, case_id)
        start_time = time.monotonic()

        print(f"[FIND EVIL] Starting investigation: {case_id}")
        print(f"[FIND EVIL] Evidence: {evidence_path}")
        print(f"[FIND EVIL] Model: {self.model}")
        print(f"[FIND EVIL] Max iterations: {max_iterations}")
        print(f"{'=' * 60}")
        print()

        messages = [
            {"role": "system", "content": INVESTIGATOR_SYSTEM_PROMPT},
            {"role": "user", "content": task},
        ]

        iteration = 0
        total_input_tokens = 0
        total_output_tokens = 0
        recent_errors: dict[str, int] = {}  # track repeated failures

        while iteration < max_iterations:
            iteration += 1
            print(f"[Iteration {iteration}] Calling {self.model}...")

            try:
                response = self.client.chat.completions.create(
                    model=self.model,
                    messages=messages,
                    tools=TOOL_SCHEMAS,
                    tool_choice="auto",
                    max_tokens=4096,
                    temperature=0.1,
                )
            except Exception as e:
                print(f"[ERROR] API call failed: {e}")
                break

            # Track token usage
            if response.usage:
                total_input_tokens += response.usage.prompt_tokens or 0
                total_output_tokens += response.usage.completion_tokens or 0

            message = response.choices[0].message

            # Check if the LLM is done (no tool calls = final response)
            if not message.tool_calls:
                print(f"\n[FIND EVIL] LLM finished after {iteration} iterations")
                final_text = message.content or ""
                messages.append({"role": "assistant", "content": final_text})
                break

            # Process tool calls
            # Add the assistant message with tool calls to history
            messages.append(message.model_dump(exclude_none=True))

            for tool_call in message.tool_calls:
                fn_name = tool_call.function.name
                try:
                    args_preview = json.loads(tool_call.function.arguments)
                    args_short = {k: (v[:60] + "..." if isinstance(v, str) and len(v) > 60 else v)
                                  for k, v in args_preview.items()}
                except Exception:
                    args_short = tool_call.function.arguments[:100]

                print(f"  -> {fn_name}({json.dumps(args_short, default=str)})")

                # Check for repeated failures on same call
                call_sig = f"{fn_name}:{json.dumps(args_short, sort_keys=True, default=str)}"
                if call_sig in recent_errors and recent_errors[call_sig] >= 2:
                    result = (
                        f"Error: This exact call has failed {recent_errors[call_sig]} times. "
                        f"Do NOT retry it. Try a different approach or tool instead."
                    )
                    print(f"     <- [BLOCKED — repeated failure, skipping]")
                else:
                    result = self._execute_tool_call(tool_call)
                    if result.startswith("Error"):
                        recent_errors[call_sig] = recent_errors.get(call_sig, 0) + 1

                # Show result preview
                preview = result[:150].replace("\n", " ")
                print(f"     <- {preview}...")

                messages.append({
                    "role": "tool",
                    "tool_call_id": tool_call.id,
                    "content": result,
                })

        else:
            print(f"\n[FIND EVIL] Hit iteration limit ({max_iterations})")
            final_text = "Investigation stopped: iteration limit reached."

        duration_ms = (time.monotonic() - start_time) * 1000
        findings = get_findings()

        # Extract final text
        if not final_text:
            # Get the last assistant message
            for msg in reversed(messages):
                if msg.get("role") == "assistant" and isinstance(msg.get("content"), str):
                    final_text = msg["content"]
                    break

        print()
        print(f"{'=' * 60}")
        print(f"[FIND EVIL] Investigation complete")
        print(f"[FIND EVIL] Duration: {duration_ms/1000:.1f}s")
        print(f"[FIND EVIL] Iterations: {iteration}")
        print(f"[FIND EVIL] Findings recorded: {len(findings)}")
        print(f"[FIND EVIL] Tokens: {total_input_tokens} in / {total_output_tokens} out")
        print(f"{'=' * 60}")
        print()
        print(final_text)

        result = {
            "summary": final_text,
            "findings": findings,
            "case_id": case_id,
            "evidence_path": evidence_path,
            "model": self.model,
            "iterations": iteration,
            "duration_ms": round(duration_ms, 2),
            "tokens": {
                "input": total_input_tokens,
                "output": total_output_tokens,
            },
        }

        # Auto-save report
        self._save_report(result, case_id)

        return result

    def _save_report(self, result: dict, case_id: str):
        """Save investigation results to the cases directory."""
        case_dir = Path(f"cases/{case_id}")
        case_dir.mkdir(parents=True, exist_ok=True)

        # Save findings JSON
        findings_path = case_dir / "findings.json"
        with open(findings_path, "w") as f:
            json.dump(result["findings"], f, indent=2)
        print(f"[FIND EVIL] Findings saved to {findings_path}")

        # Save full result
        result_path = case_dir / "investigation_result.json"
        with open(result_path, "w") as f:
            json.dump(result, f, indent=2, default=str)
        print(f"[FIND EVIL] Full result saved to {result_path}")

        # Save summary as markdown
        report_path = case_dir / "report.md"
        with open(report_path, "w") as f:
            f.write(f"# Investigation Report — {case_id}\n\n")
            f.write(f"**Evidence**: {result['evidence_path']}\n")
            f.write(f"**Model**: {result['model']}\n")
            f.write(f"**Duration**: {result['duration_ms']/1000:.1f}s\n")
            f.write(f"**Iterations**: {result['iterations']}\n\n")
            f.write("---\n\n")
            f.write(result["summary"])
            f.write("\n\n---\n\n## Structured Findings\n\n")
            for i, finding in enumerate(result["findings"], 1):
                f.write(f"### Finding {i}: {finding['title']}\n")
                f.write(f"**Confidence**: {finding['confidence']}\n\n")
                f.write(f"**Observation**: {finding['observation']}\n\n")
                f.write(f"**Interpretation**: {finding['interpretation']}\n\n")
                f.write(f"**Tools**: {finding['tools_used']}\n\n")
                if finding.get("supporting_evidence"):
                    f.write(f"**Supporting**: {finding['supporting_evidence']}\n\n")
                f.write("---\n\n")
        print(f"[FIND EVIL] Report saved to {report_path}")


def main():
    # Load .env file if present
    env_path = Path(__file__).parent.parent / ".env"
    if env_path.exists():
        for line in env_path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip())

    parser = argparse.ArgumentParser(
        description="FIND EVIL! — LLM-driven forensic investigation agent"
    )
    parser.add_argument("evidence", help="Path to evidence file")
    parser.add_argument("--case", default="CASE-001", help="Case ID")
    parser.add_argument(
        "--model", default=DEFAULT_MODEL,
        help=f"Model to use (default: {DEFAULT_MODEL})"
    )
    parser.add_argument(
        "--max-iterations", type=int, default=40,
        help="Max tool-call iterations (default: 40)"
    )
    parser.add_argument("--json", action="store_true", help="Output result as JSON")
    args = parser.parse_args()

    investigator = Investigator(model=args.model)
    result = investigator.run(
        args.evidence,
        case_id=args.case,
        max_iterations=args.max_iterations,
    )

    if args.json:
        print(json.dumps(result, indent=2, default=str))


if __name__ == "__main__":
    main()
