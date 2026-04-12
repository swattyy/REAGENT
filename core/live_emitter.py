"""Shared findings sink for the live dashboard.

Both the coordinator (playbook-driven) and the MCP `emit_finding` tool
(LLM-driven) append to ``live/live_findings.json`` through this module.
Before it existed, only the MCP tool wrote to the dashboard file, so
coordinator-driven runs produced an empty dashboard even when they found
real evidence.

Write path is best-effort: callers wrap `record_finding` in try/except so
a dashboard glitch never aborts an investigation.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

LIVE_FINDINGS_PATH = Path(__file__).parent.parent / "live" / "live_findings.json"


def record_finding(
    title: str,
    confidence: str,
    observation: str,
    interpretation: str,
    tools_used: str = "",
) -> dict:
    """Append a finding to the live dashboard file.

    Returns a status dict mirroring the old MCP `emit_finding` contract so
    the MCP tool can forward it unchanged.
    """
    finding = {
        "title": title,
        "confidence": confidence,
        "observation": observation,
        "interpretation": interpretation,
        "tools_used": tools_used,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }

    try:
        LIVE_FINDINGS_PATH.parent.mkdir(exist_ok=True)
        if LIVE_FINDINGS_PATH.exists():
            with open(LIVE_FINDINGS_PATH) as f:
                findings = json.load(f)
        else:
            findings = []
        findings.append(finding)
        with open(LIVE_FINDINGS_PATH, "w") as f:
            json.dump(findings, f, indent=2)
    except Exception as e:
        return {"error": f"Failed to write finding: {e}"}

    return {
        "status": "recorded",
        "finding_index": len(findings),
        "title": title,
        "confidence": confidence,
    }


def reset_live_findings() -> None:
    """Truncate the live findings file to an empty list.

    Called at the start of each investigation so a fresh case doesn't
    stack on top of the previous run's findings. Missing file is fine.
    """
    try:
        LIVE_FINDINGS_PATH.parent.mkdir(exist_ok=True)
        with open(LIVE_FINDINGS_PATH, "w") as f:
            json.dump([], f)
    except Exception:
        pass
