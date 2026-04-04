"""Self-correction engine for forensic tool failures.

When a tool returns empty or error results, this module decides
whether to retry with an alternative approach. This is the #1
judging criterion (autonomous execution + self-correction).
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ToolResult:
    tool: str
    args: dict
    stdout: str
    stderr: str
    return_code: int


VOLATILITY_FALLBACKS: dict[str, list[str]] = {
    "windows.pslist": ["windows.psscan", "windows.pstree"],
    "windows.psscan": ["windows.pslist"],
    "windows.netscan": ["windows.netstat"],
    "windows.netstat": ["windows.netscan"],
    "windows.dlllist": ["windows.modules", "windows.modscan"],
    "windows.modules": ["windows.modscan"],
    "windows.svcscan": ["windows.handles"],
    "windows.filescan": ["windows.dumpfiles"],
}


def should_retry(result: ToolResult) -> bool:
    """Decide if a tool result warrants retrying with an alternative.

    Returns True if:
    - stdout is empty or whitespace-only
    - return code is non-zero
    - stdout contains only headers (no data rows)
    """
    if result.return_code != 0:
        return True

    stdout = result.stdout.strip()
    if not stdout:
        return True

    lines = [l for l in stdout.split("\n") if l.strip()]
    if len(lines) <= 2:
        return True

    return False


def get_alternative_approach(result: ToolResult) -> dict | None:
    """Suggest an alternative tool/args when the current approach fails.

    Returns a dict with 'tool' and 'args' keys, or None if no alternative.
    """
    if result.tool == "volatility_run":
        plugin = result.args.get("plugin", "")
        fallbacks = VOLATILITY_FALLBACKS.get(plugin, [])
        if fallbacks:
            new_args = dict(result.args)
            new_args["plugin"] = fallbacks[0]
            return {"tool": result.tool, "args": new_args}

    return None
