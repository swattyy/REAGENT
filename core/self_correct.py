"""Self-correction engine for forensic tool failures.

Three-tier retry strategy:
  Tier 1: Same plugin, different output format (e.g., json→text)
  Tier 2: Fallback plugin (e.g., pslist→psscan for DKOM evasion)
  Tier 3: Alternative approach (e.g., strings search instead of structured plugin)

This is the #1 judging criterion (autonomous execution + self-correction).
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ToolResult:
    tool: str
    args: dict
    stdout: str
    stderr: str
    return_code: int
    retry_tier: int = 0  # 0=original, 1/2/3=retry tier


# ---------------------------------------------------------------------------
# Tier 2: Plugin fallback mappings
# ---------------------------------------------------------------------------

VOLATILITY_FALLBACKS: dict[str, list[str]] = {
    "windows.pslist": ["windows.psscan", "windows.pstree"],
    "windows.psscan": ["windows.pslist"],
    "windows.pstree": ["windows.pslist", "windows.psscan"],
    "windows.netscan": ["windows.netstat"],
    "windows.netstat": ["windows.netscan"],
    "windows.dlllist": ["windows.modules", "windows.modscan"],
    "windows.modules": ["windows.modscan"],
    "windows.modscan": ["windows.modules"],
    "windows.svcscan": ["windows.handles"],
    "windows.handles": ["windows.svcscan"],
    "windows.filescan": ["windows.dumpfiles"],
    "windows.envars": ["windows.cmdline"],
    "windows.cmdline": ["windows.envars"],
    "windows.registry.printkey": ["windows.registry.hivelist"],
    "windows.registry.hivelist": ["windows.registry.printkey"],
    "windows.driverscan": ["windows.modules"],
    "windows.info": ["windows.pslist"],  # If info fails, try pslist to confirm dump is readable
}

# ---------------------------------------------------------------------------
# Tier 3: Alternative approach mappings
# When structured plugins fail entirely, try raw search approaches.
# ---------------------------------------------------------------------------

ALTERNATIVE_APPROACHES: dict[str, dict] = {
    "windows.pslist": {
        "tool": "search_evidence_strings",
        "args": {"pattern": "svchost|explorer|lsass|csrss|services", "regex": True, "encoding": "unicode"},
        "reason": "Process listing plugins failed; falling back to string search for known process names",
    },
    "windows.psscan": {
        "tool": "search_evidence_strings",
        "args": {"pattern": "svchost|explorer|lsass|csrss|services", "regex": True, "encoding": "unicode"},
        "reason": "Process scanning failed; searching memory for process name strings",
    },
    "windows.netscan": {
        "tool": "search_evidence_strings",
        "args": {"pattern": r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", "regex": True, "encoding": "both"},
        "reason": "Network scan plugins failed; searching memory for IP address patterns",
    },
    "windows.cmdline": {
        "tool": "search_evidence_strings",
        "args": {"pattern": "powershell|cmd.exe|wscript|cscript|mshta|certutil", "regex": True, "encoding": "unicode"},
        "reason": "Cmdline plugin failed; searching for known command interpreter strings",
    },
    "windows.malfind": {
        "tool": "search_evidence_strings",
        "args": {"pattern": "MZ|This program cannot", "regex": False, "encoding": "ascii"},
        "reason": "Malfind failed; searching for PE header signatures in memory",
    },
    "windows.malware.malfind.Malfind": {
        "tool": "search_evidence_strings",
        "args": {"pattern": "MZ|This program cannot", "regex": False, "encoding": "ascii"},
        "reason": "Malfind failed; searching for PE header signatures in memory",
    },
    "windows.dlllist": {
        "tool": "search_evidence_strings",
        "args": {"pattern": r"\.dll", "regex": True, "encoding": "unicode"},
        "reason": "DLL listing failed; searching memory for .dll references",
    },
}

# ---------------------------------------------------------------------------
# Output validators — detect when output is technically "success" but useless
# ---------------------------------------------------------------------------

EXPECTED_MIN_ROWS: dict[str, int] = {
    "windows.pslist": 5,   # Windows always has >5 processes
    "windows.psscan": 5,
    "windows.pstree": 3,
    "windows.netscan": 1,
    "windows.dlllist": 3,
    "windows.svcscan": 3,
    "windows.registry.hivelist": 2,
}


def _count_data_rows(stdout: str) -> int:
    """Count non-empty, non-header lines in tool output."""
    lines = [l for l in stdout.strip().split("\n") if l.strip()]
    if not lines:
        return 0
    # Skip header line(s) — Vol3 outputs 1-2 header lines
    return max(0, len(lines) - 2)


def _detect_symbol_error(stderr: str) -> bool:
    """Check if Volatility failed due to missing symbol tables."""
    indicators = [
        "symbol table requirement",
        "unsatisfied requirement",
        "no suitable address space",
        "unable to validate",
        "this is not a valid",
    ]
    return any(ind in stderr.lower() for ind in indicators)


def _detect_empty_but_valid(result: ToolResult) -> bool:
    """Detect when Vol3 returns rc=0 but suspiciously few results."""
    if result.tool != "volatility_run":
        return False
    plugin = result.args.get("plugin", "")
    min_rows = EXPECTED_MIN_ROWS.get(plugin)
    if min_rows is None:
        return False
    return _count_data_rows(result.stdout) < min_rows


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def should_retry(result: ToolResult) -> tuple[bool, str]:
    """Decide if a tool result warrants retrying with an alternative.

    Returns (should_retry, reason) tuple.
    """
    if result.return_code != 0:
        if _detect_symbol_error(result.stderr):
            return True, "Symbol table error — dump may need different profile or ISF files"
        return True, f"Non-zero return code: {result.return_code}"

    stdout = result.stdout.strip()
    if not stdout:
        return True, "Empty output"

    lines = [l for l in stdout.split("\n") if l.strip()]
    if len(lines) <= 2:
        return True, "Output contains only headers, no data rows"

    if _detect_empty_but_valid(result):
        plugin = result.args.get("plugin", "")
        expected = EXPECTED_MIN_ROWS.get(plugin, 0)
        actual = _count_data_rows(result.stdout)
        return True, f"Suspiciously few results ({actual} rows, expected >={expected})"

    return False, ""


def get_tier1_retry(result: ToolResult) -> dict | None:
    """Tier 1: Try same plugin with different output format."""
    if result.tool != "volatility_run":
        return None

    current_format = None
    args_list = result.args.get("_raw_args", [])
    for i, arg in enumerate(args_list):
        if arg == "-r" and i + 1 < len(args_list):
            current_format = args_list[i + 1]

    if current_format == "json":
        new_args = dict(result.args)
        new_args["output_format"] = "text"
        return {"tool": result.tool, "args": new_args, "tier": 1,
                "reason": "JSON output failed; retrying with text format"}
    elif current_format == "csv":
        new_args = dict(result.args)
        new_args["output_format"] = "json"
        return {"tool": result.tool, "args": new_args, "tier": 1,
                "reason": "CSV output failed; retrying with JSON format"}

    return None


def get_tier2_retry(result: ToolResult) -> dict | None:
    """Tier 2: Try a fallback plugin."""
    if result.tool != "volatility_run":
        return None

    plugin = result.args.get("plugin", "")
    fallbacks = VOLATILITY_FALLBACKS.get(plugin, [])
    if fallbacks:
        new_args = dict(result.args)
        new_args["plugin"] = fallbacks[0]
        return {"tool": result.tool, "args": new_args, "tier": 2,
                "reason": f"Plugin {plugin} failed; trying fallback {fallbacks[0]}"}

    return None


def get_tier3_retry(result: ToolResult) -> dict | None:
    """Tier 3: Try a completely different approach (e.g., string search)."""
    if result.tool != "volatility_run":
        return None

    plugin = result.args.get("plugin", "")
    alt = ALTERNATIVE_APPROACHES.get(plugin)
    if alt:
        return {"tool": alt["tool"], "args": dict(alt["args"]), "tier": 3,
                "reason": alt["reason"]}

    return None


def get_alternative_approach(result: ToolResult) -> dict | None:
    """Get the next retry option based on current retry tier.

    Escalates through tiers: 1 → 2 → 3 → None.
    """
    current_tier = result.retry_tier

    if current_tier == 0:
        # First failure — try tier 1 (format change), skip to tier 2 if unavailable
        return get_tier1_retry(result) or get_tier2_retry(result)
    elif current_tier == 1:
        # Tier 1 failed — try tier 2 (fallback plugin)
        return get_tier2_retry(result)
    elif current_tier == 2:
        # Tier 2 failed — try tier 3 (alternative approach)
        return get_tier3_retry(result)

    # Tier 3 failed — no more options
    return None
