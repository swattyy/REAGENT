"""Forensic tool definitions for the investigation agent.

Tools execute inside a Docker container running SIFT forensic tools.
Each tool returns enriched output with forensic domain knowledge.

Two modes:
- OpenAI-compatible function calling (for OpenRouter/Nemotron/any LLM)
- Direct Python calls (for the playbook-based coordinator)
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import time
from datetime import datetime, timezone

from mcp_server.guardrails import get_audit_logger
from agents.forensic_knowledge import enrich_tool_response

# ---------------------------------------------------------------------------
# Docker execution config
# ---------------------------------------------------------------------------
def _get_container_name() -> str:
    """Get the Docker container name, resolving lazily so .env is loaded first."""
    name = os.environ.get("SIFT_DOCKER_CONTAINER", "")
    if name:
        return name
    # Auto-detect: find a running container with the sift image
    try:
        result = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}", "-f", "ancestor=find-evil-sift"],
            capture_output=True, text=True, timeout=5,
        )
        if result.stdout.strip():
            return result.stdout.strip().split("\n")[0]
    except Exception:
        pass
    # Fallback: try to find ANY running container with find-evil or sift in the name
    try:
        result = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}"],
            capture_output=True, text=True, timeout=5,
        )
        for name in result.stdout.strip().split("\n"):
            if "sift" in name.lower() or "evil" in name.lower() or "epic" in name.lower():
                return name
    except Exception:
        pass
    return "find-evil-sift"  # last resort default


def _docker_exec(cmd_list: list[str], timeout: int = 300) -> dict:
    """Execute a command inside the SIFT Docker container.

    Returns dict with stdout, stderr, return_code, duration_ms.
    """
    container = _get_container_name()
    full_cmd = ["docker", "exec", container] + cmd_list
    start = time.monotonic()
    try:
        proc = subprocess.run(
            full_cmd, capture_output=True, timeout=timeout, text=True
        )
        duration_ms = (time.monotonic() - start) * 1000
        return {
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "return_code": proc.returncode,
            "duration_ms": round(duration_ms, 2),
        }
    except subprocess.TimeoutExpired:
        duration_ms = (time.monotonic() - start) * 1000
        return {
            "stdout": "",
            "stderr": f"Timed out after {timeout}s",
            "return_code": -1,
            "duration_ms": round(duration_ms, 2),
        }


def _docker_exec_shell(shell_cmd: str, timeout: int = 300) -> dict:
    """Execute a shell command inside Docker (for pipes, etc.).

    Uses bash -c so pipes and redirects work inside the container.
    """
    return _docker_exec(["bash", "-c", shell_cmd], timeout=timeout)


def _validate_pattern(pattern: str):
    """Validate a search pattern for shell safety."""
    if not pattern or len(pattern) > 500:
        raise ValueError("Pattern must be 1-500 characters")
    for dangerous in ["$(", "${", "`", "&&", "||", ";", "\n"]:
        if dangerous in pattern:
            raise ValueError(f"Pattern contains blocked sequence: {dangerous}")


def _run_tool(tool_key: str, cmd_list: list[str],
              evidence_files: list[str] | None = None,
              timeout: int = 300) -> str:
    """Execute a forensic tool and return enriched output.

    Routes through Docker, audit-logs the call, and enriches with
    forensic domain knowledge.
    """
    result = _docker_exec(cmd_list, timeout=timeout)
    stdout = result["stdout"]
    stderr = result["stderr"]
    rc = result["return_code"]

    # Audit log
    try:
        audit = get_audit_logger()
        audit.log_tool_call(
            command=cmd_list[0] if cmd_list else "unknown",
            args=cmd_list[1:],
            return_code=rc,
            duration_ms=result["duration_ms"],
            stdout_preview=stdout[:2000],
            stderr_preview=stderr[:2000],
            evidence_hashes={},
        )
    except Exception:
        pass  # Don't fail tools on audit errors

    if rc != 0 and not stdout.strip():
        return f"Error (rc={rc}): {stderr[:2000]}"

    return enrich_tool_response(tool_key, stdout, rc)


# ═══════════════════════════════════════════════════════════════════════════
# TOOL IMPLEMENTATIONS (called by the LLM tool-calling loop)
# ═══════════════════════════════════════════════════════════════════════════

def volatility_run(memory_dump: str, plugin: str, pid: int = 0) -> str:
    """Run a Volatility 3 memory forensics plugin."""
    ALLOWED = [
        "windows.pslist", "windows.pstree", "windows.psscan",
        "windows.cmdline", "windows.netscan", "windows.netstat",
        "windows.malfind", "windows.dlllist", "windows.modules",
        "windows.modscan", "windows.handles", "windows.svcscan",
        "windows.filescan", "windows.dumpfiles", "windows.vadinfo",
        "windows.registry.hivelist", "windows.registry.printkey",
        "windows.driverscan", "windows.envars", "windows.getsids",
        "windows.privileges", "windows.timeliner",
        "linux.pslist", "linux.pstree", "linux.bash",
        "linux.check_afinfo", "linux.check_modules", "linux.lsmod",
        "linux.proc.maps", "linux.sockstat",
    ]
    if plugin not in ALLOWED:
        return f"Error: Plugin '{plugin}' not in allowed list."

    # Plugins that do NOT support --pid filtering
    NO_PID_FILTER = {
        "windows.netscan", "windows.netstat", "windows.modscan",
        "windows.modules", "windows.filescan", "windows.registry.hivelist",
        "windows.registry.printkey", "windows.driverscan", "windows.timeliner",
    }

    cmd = ["vol", "-q", "-f", memory_dump, plugin]
    if pid and plugin not in NO_PID_FILTER:
        cmd += ["--pid", str(pid)]
    elif pid and plugin in NO_PID_FILTER:
        # Run without --pid and note the limitation
        pass

    return _run_tool(plugin, cmd, evidence_files=[memory_dump], timeout=600)


def search_evidence_strings(file_path: str, pattern: str,
                             encoding: str = "both",
                             max_results: int = 100) -> str:
    """Search for string patterns inside evidence files."""
    _validate_pattern(pattern)
    # Shell-escape single quotes in pattern
    safe_pattern = pattern.replace("'", "'\\''")
    results = []

    if encoding in ("ascii", "both"):
        r = _docker_exec_shell(
            f"strings -a '{file_path}' | grep -iF -m {max_results} '{safe_pattern}'",
            timeout=300,
        )
        if r["stdout"].strip():
            results.extend(r["stdout"].strip().split("\n"))

    if encoding in ("unicode", "both"):
        remaining = max_results - len(results)
        if remaining > 0:
            r = _docker_exec_shell(
                f"strings -a -el '{file_path}' | grep -iF -m {remaining} '{safe_pattern}'",
                timeout=300,
            )
            if r["stdout"].strip():
                results.extend(r["stdout"].strip().split("\n"))

    # Deduplicate preserving order
    seen = set()
    unique = []
    for line in results:
        if line not in seen:
            seen.add(line)
            unique.append(line)
            if len(unique) >= max_results:
                break

    output = f"Found {len(unique)} matches for '{pattern}':\n\n"
    output += "\n".join(unique)

    return enrich_tool_response("search_evidence_strings", output, 0)


def decode_base64(encoded_string: str, text_encoding: str = "utf-16-le") -> str:
    """Decode a base64-encoded string (e.g., PowerShell -EncodedCommand)."""
    try:
        decoded_bytes = base64.b64decode(encoded_string)
        decoded_text = decoded_bytes.decode(text_encoding, errors="replace")
        return f"Decoded ({text_encoding}):\n{decoded_text}"
    except Exception as e:
        return f"Decode failed: {e}"


def hash_evidence(file_path: str, algorithm: str = "sha256") -> str:
    """Compute cryptographic hash of an evidence file."""
    cmd_map = {"md5": "md5sum", "sha1": "sha1sum", "sha256": "sha256sum"}
    if algorithm not in cmd_map:
        return f"Error: Unknown algorithm '{algorithm}'. Use: md5, sha1, sha256"
    return _run_tool("hash_evidence", [cmd_map[algorithm], file_path],
                     evidence_files=[file_path])


def yara_scan(rules_path: str, target_path: str) -> str:
    """Scan files against YARA rules for malware pattern matching."""
    return _run_tool("yara_scan", ["yara", rules_path, target_path], timeout=600)


def file_type(file_path: str) -> str:
    """Identify a file's type using magic bytes."""
    return _run_tool("file_type", ["file", file_path])


def record_finding(title: str, description: str, confidence: str,
                    observation: str, interpretation: str,
                    tools_used: str, supporting_evidence: str = "") -> str:
    """Record an investigation finding. Called by the LLM during investigation."""
    if confidence not in ("CONFIRMED", "INFERRED", "UNCERTAIN"):
        return "Error: confidence must be CONFIRMED, INFERRED, or UNCERTAIN"

    # Store in the global findings list (set by the investigator before running)
    finding = {
        "title": title,
        "description": description,
        "confidence": confidence,
        "observation": observation,
        "interpretation": interpretation,
        "tools_used": tools_used,
        "supporting_evidence": supporting_evidence,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    _FINDINGS_STORE.append(finding)

    # Also write to live dashboard file
    try:
        live_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "live", "live_findings.json")
        with open(live_path, "w") as f:
            json.dump(_FINDINGS_STORE, f, indent=2)
    except Exception:
        pass

    return f"Finding recorded: [{confidence}] {title}"


# Global findings store — set/read by the investigator
_FINDINGS_STORE: list[dict] = []


def get_findings() -> list[dict]:
    return list(_FINDINGS_STORE)


def clear_findings():
    _FINDINGS_STORE.clear()


# ═══════════════════════════════════════════════════════════════════════════
# OPENAI-COMPATIBLE TOOL SCHEMAS (for function calling)
# ═══════════════════════════════════════════════════════════════════════════

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "volatility_run",
            "description": (
                "Run a Volatility 3 memory forensics plugin against a memory dump. "
                "Use windows.psscan for process listing (more reliable than pslist). "
                "Use windows.netscan for network connections. "
                "Use windows.malfind for injected code detection. "
                "Use windows.modscan for kernel modules."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "memory_dump": {
                        "type": "string",
                        "description": "Path to memory dump file (e.g., /evidence/base-file-memory.img)"
                    },
                    "plugin": {
                        "type": "string",
                        "description": "Volatility plugin. Key plugins: windows.psscan, windows.netscan, windows.malfind, windows.modscan, windows.cmdline, windows.dlllist, windows.svcscan, windows.registry.hivelist, windows.envars, windows.handles, windows.timeliner"
                    },
                    "pid": {
                        "type": "integer",
                        "description": "Filter by process ID (0 = all processes)",
                        "default": 0
                    },
                },
                "required": ["memory_dump", "plugin"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_evidence_strings",
            "description": (
                "Search for string patterns inside evidence files (memory dumps, disk images). "
                "This is your PRIMARY tool for finding IOCs: C2 domains, IP addresses, "
                "PowerShell encoded commands, plaintext credentials, Windows event logs, "
                "tool signatures (mimikatz, PowerView, Metasploit). "
                "Runs entirely inside the forensic container."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "file_path": {
                        "type": "string",
                        "description": "Path to evidence file"
                    },
                    "pattern": {
                        "type": "string",
                        "description": "Fixed string to search for (case-insensitive)"
                    },
                    "encoding": {
                        "type": "string",
                        "enum": ["ascii", "unicode", "both"],
                        "description": "ascii, unicode (for Windows artifacts like PowerShell/event logs), or both",
                        "default": "both"
                    },
                    "max_results": {
                        "type": "integer",
                        "description": "Maximum matching lines to return",
                        "default": 100
                    },
                },
                "required": ["file_path", "pattern"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "decode_base64",
            "description": (
                "Decode a base64-encoded string. Essential for PowerShell -EncodedCommand "
                "payloads which use UTF-16LE encoding. Use text_encoding='utf-16-le' for "
                "PowerShell commands."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "encoded_string": {
                        "type": "string",
                        "description": "The base64-encoded string to decode"
                    },
                    "text_encoding": {
                        "type": "string",
                        "enum": ["utf-16-le", "utf-8", "ascii"],
                        "description": "Text encoding of decoded bytes. Use utf-16-le for PowerShell.",
                        "default": "utf-16-le"
                    },
                },
                "required": ["encoded_string"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "hash_evidence",
            "description": "Compute SHA-256/MD5/SHA-1 hash of an evidence file for integrity verification.",
            "parameters": {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string", "description": "Path to file to hash"},
                    "algorithm": {
                        "type": "string", "enum": ["md5", "sha1", "sha256"],
                        "default": "sha256"
                    },
                },
                "required": ["file_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "yara_scan",
            "description": "Scan evidence file against YARA rules for malware signature detection.",
            "parameters": {
                "type": "object",
                "properties": {
                    "rules_path": {"type": "string", "description": "Path to YARA rules file (.yar)"},
                    "target_path": {"type": "string", "description": "File to scan"},
                },
                "required": ["rules_path", "target_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "record_finding",
            "description": (
                "Record a structured investigation finding. Call this for EVERY significant "
                "discovery. Separate OBSERVATION (raw evidence facts) from INTERPRETATION "
                "(what it means). Set confidence: CONFIRMED (2+ sources), INFERRED (logical "
                "from 1 source), UNCERTAIN (possible but unverified)."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Short finding title"},
                    "description": {"type": "string", "description": "Full description"},
                    "confidence": {
                        "type": "string",
                        "enum": ["CONFIRMED", "INFERRED", "UNCERTAIN"],
                    },
                    "observation": {"type": "string", "description": "What the raw evidence shows (facts only)"},
                    "interpretation": {"type": "string", "description": "What it likely means"},
                    "tools_used": {"type": "string", "description": "Comma-separated tools that produced this evidence"},
                    "supporting_evidence": {"type": "string", "description": "Other findings that corroborate this", "default": ""},
                },
                "required": ["title", "description", "confidence", "observation", "interpretation", "tools_used"],
            },
        },
    },
]

# Map function names to callables
TOOL_FUNCTIONS = {
    "volatility_run": volatility_run,
    "search_evidence_strings": search_evidence_strings,
    "decode_base64": decode_base64,
    "hash_evidence": hash_evidence,
    "yara_scan": yara_scan,
    "record_finding": record_finding,
}
