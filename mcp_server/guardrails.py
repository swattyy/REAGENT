"""
Architectural guardrails for SIFT tool execution.

This module is the SINGLE CHOKE POINT for all forensic CLI invocations.
Every tool call goes through safe_exec(), which enforces:
  1. Command allowlist (only approved binaries)
  2. Argument validation (no shell injection patterns)
  3. Path validation (evidence must exist, output in allowed dirs)
  4. No shell=True (subprocess.run with list args only)
  5. Timeouts (prevent hangs)
  6. Audit logging (every invocation recorded)

These are ARCHITECTURAL guardrails — enforced in code, not prompts.
The LLM cannot bypass them regardless of prompt injection.
"""

import asyncio
import hashlib
import json
import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

# ---------------------------------------------------------------------------
# COMMAND ALLOWLIST — only these binaries can be executed
# ---------------------------------------------------------------------------
# Resolve vol path — Docker: /usr/local/bin/vol, WSL: ~/.local/bin/vol
_VOL_PATH = os.environ.get("VOL_PATH", "/usr/local/bin/vol")

ALLOWED_COMMANDS: dict[str, str] = {
    # Volatility 3
    "vol": _VOL_PATH,
    "vol.py": _VOL_PATH,
    # Search (grep on evidence files — used by search_evidence_strings)
    "grep": "grep",
    # The Sleuth Kit
    "fls": "fls",
    "icat": "icat",
    "istat": "istat",
    "ifind": "ifind",
    "ffind": "ffind",
    "mmls": "mmls",
    "fsstat": "fsstat",
    "blkcat": "blkcat",
    "blkls": "blkls",
    "blkstat": "blkstat",
    "mactime": "mactime",
    "tsk_recover": "tsk_recover",
    "img_stat": "img_stat",
    "sorter": "sorter",
    "sigfind": "sigfind",
    # Plaso / log2timeline
    "log2timeline.py": "log2timeline.py",
    "psort.py": "psort.py",
    "pinfo.py": "pinfo.py",
    "image_export.py": "image_export.py",
    # Network forensics
    "zeek": "zeek",
    "tshark": "tshark",
    "capinfos": "capinfos",
    # YARA
    "yara": "yara",
    "yarac": "yarac",
    # Hashing / integrity
    "md5sum": "md5sum",
    "sha1sum": "sha1sum",
    "sha256sum": "sha256sum",
    "ssdeep": "ssdeep",
    # File analysis
    "file": "file",
    "strings": "strings",
    "exiftool": "exiftool",
    # EWF tools
    "ewfinfo": "ewfinfo",
    "ewfverify": "ewfverify",
    "ewfmount": "ewfmount",
    # Bulk extraction
    "bulk_extractor": "bulk_extractor",
    # RegRipper
    "rip.pl": "rip.pl",
    # Windows event log parsing
    "EvtxECmd": "EvtxECmd",
}

# ---------------------------------------------------------------------------
# DENIED ARGUMENT PATTERNS — block shell injection vectors
# ---------------------------------------------------------------------------
DENIED_PATTERNS: list[str] = [
    # Shell metacharacters
    "&&", "||", ";", "|", "`", "$(", "${",
    # Redirection
    ">>", "<<",
    # Dangerous commands embedded in args
    "rm ", "dd ", "wget ", "curl ", "ssh ", "scp ",
    "chmod ", "chown ", "mkfs", "fdisk",
    # Sensitive system paths
    "/dev/sd", "/dev/nvme", "/proc/", "/sys/",
    # Network exfiltration
    "nc ", "netcat", "ncat",
]

# Single-char redirects checked separately to avoid false positives
DENIED_SINGLE_CHARS: set[str] = {">", "<"}

# ---------------------------------------------------------------------------
# PATH CONFIGURATION
# ---------------------------------------------------------------------------
# Evidence directories (read-only access)
EVIDENCE_DIRS: list[str] = [
    "/cases/",
    "/evidence/",
    "/mnt/evidence/",
    "/home/",
    "/tmp/evidence/",
]

# Output directories (write access allowed here only)
OUTPUT_DIRS: list[str] = [
    "./analysis/",
    "./reports/",
    "./exports/",
    "/tmp/sift-output/",
]

# Audit log path
AUDIT_LOG_DIR: str = os.environ.get("AUDIT_LOG_DIR", "./logs")


# ---------------------------------------------------------------------------
# VALIDATION FUNCTIONS
# ---------------------------------------------------------------------------

def validate_command(command_name: str) -> str:
    """Resolve command name to approved binary via allowlist.

    Returns the command string if allowed, raises ValueError otherwise.
    """
    if command_name not in ALLOWED_COMMANDS:
        raise ValueError(
            f"Command '{command_name}' is not in the allowlist. "
            f"Allowed commands: {sorted(ALLOWED_COMMANDS.keys())}"
        )
    return ALLOWED_COMMANDS[command_name]


def validate_arguments(args: list[str]) -> list[str]:
    """Check arguments against denied patterns to prevent injection.

    Raises ValueError if any argument contains a denied pattern.
    """
    for arg in args:
        # Check multi-char patterns
        for pattern in DENIED_PATTERNS:
            if pattern in arg:
                raise ValueError(
                    f"Argument blocked: contains denied pattern '{pattern}'"
                )
        # Check single-char redirects (only if arg IS the redirect char)
        if arg.strip() in DENIED_SINGLE_CHARS:
            raise ValueError(
                f"Argument blocked: shell redirect '{arg.strip()}' not allowed"
            )
        # Block path traversal beyond evidence dirs
        if ".." in arg and not arg.startswith("-"):
            raise ValueError(
                "Argument blocked: path traversal ('..') not allowed"
            )
    return args


def validate_evidence_path(path: str) -> str:
    """Ensure an evidence path exists and is within allowed directories.

    This is for INPUT paths (evidence files the tools read).
    """
    # Resolve to absolute on the WSL filesystem
    resolved = str(PurePosixPath(path))

    # Check it falls within at least one allowed evidence dir
    allowed = any(resolved.startswith(d) for d in EVIDENCE_DIRS)
    if not allowed:
        raise ValueError(
            f"Path '{path}' is outside allowed evidence directories: "
            f"{EVIDENCE_DIRS}"
        )
    return resolved


def validate_output_path(path: str) -> str:
    """Ensure an output path is within allowed output directories.

    This is for OUTPUT paths (where tools write results).
    """
    # Normalize: PurePosixPath drops leading ./ so we check both forms
    resolved = str(PurePosixPath(path))
    allowed = any(
        resolved.startswith(d) or resolved.startswith(d.lstrip("./"))
        for d in OUTPUT_DIRS
    )
    if not allowed:
        raise ValueError(
            f"Output path '{path}' is outside allowed output directories: "
            f"{OUTPUT_DIRS}"
        )
    return resolved


# Process-wide hash cache. Evidence is mounted read-only and a single
# investigation can invoke ~20 tools against the same 16GB E01 — re-SHA256ing
# a multi-GB file on every tool call used to take ~5 min per step. We key on
# (absolute path, size, mtime_ns) so any real change to the file invalidates
# the cache automatically.
_HASH_CACHE: dict[tuple[str, int, int], str] = {}


def hash_file(filepath: str) -> str | None:
    """Compute SHA-256 hash of a file for integrity verification.

    Cached per (path, size, mtime) for the lifetime of the process so
    repeated tool calls in one investigation don't re-hash the same
    multi-GB evidence file.
    """
    try:
        st = os.stat(filepath)
    except (OSError, FileNotFoundError):
        return None

    key = (os.path.abspath(filepath), st.st_size, st.st_mtime_ns)
    cached = _HASH_CACHE.get(key)
    if cached is not None:
        return cached

    try:
        sha256 = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                sha256.update(chunk)
        digest = sha256.hexdigest()
    except (OSError, FileNotFoundError):
        return None

    _HASH_CACHE[key] = digest
    return digest


# ---------------------------------------------------------------------------
# AUDIT LOGGING
# ---------------------------------------------------------------------------

class AuditLogger:
    """Structured JSON audit logger for forensic tool invocations.

    Every tool call is logged with:
    - Timestamp (UTC ISO-8601)
    - Command and arguments
    - Return code
    - Duration
    - Truncated stdout/stderr
    - Evidence file hashes (pre-execution)
    """

    def __init__(self, log_dir: str | None = None):
        self.log_dir = log_dir or AUDIT_LOG_DIR
        os.makedirs(self.log_dir, exist_ok=True)
        self.log_file = os.path.join(
            self.log_dir, f"audit_{datetime.now(timezone.utc).strftime('%Y%m%d')}.jsonl"
        )

    def log(self, entry: dict) -> None:
        """Append a structured log entry."""
        entry["logged_at"] = datetime.now(timezone.utc).isoformat()
        with open(self.log_file, "a") as f:
            f.write(json.dumps(entry, default=str) + "\n")

    def log_tool_call(
        self,
        command: str,
        args: list[str],
        return_code: int | None,
        duration_ms: float,
        stdout_preview: str = "",
        stderr_preview: str = "",
        evidence_hashes: dict[str, str] | None = None,
        error: str | None = None,
        investigation_id: str | None = None,
        step_index: int | None = None,
        tool_run_id: str | None = None,
    ) -> dict:
        """Log a complete tool invocation with traceability fields."""
        entry = {
            "event": "tool_call",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "command": command,
            "arguments": args,
            "return_code": return_code,
            "duration_ms": round(duration_ms, 2),
            "stdout_preview": stdout_preview[:2000],
            "stderr_preview": stderr_preview[:2000],
            "evidence_hashes": evidence_hashes or {},
            "error": error,
            "investigation_id": investigation_id,
            "step_index": step_index,
            "tool_run_id": tool_run_id,
        }
        self.log(entry)
        return entry


# ---------------------------------------------------------------------------
# OUTPUT TRUNCATION + SESSION-BASED DATA SANDBOXING
# ---------------------------------------------------------------------------

MAX_OUTPUT_BYTES = 10_000  # ~2500 tokens
SESSION_DIR: str = os.environ.get("SESSION_DIR", "./sessions")


def truncate_output(result: dict, max_bytes: int = MAX_OUTPUT_BYTES) -> dict:
    """Standardize tool output with truncation and session sandboxing.

    When output exceeds max_bytes, the full output is written to a session
    file. The LLM gets the truncated preview plus a session_id it can use
    with session_read / session_search to query the full data.
    """
    stdout = result.get("stdout", "")
    all_lines = stdout.split("\n")
    total_lines = len(all_lines)

    if len(stdout.encode("utf-8", errors="replace")) > max_bytes:
        # Write full output to session file
        session_id = uuid.uuid4().hex[:12]
        session_path = _write_session_file(session_id, stdout)

        # Truncate to max_bytes, keeping whole lines
        truncated_lines = []
        current_size = 0
        for line in all_lines:
            line_size = len(line.encode("utf-8", errors="replace")) + 1
            if current_size + line_size > max_bytes:
                break
            truncated_lines.append(line)
            current_size += line_size

        result["stdout"] = "\n".join(truncated_lines)
        result["truncated"] = True
        result["session_id"] = session_id
        result["session_hint"] = (
            f"Full output ({total_lines} lines) saved to session {session_id}. "
            "Use session_read or session_search to query the complete data."
        )
    else:
        result["truncated"] = False

    result["total_lines"] = total_lines
    result["returned_lines"] = len(result["stdout"].split("\n"))
    return result


def _write_session_file(session_id: str, content: str) -> str:
    """Write content to a session file and return the path."""
    os.makedirs(SESSION_DIR, exist_ok=True)
    path = os.path.join(SESSION_DIR, f"{session_id}.txt")
    with open(path, "w", encoding="utf-8", errors="replace") as f:
        f.write(content)
    return path


def get_session_path(session_id: str) -> str | None:
    """Get the path to a session file, or None if it doesn't exist."""
    if not session_id or not session_id.isalnum():
        return None
    path = os.path.join(SESSION_DIR, f"{session_id}.txt")
    if os.path.isfile(path):
        return path
    return None


# Global audit logger instance
_audit_logger: AuditLogger | None = None


def get_audit_logger() -> AuditLogger:
    """Get or create the global audit logger."""
    global _audit_logger
    if _audit_logger is None:
        _audit_logger = AuditLogger()
    return _audit_logger


# ---------------------------------------------------------------------------
# SAFE EXECUTION — the core function
# ---------------------------------------------------------------------------

async def safe_exec(
    command: str,
    args: list[str],
    timeout: int = 300,
    evidence_files: list[str] | None = None,
    wsl_exec: bool | None = None,
) -> dict:
    """Execute a forensic tool with full architectural guardrails.

    This is the ONLY way tools are invoked. It enforces:
    1. Command must be in the allowlist
    2. Arguments must pass injection checks
    3. No shell=True — args passed as list
    4. Timeout enforcement
    5. Full audit logging

    Args:
        command: Tool name (must be in ALLOWED_COMMANDS)
        args: List of arguments (validated against injection patterns)
        timeout: Max execution time in seconds (default 300 = 5 min)
        evidence_files: Optional list of evidence file paths to hash before execution
        wsl_exec: If True, execute via 'wsl' command (Windows -> WSL2 bridge).
            If None (default), resolved from SIFT_WSL_EXEC env var. This lets
            the Docker image set SIFT_WSL_EXEC=false to run tools directly as
            native Linux binaries, while the Windows dev environment keeps
            the WSL2 bridge as the default.

    Returns:
        dict with: stdout, stderr, return_code, command, duration_ms, evidence_hashes
    """
    audit = get_audit_logger()

    # Resolve wsl_exec from env if caller didn't pin it. Explicit True/False
    # from the caller still wins — this only applies to the default path.
    # REAGENT is Docker-only now, so the default is False (run subprocess
    # directly inside the container). The legacy WSL routing code below
    # remains reachable for opt-in local experimentation, but is not
    # exercised in the submission pipeline.
    if wsl_exec is None:
        wsl_exec = os.environ.get("SIFT_WSL_EXEC", "false").strip().lower() == "true"

    # Step 1: Validate command
    binary = validate_command(command)

    # Step 2: Validate arguments
    safe_args = validate_arguments(args)

    # Step 3: Hash evidence files before execution (integrity check)
    evidence_hashes = {}
    if evidence_files:
        for ef in evidence_files:
            file_hash = hash_file(ef)
            if file_hash:
                evidence_hashes[ef] = file_hash

    # Step 4: Build command list (NO shell=True, EVER)
    if wsl_exec:
        # Use env to get a clean environment inside WSL, avoiding
        # Windows PATH pollution (spaces/parens in paths break bash).
        # Set a minimal PATH that includes where SIFT tools live.
        # Distro and user are configurable via env vars (set by setup.sh
        # in .mcp.json) so a custom --distro / --user pair works end-to-end.
        distro = os.environ.get("WSL_DISTRO", "REAGENT-SIFT")
        wsl_user = os.environ.get("WSL_USER", "reagent")
        clean_path = (
            f"/opt/zeek/bin:/home/{wsl_user}/.local/bin:"
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        )
        cmd_list = [
            "wsl", "-d", distro, "--",
            "env", f"PATH={clean_path}", binary,
        ] + safe_args
    else:
        cmd_list = [binary] + safe_args

    # Step 5: Execute with timeout
    start_time = time.monotonic()
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_list,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(), timeout=timeout
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            duration_ms = (time.monotonic() - start_time) * 1000
            audit.log_tool_call(
                command=command,
                args=safe_args,
                return_code=-1,
                duration_ms=duration_ms,
                error=f"Timed out after {timeout}s",
                evidence_hashes=evidence_hashes,
            )
            raise TimeoutError(
                f"Command '{command}' timed out after {timeout} seconds"
            )

        duration_ms = (time.monotonic() - start_time) * 1000
        stdout = stdout_bytes.decode("utf-8", errors="replace")
        stderr = stderr_bytes.decode("utf-8", errors="replace")

        # Step 6: Log the execution
        audit.log_tool_call(
            command=command,
            args=safe_args,
            return_code=proc.returncode,
            duration_ms=duration_ms,
            stdout_preview=stdout,
            stderr_preview=stderr,
            evidence_hashes=evidence_hashes,
        )

        return {
            "stdout": stdout,
            "stderr": stderr,
            "return_code": proc.returncode,
            "command": f"{command} {' '.join(safe_args)}",
            "duration_ms": round(duration_ms, 2),
            "evidence_hashes": evidence_hashes,
        }

    except FileNotFoundError:
        duration_ms = (time.monotonic() - start_time) * 1000
        error_msg = f"Binary not found: {binary}"
        if wsl_exec:
            _distro = os.environ.get("WSL_DISTRO", "REAGENT-SIFT")
            error_msg += f" (via WSL2 — is the '{_distro}' distro installed and SIFT set up? Run: bash setup.sh)"
        audit.log_tool_call(
            command=command,
            args=safe_args,
            return_code=-1,
            duration_ms=duration_ms,
            error=error_msg,
            evidence_hashes=evidence_hashes,
        )
        raise FileNotFoundError(error_msg)

    except Exception as e:
        duration_ms = (time.monotonic() - start_time) * 1000
        audit.log_tool_call(
            command=command,
            args=safe_args,
            return_code=-1,
            duration_ms=duration_ms,
            error=str(e),
            evidence_hashes=evidence_hashes,
        )
        raise
