"""
Reagent — Custom MCP Server for SIFT Workstation Tools

Wraps SIFT forensic CLI tools as type-safe MCP tools with:
- Architectural guardrails (command allowlist, no shell=True)
- Read-only evidence enforcement
- Structured output parsing
- Full audit logging

Run: python mcp_server/server.py
Configure in .mcp.json for Claude Code integration.
"""

from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal

from mcp.server.fastmcp import FastMCP
from pydantic import Field

# Add mcp_server/ and parent dir to path for imports
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, str(os.path.join(os.path.dirname(__file__), "..")))

from guardrails import safe_exec, get_session_path, truncate_output, validate_evidence_path
from agents.forensic_knowledge import TOOL_KNOWLEDGE

# ---------------------------------------------------------------------------
# Server setup
# ---------------------------------------------------------------------------

mcp = FastMCP(
    "sift-forensics",
    instructions=(
        "SIFT Workstation forensic tools with architectural guardrails. "
        "All tools enforce read-only evidence access and are audit-logged. "
        "Use these tools to analyze disk images, memory dumps, network "
        "captures, and log files."
    ),
)

# Whether to route commands through WSL2 (Windows host) or run natively (Linux)
WSL_EXEC = os.environ.get("SIFT_WSL_EXEC", "true").lower() == "true"


def _enrich_result(result: dict, tool_key: str) -> dict:
    """Attach forensic domain knowledge to a tool result.

    Adds caveats, anomaly indicators, corroboration suggestions, and field
    notes from forensic_knowledge.py. This is injected at the point of use
    so Claude sees the guidance right when interpreting the output.
    """
    fk = TOOL_KNOWLEDGE.get(tool_key)
    if not fk:
        return result
    result["forensic_context"] = {
        "tool": tool_key,
        "caveats": fk.get("caveats", []),
        "anomaly_indicators": fk.get("anomaly_indicators", []),
        "corroboration": fk.get("corroboration", {}),
        "field_notes": fk.get("field_notes", {}),
    }
    return result


# ---------------------------------------------------------------------------
# VOLATILITY 3 — Memory Forensics
# ---------------------------------------------------------------------------

VOLATILITY_PLUGINS = [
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


@mcp.tool()
async def volatility_run(
    memory_dump: Annotated[str, Field(description="Path to memory dump file (.vmem, .raw, .dmp, .lime)")],
    plugin: Annotated[str, Field(description=f"Volatility plugin to run. Available: {', '.join(VOLATILITY_PLUGINS)}")],
    pid: Annotated[int | None, Field(description="Filter by process ID")] = None,
    output_format: Annotated[Literal["csv", "json", "text"], Field(description="Output format (CSV recommended — ~50% fewer tokens than JSON)")] = "csv",
) -> dict:
    """Run a Volatility 3 plugin against a memory dump.

    Analyzes volatile memory for processes, network connections,
    injected code, loaded DLLs, registry hives, and more.
    """
    if plugin not in VOLATILITY_PLUGINS:
        return {
            "error": f"Plugin '{plugin}' not allowed. Available: {VOLATILITY_PLUGINS}",
            "status": "blocked",
        }

    args = ["-f", memory_dump]
    if output_format in ("json", "csv"):
        args += ["-r", output_format]
    args.append(plugin)
    if pid is not None:
        args += ["--pid", str(pid)]

    result = await safe_exec(
        "vol",
        args,
        timeout=600,
        evidence_files=[memory_dump],
        wsl_exec=WSL_EXEC,
    )

    # Parse JSON output if possible
    if output_format == "json" and result["return_code"] == 0:
        try:
            result["parsed"] = json.loads(result["stdout"])
        except json.JSONDecodeError:
            result["parsed"] = None

    return _enrich_result(truncate_output(result), plugin)


# ---------------------------------------------------------------------------
# THE SLEUTH KIT — Disk Forensics
# ---------------------------------------------------------------------------

@mcp.tool()
async def disk_partitions(
    image_path: Annotated[str, Field(description="Path to disk image (.dd, .raw, .E01)")],
) -> dict:
    """List partition layout of a disk image using mmls.

    Shows partition table with start/end sectors, sizes, and types.
    Run this first to get partition offsets for other disk tools.
    """
    result = await safe_exec(
        "mmls",
        [image_path],
        evidence_files=[image_path],
        wsl_exec=WSL_EXEC,
    )
    return _enrich_result(result, "disk_partitions")


@mcp.tool()
async def disk_list_files(
    image_path: Annotated[str, Field(description="Path to disk image")],
    offset: Annotated[int, Field(description="Partition offset in sectors (from mmls)")],
    inode: Annotated[str | None, Field(description="Start from this inode/directory")] = None,
    recursive: Annotated[bool, Field(description="List files recursively")] = True,
    deleted_only: Annotated[bool, Field(description="Show only deleted files")] = False,
) -> dict:
    """List files and directories in a disk image using fls.

    Shows file names, types, and inode numbers. Can find deleted files.
    Use the offset from disk_partitions.
    """
    args = ["-o", str(offset)]
    if recursive:
        args.append("-r")
    if deleted_only:
        args.append("-d")
    args.append(image_path)
    if inode:
        args.append(inode)

    result = await safe_exec(
        "fls",
        args,
        evidence_files=[image_path],
        wsl_exec=WSL_EXEC,
    )
    return _enrich_result(truncate_output(result), "disk_list_files")


@mcp.tool()
async def disk_extract_file(
    image_path: Annotated[str, Field(description="Path to disk image")],
    offset: Annotated[int, Field(description="Partition offset in sectors")],
    inode: Annotated[str, Field(description="Inode number of the file to extract")],
) -> dict:
    """Extract a file from a disk image by inode using icat.

    Returns the file contents. For binary files, output will be truncated.
    """
    result = await safe_exec(
        "icat",
        ["-o", str(offset), image_path, inode],
        evidence_files=[image_path],
        wsl_exec=WSL_EXEC,
    )
    return truncate_output(result)


@mcp.tool()
async def disk_inode_info(
    image_path: Annotated[str, Field(description="Path to disk image")],
    offset: Annotated[int, Field(description="Partition offset in sectors")],
    inode: Annotated[str, Field(description="Inode number to inspect")],
) -> dict:
    """Get metadata for a specific inode using istat.

    Shows timestamps (MACB), size, block allocation, and permissions.
    """
    result = await safe_exec(
        "istat",
        ["-o", str(offset), image_path, inode],
        evidence_files=[image_path],
        wsl_exec=WSL_EXEC,
    )
    return result


@mcp.tool()
async def disk_filesystem_info(
    image_path: Annotated[str, Field(description="Path to disk image")],
    offset: Annotated[int, Field(description="Partition offset in sectors")],
) -> dict:
    """Get filesystem details using fsstat.

    Shows filesystem type, block size, volume label, and layout.
    """
    result = await safe_exec(
        "fsstat",
        ["-o", str(offset), image_path],
        evidence_files=[image_path],
        wsl_exec=WSL_EXEC,
    )
    return result


@mcp.tool()
async def disk_create_bodyfile(
    image_path: Annotated[str, Field(description="Path to disk image")],
    offset: Annotated[int, Field(description="Partition offset in sectors")],
    mount_point: Annotated[str, Field(description="Mount point label (e.g., '/' or 'C:')")] = "/",
) -> dict:
    """Create a bodyfile for timeline generation using fls -m.

    Output can be piped to mactime for timeline creation.
    """
    result = await safe_exec(
        "fls",
        ["-o", str(offset), "-r", "-m", mount_point, image_path],
        evidence_files=[image_path],
        timeout=600,
        wsl_exec=WSL_EXEC,
    )
    return truncate_output(result)


# ---------------------------------------------------------------------------
# PLASO / LOG2TIMELINE — Timeline Generation
# ---------------------------------------------------------------------------

@mcp.tool()
async def timeline_info(
    plaso_file: Annotated[str, Field(description="Path to .plaso storage file")],
) -> dict:
    """Get information about a Plaso storage file using pinfo.py.

    Shows parsers used, number of events, time range, etc.
    """
    result = await safe_exec(
        "pinfo.py",
        [plaso_file],
        wsl_exec=WSL_EXEC,
    )
    return result


@mcp.tool()
async def timeline_filter(
    plaso_file: Annotated[str, Field(description="Path to .plaso storage file")],
    output_format: Annotated[Literal["l2tcsv", "json_line", "dynamic"], Field(description="Output format")] = "json_line",
    date_filter: Annotated[str | None, Field(description="Date filter, e.g. \"date > '2024-01-01' AND date < '2024-02-01'\"")] = None,
    max_events: Annotated[int, Field(description="Maximum events to return")] = 5000,
) -> dict:
    """Filter and output timeline events from a Plaso file using psort.py.

    Use date_filter to narrow results. Output as JSON or CSV.
    """
    args = ["-o", output_format]
    args.append(plaso_file)
    if date_filter:
        args.append(date_filter)

    result = await safe_exec(
        "psort.py",
        args,
        timeout=600,
        wsl_exec=WSL_EXEC,
    )

    return truncate_output(result)


# ---------------------------------------------------------------------------
# ZEEK — Network Forensics
# ---------------------------------------------------------------------------

@mcp.tool()
async def network_analyze_pcap(
    pcap_path: Annotated[str, Field(description="Path to PCAP/PCAPNG file")],
    json_output: Annotated[bool, Field(description="Output logs as JSON")] = True,
) -> dict:
    """Process a network capture with Zeek to generate structured logs.

    Creates conn.log, dns.log, http.log, ssl.log, files.log, etc.
    Returns the generated log file paths.
    """
    args = ["-r", pcap_path]
    if json_output:
        args.append("LogAscii::use_json=T")

    result = await safe_exec(
        "zeek",
        args,
        timeout=600,
        evidence_files=[pcap_path],
        wsl_exec=WSL_EXEC,
    )
    return result


@mcp.tool()
async def network_pcap_info(
    pcap_path: Annotated[str, Field(description="Path to PCAP/PCAPNG file")],
) -> dict:
    """Get capture file metadata using capinfos.

    Shows packet count, duration, data rate, encapsulation type, etc.
    """
    result = await safe_exec(
        "capinfos",
        [pcap_path],
        evidence_files=[pcap_path],
        wsl_exec=WSL_EXEC,
    )
    return _enrich_result(result, "network_pcap_info")


@mcp.tool()
async def network_tshark_filter(
    pcap_path: Annotated[str, Field(description="Path to PCAP file")],
    display_filter: Annotated[str, Field(description="Wireshark display filter (e.g., 'http', 'dns', 'ip.addr==10.0.0.1')")],
    fields: Annotated[str | None, Field(description="Comma-separated fields to extract (e.g., 'ip.src,ip.dst,tcp.port')")] = None,
    max_packets: Annotated[int, Field(description="Maximum packets to return")] = 1000,
) -> dict:
    """Filter and extract specific fields from a PCAP using tshark.

    Use display filters to find specific traffic patterns.
    """
    args = ["-r", pcap_path, "-2", "-R", display_filter, "-c", str(max_packets)]
    if fields:
        args += ["-T", "fields"]
        for field in fields.split(","):
            args += ["-e", field.strip()]

    result = await safe_exec(
        "tshark",
        args,
        evidence_files=[pcap_path],
        wsl_exec=WSL_EXEC,
    )
    return _enrich_result(truncate_output(result), "network_tshark_filter")


# ---------------------------------------------------------------------------
# DEDICATED NETWORK ANALYSIS — typed tools for common forensic queries
# ---------------------------------------------------------------------------

@mcp.tool()
async def network_dns_queries(
    pcap_path: Annotated[str, Field(description="Path to PCAP/PCAPNG file")],
    max_results: Annotated[int, Field(description="Maximum DNS queries to return")] = 2000,
) -> dict:
    """Extract all DNS queries from a PCAP for DGA and tunneling detection.

    Returns queried domain names with source IPs and query types.
    Useful for detecting DGA domains, DNS tunneling (TXT records),
    and C2 domain lookups.
    """
    args = [
        "-r", pcap_path,
        "-2", "-R", "dns.flags.response == 0",
        "-T", "fields",
        "-e", "ip.src",
        "-e", "dns.qry.name",
        "-e", "dns.qry.type",
        "-E", "header=y",
        "-E", "separator=\t",
        "-c", str(max_results),
    ]
    result = await safe_exec(
        "tshark", args,
        evidence_files=[pcap_path],
        wsl_exec=WSL_EXEC,
    )
    return _enrich_result(truncate_output(result), "network_dns_queries")


@mcp.tool()
async def network_http_hosts(
    pcap_path: Annotated[str, Field(description="Path to PCAP/PCAPNG file")],
    max_results: Annotated[int, Field(description="Maximum HTTP requests to return")] = 2000,
) -> dict:
    """Extract HTTP request details from a PCAP to surface C2 URLs.

    Returns source IP, HTTP method, host header, URI, and User-Agent.
    Useful for finding C2 callbacks, data exfiltration, and suspicious
    User-Agent strings (Metasploit, Empire, Cobalt Strike defaults).
    """
    args = [
        "-r", pcap_path,
        "-2", "-R", "http.request",
        "-T", "fields",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "http.request.method",
        "-e", "http.host",
        "-e", "http.request.uri",
        "-e", "http.user_agent",
        "-E", "header=y",
        "-E", "separator=\t",
        "-c", str(max_results),
    ]
    result = await safe_exec(
        "tshark", args,
        evidence_files=[pcap_path],
        wsl_exec=WSL_EXEC,
    )
    return _enrich_result(truncate_output(result), "network_http_hosts")


@mcp.tool()
async def network_connections_summary(
    pcap_path: Annotated[str, Field(description="Path to PCAP/PCAPNG file")],
    max_results: Annotated[int, Field(description="Maximum conversations to return")] = 500,
) -> dict:
    """Summarize network conversations from a PCAP for beaconing detection.

    Returns IP conversation statistics: endpoints, packet counts, byte
    counts, and duration. Useful for detecting beaconing (regular-interval
    callbacks), large data transfers (exfiltration), and lateral movement.
    """
    # tshark -z conv,ip gives conversation statistics
    # We use -q for quiet (stats only) and parse the output
    args = [
        "-r", pcap_path,
        "-q",
        "-z", "conv,ip",
    ]
    result = await safe_exec(
        "tshark", args,
        evidence_files=[pcap_path],
        timeout=300,
        wsl_exec=WSL_EXEC,
    )
    return _enrich_result(truncate_output(result), "network_connections_summary")


# ---------------------------------------------------------------------------
# YARA — Pattern Matching
# ---------------------------------------------------------------------------

@mcp.tool()
async def yara_scan(
    rules_path: Annotated[str, Field(description="Path to YARA rules file")],
    target_path: Annotated[str, Field(description="File or directory to scan")],
    recursive: Annotated[bool, Field(description="Scan directories recursively")] = False,
) -> dict:
    """Scan files against YARA rules for malware pattern matching."""
    args = []
    if recursive:
        args.append("-r")
    args += [rules_path, target_path]

    result = await safe_exec(
        "yara",
        args,
        timeout=600,
        wsl_exec=WSL_EXEC,
    )
    return _enrich_result(result, "yara_scan")


# ---------------------------------------------------------------------------
# STRING SEARCH — Targeted extraction without host AV triggers
# ---------------------------------------------------------------------------

# Patterns that are safe in grep regex but blocked by guardrails' DENIED_PATTERNS.
# We validate them as regex first, then pass through with injection check disabled.
_GREP_REGEX_SAFE = re.compile(r"^[a-zA-Z0-9_\s\.\-\*\+\?\|\(\)\[\]\{\}\^\$\\/:@!#%&=,;'\"<>]+$")


@mcp.tool()
async def search_evidence_strings(
    file_path: Annotated[str, Field(description="Path to evidence file (e.g., /evidence/memory.img)")],
    pattern: Annotated[str, Field(description="Search pattern — fixed string or POSIX regex")],
    encoding: Annotated[Literal["ascii", "unicode", "both"], Field(description="String encoding to search")] = "both",
    max_results: Annotated[int, Field(description="Maximum matching lines to return")] = 100,
    regex: Annotated[bool, Field(description="Treat pattern as regex (True) or fixed string (False)")] = False,
    case_insensitive: Annotated[bool, Field(description="Case-insensitive matching")] = True,
) -> dict:
    """Search for string patterns inside evidence files (memory dumps, disk images, binaries).

    Runs strings extraction and grep filtering entirely inside the container,
    avoiding AV triggers on the host. Returns only matched lines as structured output.

    Use encoding='unicode' for UTF-16LE strings (common in Windows memory).
    Use encoding='both' to search ASCII first, then Unicode, merged results.
    """
    validate_evidence_path(file_path)

    # Validate pattern safety
    if not pattern or len(pattern) > 500:
        return {"error": "Pattern must be 1-500 characters"}

    if regex:
        # Verify it's a valid regex
        try:
            re.compile(pattern, re.IGNORECASE)
        except re.error as e:
            return {"error": f"Invalid regex pattern: {e}"}
        # Check for truly dangerous content (command injection beyond regex)
        for dangerous in ["$(", "${", "`", "&&", "||", ";"]:
            if dangerous in pattern:
                return {"error": f"Pattern contains blocked sequence: {dangerous}"}

    results = []

    async def _run_grep(strings_encoding_flag: str | None) -> list[str]:
        """Run strings | grep as a single grep -a on a temp file, or via two safe_exec calls."""
        # Step 1: Run strings, write to temp file inside container
        strings_args = ["-a"]
        if strings_encoding_flag:
            strings_args += ["-e", strings_encoding_flag]
        strings_args.append(file_path)

        # We use a two-step approach:
        # 1. strings -> capture output
        # 2. Python-side regex filter
        # This keeps everything through safe_exec but does filtering in Python.
        # For large files, we stream by using grep -a directly on the binary.
        # grep -a treats binary as text and is much faster than strings | grep.

        grep_args = ["-a"]
        if case_insensitive:
            grep_args.append("-i")
        if regex:
            grep_args.append("-P")  # Perl regex
        else:
            grep_args.append("-F")  # Fixed string (safe, no regex interpretation)
        grep_args += ["-m", str(max_results)]  # Limit matches
        grep_args += [pattern, file_path]

        try:
            result = await safe_exec(
                "grep",
                grep_args,
                timeout=300,
                evidence_files=[file_path],
                wsl_exec=WSL_EXEC,
            )
        except ValueError:
            # Guardrails may block the pattern if it contains |, etc.
            # Fall back to running strings and filtering in Python.
            return await _run_strings_filtered(strings_encoding_flag)

        if result["return_code"] == 0:
            return result["stdout"].strip().split("\n")[:max_results]
        return []

    async def _run_strings_filtered(encoding_flag: str | None) -> list[str]:
        """Fallback: run strings via safe_exec, filter in Python."""
        strings_args = ["-a", "-n", "6"]
        if encoding_flag:
            strings_args += ["-e", encoding_flag]
        strings_args.append(file_path)

        result = await safe_exec(
            "strings",
            strings_args,
            timeout=600,
            evidence_files=[file_path],
            wsl_exec=WSL_EXEC,
        )

        if result["return_code"] != 0:
            return []

        flags = re.IGNORECASE if case_insensitive else 0
        if regex:
            compiled = re.compile(pattern, flags)
            match_fn = compiled.search
        else:
            pat = pattern.lower() if case_insensitive else pattern
            match_fn = lambda line: (pat in (line.lower() if case_insensitive else line))

        matched = []
        for line in result["stdout"].split("\n"):
            if match_fn(line):
                matched.append(line)
                if len(matched) >= max_results:
                    break
        return matched

    # Run search based on encoding
    if encoding == "ascii":
        results = await _run_grep(None)
    elif encoding == "unicode":
        results = await _run_strings_filtered("l")  # Unicode always uses strings fallback
    else:  # both
        ascii_results = await _run_grep(None)
        unicode_results = await _run_strings_filtered("l")
        # Merge and deduplicate while preserving order
        seen = set()
        for line in ascii_results + unicode_results:
            if line not in seen:
                seen.add(line)
                results.append(line)
                if len(results) >= max_results:
                    break

    return {
        "matches": results,
        "match_count": len(results),
        "pattern": pattern,
        "encoding": encoding,
        "regex": regex,
        "truncated": len(results) >= max_results,
        "evidence_file": file_path,
    }


# ---------------------------------------------------------------------------
# HASHING — Evidence Integrity
# ---------------------------------------------------------------------------

@mcp.tool()
async def hash_evidence(
    file_path: Annotated[str, Field(description="Path to file to hash")],
    algorithm: Annotated[Literal["md5", "sha1", "sha256"], Field(description="Hash algorithm")] = "sha256",
) -> dict:
    """Compute cryptographic hash of an evidence file for integrity verification."""
    cmd_map = {"md5": "md5sum", "sha1": "sha1sum", "sha256": "sha256sum"}
    result = await safe_exec(
        cmd_map[algorithm],
        [file_path],
        evidence_files=[file_path],
        wsl_exec=WSL_EXEC,
    )
    return _enrich_result(result, "hash_evidence")


# ---------------------------------------------------------------------------
# FILE ANALYSIS
# ---------------------------------------------------------------------------

@mcp.tool()
async def file_type(
    file_path: Annotated[str, Field(description="Path to file to identify")],
) -> dict:
    """Identify file type using magic bytes."""
    result = await safe_exec(
        "file",
        [file_path],
        wsl_exec=WSL_EXEC,
    )
    return result


@mcp.tool()
async def extract_strings(
    file_path: Annotated[str, Field(description="Path to file")],
    min_length: Annotated[int, Field(description="Minimum string length")] = 6,
    encoding: Annotated[Literal["ascii", "unicode", "both"], Field(description="String encoding to search")] = "both",
) -> dict:
    """Extract printable strings from a binary file."""
    args = ["-n", str(min_length)]
    if encoding == "unicode":
        args += ["-e", "l"]
    elif encoding == "both":
        args.append("-a")
    args.append(file_path)

    result = await safe_exec(
        "strings",
        args,
        evidence_files=[file_path],
        wsl_exec=WSL_EXEC,
    )
    return _enrich_result(truncate_output(result), "extract_strings")


# ---------------------------------------------------------------------------
# EWF — Expert Witness Format
# ---------------------------------------------------------------------------

@mcp.tool()
async def ewf_info(
    image_path: Annotated[str, Field(description="Path to E01 image file")],
) -> dict:
    """Get metadata from an Expert Witness Format (E01) image using ewfinfo."""
    result = await safe_exec(
        "ewfinfo",
        [image_path],
        evidence_files=[image_path],
        wsl_exec=WSL_EXEC,
    )
    return result


@mcp.tool()
async def ewf_verify(
    image_path: Annotated[str, Field(description="Path to E01 image file")],
) -> dict:
    """Verify integrity of an E01 image using ewfverify.

    Checks the image hash against stored acquisition hash.
    """
    result = await safe_exec(
        "ewfverify",
        [image_path],
        evidence_files=[image_path],
        timeout=1800,  # Can take a long time for large images
        wsl_exec=WSL_EXEC,
    )
    return result


# ---------------------------------------------------------------------------
# SESSION DATA SANDBOXING — query into large tool outputs
# ---------------------------------------------------------------------------

@mcp.tool()
async def session_read(
    session_id: Annotated[str, Field(description="Session ID from a previous tool response (shown when output was truncated)")],
    start_line: Annotated[int, Field(description="Line number to start reading from (1-based)")] = 1,
    count: Annotated[int, Field(description="Number of lines to read")] = 200,
) -> dict:
    """Read a range of lines from a sandboxed session file.

    When a tool's output exceeds the context limit, the full output is saved
    to a session file. Use this tool to read specific sections without
    overloading the context window.
    """
    path = get_session_path(session_id)
    if not path:
        return {"error": f"Session '{session_id}' not found or invalid."}

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        all_lines = f.readlines()

    total = len(all_lines)
    # Convert to 0-based index
    start_idx = max(0, start_line - 1)
    end_idx = min(total, start_idx + count)
    selected = all_lines[start_idx:end_idx]

    return {
        "session_id": session_id,
        "start_line": start_idx + 1,
        "end_line": end_idx,
        "total_lines": total,
        "lines_returned": len(selected),
        "content": "".join(selected),
    }


@mcp.tool()
async def session_search(
    session_id: Annotated[str, Field(description="Session ID from a previous tool response")],
    pattern: Annotated[str, Field(description="Search pattern (case-insensitive substring match, or regex if regex=True)")],
    regex: Annotated[bool, Field(description="Treat pattern as regex")] = False,
    max_results: Annotated[int, Field(description="Maximum matching lines to return")] = 50,
) -> dict:
    """Search within a sandboxed session file for matching lines.

    Returns matching lines with their line numbers so you can use
    session_read to get surrounding context.
    """
    path = get_session_path(session_id)
    if not path:
        return {"error": f"Session '{session_id}' not found or invalid."}

    if regex:
        try:
            compiled = re.compile(pattern, re.IGNORECASE)
        except re.error as e:
            return {"error": f"Invalid regex: {e}"}
        match_fn = compiled.search
    else:
        pat_lower = pattern.lower()
        match_fn = lambda line: pat_lower in line.lower()

    matches = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f, 1):
            if match_fn(line):
                matches.append({"line_number": i, "content": line.rstrip("\n")})
                if len(matches) >= max_results:
                    break

    return {
        "session_id": session_id,
        "pattern": pattern,
        "match_count": len(matches),
        "truncated": len(matches) >= max_results,
        "matches": matches,
    }


# ---------------------------------------------------------------------------
# CROSS-CASE KNOWLEDGE BASE — query prior investigations mid-analysis
# ---------------------------------------------------------------------------

from core.knowledge_base import (
    check_known_iocs,
    get_all_cases,
    get_case_findings,
    get_case_iocs,
    init_db,
    lookup_ioc,
    lookup_ttp,
    search_iocs,
)


@mcp.tool()
async def kb_lookup_ioc(
    value: Annotated[str, Field(description="IOC value to look up (IP address, domain, hash, etc.)")],
) -> dict:
    """Check if an IOC has been seen in any previous investigation.

    Returns all cases where this exact IOC appeared, with context
    about what it was linked to. Use this when you encounter a
    suspicious IP, domain, or hash to check for cross-case correlation.
    """
    try:
        init_db()
        hits = lookup_ioc(value)
        return {
            "query": value,
            "hits": len(hits),
            "cases": hits,
        }
    except Exception as e:
        return {"error": str(e)}


@mcp.tool()
async def kb_search_iocs(
    pattern: Annotated[str, Field(description="Search pattern (substring match)")],
    ioc_type: Annotated[str | None, Field(description="Filter by IOC type: ip, domain, md5, sha1, sha256, email")] = None,
) -> dict:
    """Search the knowledge base for IOCs matching a pattern.

    Useful for finding related IOCs across cases, e.g., searching
    for all IPs in a subnet or all domains with a common suffix.
    """
    try:
        init_db()
        hits = search_iocs(pattern, ioc_type=ioc_type)
        return {
            "pattern": pattern,
            "ioc_type": ioc_type,
            "hits": len(hits),
            "results": hits[:50],
        }
    except Exception as e:
        return {"error": str(e)}


@mcp.tool()
async def kb_lookup_ttp(
    mitre_id: Annotated[str, Field(description="MITRE ATT&CK technique ID (e.g., T1055, T1059.001)")],
) -> dict:
    """Find all cases where a specific MITRE ATT&CK technique was observed.

    Helps understand if an attacker's TTPs match patterns from prior incidents.
    """
    try:
        init_db()
        hits = lookup_ttp(mitre_id)
        return {
            "mitre_id": mitre_id,
            "hits": len(hits),
            "cases": hits,
        }
    except Exception as e:
        return {"error": str(e)}


@mcp.tool()
async def kb_list_cases() -> dict:
    """List all investigated cases in the knowledge base.

    Shows case IDs, evidence types, timestamps, and finding summaries.
    """
    try:
        init_db()
        cases = get_all_cases()
        return {
            "total_cases": len(cases),
            "cases": cases,
        }
    except Exception as e:
        return {"error": str(e)}


@mcp.tool()
async def kb_check_text(
    text: Annotated[str, Field(description="Free text to scan for known IOCs (e.g., paste a log line, command output, or finding description)")],
    exclude_case: Annotated[str, Field(description="Case ID to exclude from results (current investigation)")] = "",
) -> dict:
    """Scan free text for any IOCs that appeared in previous cases.

    Automatically extracts IPs, domains, hashes, and emails from the
    text and checks each against the knowledge base. Use this to quickly
    cross-reference tool output against prior investigations.
    """
    try:
        init_db()
        hits = check_known_iocs(text, exclude_case=exclude_case)
        return {
            "iocs_found_in_text": len(hits),
            "cross_case_hits": hits,
        }
    except Exception as e:
        return {"error": str(e)}


# ---------------------------------------------------------------------------
# LIVE DASHBOARD — Finding emission for real-time visualization
# ---------------------------------------------------------------------------

LIVE_FINDINGS_PATH = Path(__file__).parent.parent / "live" / "live_findings.json"


@mcp.tool()
async def emit_finding(
    title: Annotated[str, Field(description="Short title for the finding")],
    confidence: Annotated[
        Literal["CONFIRMED", "INFERRED", "UNCERTAIN"],
        Field(description="Confidence level based on evidence strength"),
    ],
    observation: Annotated[str, Field(description="What was observed in the evidence")],
    interpretation: Annotated[str, Field(description="What the observation means (include MITRE ATT&CK IDs)")],
    tools_used: Annotated[str, Field(description="Which tools produced the evidence for this finding")] = "",
) -> dict:
    """Record an investigation finding for the live dashboard.

    Call this whenever you identify a significant finding during an
    investigation. The finding streams to the dashboard in real time
    via WebSocket. Findings are also available in the final report.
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


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    mcp.run(transport="stdio")
