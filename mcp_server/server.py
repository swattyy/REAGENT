"""
FIND EVIL! — Custom MCP Server for SIFT Workstation Tools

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
from typing import Annotated, Literal

from mcp.server.fastmcp import FastMCP
from pydantic import Field

from guardrails import safe_exec, validate_evidence_path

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
    output_format: Annotated[Literal["json", "csv", "text"], Field(description="Output format")] = "json",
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

    return result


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
    return result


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
    return result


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
    # Truncate large binary output
    if len(result.get("stdout", "")) > 50000:
        result["stdout"] = result["stdout"][:50000] + "\n[TRUNCATED — output exceeded 50KB]"
        result["truncated"] = True
    return result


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
    return result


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

    # Truncate if too many events
    lines = result.get("stdout", "").split("\n")
    if len(lines) > max_events:
        result["stdout"] = "\n".join(lines[:max_events])
        result["truncated"] = True
        result["total_lines"] = len(lines)
        result["returned_lines"] = max_events

    return result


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
    return result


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
    args = ["-r", pcap_path, "-Y", display_filter, "-c", str(max_packets)]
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
    return result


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
    return result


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
    return result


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
    # Truncate large output
    if len(result.get("stdout", "")) > 100000:
        result["stdout"] = result["stdout"][:100000] + "\n[TRUNCATED]"
        result["truncated"] = True
    return result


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
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    mcp.run(transport="stdio")
