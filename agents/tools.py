"""Forensic tool definitions for the Anthropic SDK tool_runner.

Each tool is decorated with @beta_tool so the SDK automatically
generates JSON Schema and handles the call/response loop.

All tools route through safe_exec (guardrails enforced) and return
enriched output with forensic domain knowledge.
"""
from __future__ import annotations

import asyncio
from anthropic import beta_tool
from anthropic.lib.tools import ToolError

from mcp_server.guardrails import safe_exec
from agents.forensic_knowledge import enrich_tool_response


# Whether to bridge through WSL (Windows host) or run natively (Docker/Linux)
import os
WSL_EXEC = os.environ.get("SIFT_WSL_EXEC", "false").lower() == "true"


def _run_sync(coro):
    """Run an async coroutine synchronously. Handles nested event loops."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor() as pool:
            return pool.submit(asyncio.run, coro).result()
    else:
        return asyncio.run(coro)


def _exec_tool(tool_key: str, binary: str, args: list[str],
               evidence_files: list[str] | None = None,
               timeout: int = 300) -> str:
    """Execute a forensic tool and return enriched output.

    This is the common path for all tools. Calls safe_exec,
    then wraps the result with forensic knowledge.
    """
    try:
        result = _run_sync(safe_exec(
            binary, args,
            timeout=timeout,
            evidence_files=evidence_files,
            wsl_exec=WSL_EXEC,
        ))
    except Exception as e:
        raise ToolError(f"Tool execution failed: {e}")

    stdout = result.get("stdout", "")
    stderr = result.get("stderr", "")
    rc = result.get("return_code", -1)

    if rc != 0 and not stdout.strip():
        raise ToolError(
            f"Tool returned error (rc={rc}).\n"
            f"stderr: {stderr[:2000]}"
        )

    return enrich_tool_response(tool_key, stdout, rc)


# ─── VOLATILITY 3: MEMORY FORENSICS ─────────────────────────────────────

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


@beta_tool
def volatility_run(memory_dump: str, plugin: str, pid: int = 0) -> str:
    """Run a Volatility 3 memory forensics plugin.

    Analyzes a memory dump for processes, network connections,
    injected code, loaded DLLs, registry hives, and more.

    Args:
        memory_dump: Path to memory dump file (.vmem, .raw, .img, .dmp, .lime)
        plugin: Volatility plugin name. Common plugins:
            - windows.pslist / windows.psscan / windows.pstree: Process listing
            - windows.cmdline: Process command line arguments
            - windows.netscan / windows.netstat: Network connections
            - windows.malfind: Detect injected code in processes
            - windows.dlllist: List loaded DLLs
            - windows.svcscan: Enumerate Windows services
            - windows.registry.hivelist: List registry hives
            - windows.registry.printkey: Read specific registry keys
            - windows.envars: Process environment variables
            - windows.handles: Open handles per process
            - windows.filescan: Scan for file objects in memory
            - windows.timeliner: Extract timestamps from memory artifacts
        pid: Optional process ID to filter results (0 = all processes)
    """
    if plugin not in VOLATILITY_PLUGINS:
        raise ToolError(f"Plugin '{plugin}' not in allowed list: {VOLATILITY_PLUGINS}")

    args = ["-q", "-f", memory_dump, plugin]
    if pid:
        args += ["--pid", str(pid)]

    return _exec_tool(plugin, "vol", args,
                       evidence_files=[memory_dump], timeout=600)


@beta_tool
def volatility_info(memory_dump: str) -> str:
    """Get OS identification info from a memory dump.

    Run this FIRST on any memory dump to identify the operating system,
    architecture, capture time, and kernel version. This determines
    which plugins to use (windows.* vs linux.*).

    Args:
        memory_dump: Path to memory dump file
    """
    return _exec_tool("windows.info", "vol",
                       ["-q", "-f", memory_dump, "windows.info"],
                       evidence_files=[memory_dump], timeout=300)


# ─── SLEUTH KIT: DISK FORENSICS ─────────────────────────────────────────

@beta_tool
def disk_partitions(image_path: str) -> str:
    """List partition layout of a disk image.

    Shows partition table with sector offsets, sizes, and types.
    Run this FIRST on any disk image to get partition offsets
    needed by other disk tools.

    Args:
        image_path: Path to disk image (.dd, .raw, .E01)
    """
    return _exec_tool("disk_partitions", "mmls", [image_path],
                       evidence_files=[image_path])


@beta_tool
def disk_list_files(image_path: str, offset: int, inode: str = "",
                    recursive: bool = True, deleted_only: bool = False) -> str:
    """List files and directories in a disk image partition.

    Shows file names, types, and inode numbers. Can find deleted files.
    Use the sector offset from disk_partitions.

    Args:
        image_path: Path to disk image
        offset: Partition sector offset (from disk_partitions output)
        inode: Start from this inode/directory (empty = root)
        recursive: List files recursively through subdirectories
        deleted_only: Show only deleted files (useful for finding hidden evidence)
    """
    args = ["-o", str(offset)]
    if recursive:
        args.append("-r")
    if deleted_only:
        args.append("-d")
    args.append(image_path)
    if inode:
        args.append(inode)

    return _exec_tool("disk_list_files", "fls", args,
                       evidence_files=[image_path], timeout=600)


@beta_tool
def disk_extract_file(image_path: str, offset: int, inode: str) -> str:
    """Extract a file from a disk image by its inode number.

    Returns the file contents. For binary files, output will be truncated.
    Get inode numbers from disk_list_files.

    Args:
        image_path: Path to disk image
        offset: Partition sector offset
        inode: Inode number of the file to extract
    """
    return _exec_tool("disk_list_files", "icat",
                       ["-o", str(offset), image_path, inode],
                       evidence_files=[image_path])


@beta_tool
def disk_inode_info(image_path: str, offset: int, inode: str) -> str:
    """Get full metadata for a specific file by inode number.

    Shows all timestamps (MACB: Modified, Accessed, Changed, Born),
    file size, permissions, and block allocation. Essential for
    timeline analysis.

    Args:
        image_path: Path to disk image
        offset: Partition sector offset
        inode: Inode number to inspect
    """
    return _exec_tool("disk_list_files", "istat",
                       ["-o", str(offset), image_path, inode],
                       evidence_files=[image_path])


@beta_tool
def disk_filesystem_info(image_path: str, offset: int) -> str:
    """Get filesystem details for a partition.

    Shows filesystem type (NTFS, ext4, etc.), block size, volume label,
    and layout information.

    Args:
        image_path: Path to disk image
        offset: Partition sector offset
    """
    return _exec_tool("disk_partitions", "fsstat",
                       ["-o", str(offset), image_path],
                       evidence_files=[image_path])


# ─── NETWORK FORENSICS ──────────────────────────────────────────────────

@beta_tool
def network_pcap_info(pcap_path: str) -> str:
    """Get metadata about a network packet capture file.

    Shows packet count, capture duration, data rate, and encapsulation type.
    Run this first to understand the scope of a capture.

    Args:
        pcap_path: Path to PCAP or PCAPNG file
    """
    return _exec_tool("network_pcap_info", "capinfos", [pcap_path],
                       evidence_files=[pcap_path])


@beta_tool
def network_tshark_filter(pcap_path: str, display_filter: str,
                           fields: str = "", max_packets: int = 1000) -> str:
    """Filter and extract data from a packet capture using Wireshark display filters.

    Use display filters to find specific traffic patterns.

    Args:
        pcap_path: Path to PCAP file
        display_filter: Wireshark display filter. Examples:
            - "dns" (all DNS traffic)
            - "http" (all HTTP traffic)
            - "ip.addr==10.0.0.1" (traffic to/from specific IP)
            - "tcp.port==4444" (specific port)
            - "http.request.method==POST" (HTTP POST requests)
            - "dns.qry.name contains evil" (DNS queries matching pattern)
        fields: Comma-separated field names to extract. Examples:
            - "ip.src,ip.dst,tcp.port" (source, dest, port)
            - "dns.qry.name,dns.a" (DNS queries and answers)
            - "http.host,http.request.uri" (HTTP hosts and URIs)
            Leave empty for full packet summary.
        max_packets: Maximum packets to return (default 1000)
    """
    args = ["-r", pcap_path, "-Y", display_filter, "-c", str(max_packets)]
    if fields:
        args += ["-T", "fields"]
        for f in fields.split(","):
            args += ["-e", f.strip()]

    return _exec_tool("network_tshark_filter", "tshark", args,
                       evidence_files=[pcap_path])


# ─── YARA: PATTERN MATCHING ─────────────────────────────────────────────

@beta_tool
def yara_scan(rules_path: str, target_path: str, recursive: bool = False) -> str:
    """Scan files against YARA rules for malware pattern matching.

    Args:
        rules_path: Path to YARA rules file (.yar)
        target_path: File or directory to scan
        recursive: Scan directories recursively
    """
    args = []
    if recursive:
        args.append("-r")
    args += [rules_path, target_path]

    return _exec_tool("yara_scan", "yara", args, timeout=600)


# ─── HASHING & FILE ANALYSIS ────────────────────────────────────────────

@beta_tool
def hash_evidence(file_path: str, algorithm: str = "sha256") -> str:
    """Compute cryptographic hash of a file for integrity verification.

    Args:
        file_path: Path to file to hash
        algorithm: Hash algorithm (md5, sha1, sha256)
    """
    cmd_map = {"md5": "md5sum", "sha1": "sha1sum", "sha256": "sha256sum"}
    if algorithm not in cmd_map:
        raise ToolError(f"Unknown algorithm: {algorithm}. Use: md5, sha1, sha256")

    return _exec_tool("hash_evidence", cmd_map[algorithm], [file_path],
                       evidence_files=[file_path])


@beta_tool
def file_type(file_path: str) -> str:
    """Identify a file's type using magic bytes (file signature).

    Args:
        file_path: Path to file to identify
    """
    return _exec_tool("hash_evidence", "file", [file_path])


@beta_tool
def extract_strings(file_path: str, min_length: int = 6,
                     encoding: str = "both") -> str:
    """Extract printable strings from a binary file.

    Useful for finding IOCs (URLs, IPs, domains, file paths, commands)
    embedded in executables or memory dumps.

    Args:
        file_path: Path to file
        min_length: Minimum string length (default 6)
        encoding: String encoding to search (ascii, unicode, both)
    """
    args = ["-n", str(min_length)]
    if encoding == "unicode":
        args += ["-e", "l"]
    elif encoding == "both":
        args.append("-a")
    args.append(file_path)

    return _exec_tool("extract_strings", "strings", args,
                       evidence_files=[file_path])


# ─── FINDING RECORDING ──────────────────────────────────────────────────

@beta_tool
def record_finding(title: str, description: str, confidence: str,
                    observation: str, interpretation: str,
                    tools_used: str, supporting_evidence: str = "") -> str:
    """Record an investigation finding with structured evidence.

    Call this whenever you identify something significant. Every finding
    must separate OBSERVATION (what the evidence shows) from
    INTERPRETATION (what it might mean).

    Args:
        title: Short finding title (e.g., "Suspicious process: subject_srv.ex")
        description: Full description of the finding
        confidence: CONFIRMED (2+ independent sources), INFERRED (logical conclusion from evidence), or UNCERTAIN (possible but unverified)
        observation: What the raw evidence shows (facts only, no interpretation)
        interpretation: What this likely means in context of the investigation
        tools_used: Comma-separated list of tools that produced this evidence
        supporting_evidence: Other findings that support this one
    """
    if confidence not in ("CONFIRMED", "INFERRED", "UNCERTAIN"):
        raise ToolError("Confidence must be CONFIRMED, INFERRED, or UNCERTAIN")

    return (
        f"Finding recorded:\n"
        f"  Title: {title}\n"
        f"  Confidence: {confidence}\n"
        f"  Observation: {observation}\n"
        f"  Interpretation: {interpretation}\n"
        f"  Tools: {tools_used}\n"
        f"  Supporting: {supporting_evidence}\n"
    )


# ─── TOOL COLLECTION ────────────────────────────────────────────────────

ALL_TOOLS = [
    volatility_run,
    volatility_info,
    disk_partitions,
    disk_list_files,
    disk_extract_file,
    disk_inode_info,
    disk_filesystem_info,
    network_pcap_info,
    network_tshark_filter,
    yara_scan,
    hash_evidence,
    file_type,
    extract_strings,
    record_finding,
]
