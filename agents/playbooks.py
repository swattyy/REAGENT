"""Domain-specific analysis playbooks.

Each playbook is a list of analysis steps. The coordinator executes
them in order, interpreting results and branching as needed.
"""
from __future__ import annotations

MEMORY_PLAYBOOK = [
    {
        "name": "Identify OS and profile",
        "tool": "volatility_run",
        "args": {"plugin": "windows.info"},
        "purpose": "Determine OS version, architecture, and capture time",
        "on_finding": "continue",
        "on_empty": "abort",
    },
    {
        "name": "List running processes",
        "tool": "volatility_run",
        "args": {"plugin": "windows.psscan"},
        "purpose": "Find all processes including hidden/terminated ones",
        "on_finding": "flag suspicious names, unusual parents, Wow64 mismatches",
        "on_empty": "self-correct",
    },
    {
        "name": "Check process command lines",
        "tool": "volatility_run",
        "args": {"plugin": "windows.cmdline"},
        "purpose": "See how processes were launched",
        "on_finding": "flag encoded commands, temp directory launches, unusual args",
        "on_empty": "note and continue",
    },
    {
        "name": "Scan for network connections",
        "tool": "volatility_run",
        "args": {"plugin": "windows.netscan"},
        "purpose": "Find active and recent network connections",
        "on_finding": "flag external IPs, unusual ports, connections from suspicious PIDs",
        "on_empty": "self-correct",
    },
    {
        "name": "Detect injected code",
        "tool": "volatility_run",
        "args": {"plugin": "windows.malfind"},
        "purpose": "Find processes with injected executable code",
        "on_finding": "high-confidence malware indicator",
        "on_empty": "good sign but not conclusive",
    },
    {
        "name": "List loaded DLLs for suspicious processes",
        "tool": "volatility_run",
        "args": {"plugin": "windows.dlllist"},
        "purpose": "Check DLLs loaded by flagged processes",
        "on_finding": "flag DLLs from temp dirs, unsigned DLLs",
        "on_empty": "continue",
    },
    {
        "name": "Enumerate services",
        "tool": "volatility_run",
        "args": {"plugin": "windows.svcscan"},
        "purpose": "Find malicious services used for persistence",
        "on_finding": "flag services with unusual binary paths",
        "on_empty": "continue",
    },
    {
        "name": "Check registry hives",
        "tool": "volatility_run",
        "args": {"plugin": "windows.registry.hivelist"},
        "purpose": "List registry hives for further investigation",
        "on_finding": "note hive locations for targeted queries",
        "on_empty": "continue",
    },
]


DISK_PLAYBOOK = [
    {
        "name": "Identify partitions",
        "tool": "disk_partitions",
        "args": {},
        "purpose": "Get partition layout and offsets",
        "on_finding": "use largest NTFS partition offset for further analysis",
        "on_empty": "abort",
    },
    {
        "name": "Get filesystem info",
        "tool": "disk_filesystem_info",
        "args": {},
        "purpose": "Confirm filesystem type and volume details",
        "on_finding": "continue with file listing",
        "on_empty": "self-correct",
    },
    {
        "name": "List files recursively",
        "tool": "disk_list_files",
        "args": {"recursive": True},
        "purpose": "Get full file listing including deleted files",
        "on_finding": "flag suspicious paths, recently modified files",
        "on_empty": "self-correct",
    },
    {
        "name": "Find deleted files",
        "tool": "disk_list_files",
        "args": {"recursive": True, "deleted_only": True},
        "purpose": "Find files the attacker tried to hide",
        "on_finding": "extract and analyze deleted files of interest",
        "on_empty": "note as clean",
    },
    {
        "name": "Create timeline",
        "tool": "disk_create_bodyfile",
        "args": {},
        "purpose": "Generate MAC timeline for temporal analysis",
        "on_finding": "look for clusters of activity around incident time",
        "on_empty": "continue without timeline",
    },
]


NETWORK_PLAYBOOK = [
    {
        "name": "Get capture info",
        "tool": "network_pcap_info",
        "args": {},
        "purpose": "Understand capture scope",
        "on_finding": "continue with protocol analysis",
        "on_empty": "abort",
    },
    {
        "name": "Analyze with Zeek",
        "tool": "network_analyze_pcap",
        "args": {"json_output": True},
        "purpose": "Generate structured connection, DNS, HTTP, and SSL logs",
        "on_finding": "examine logs for C2 patterns, DNS tunneling",
        "on_empty": "fall back to tshark",
    },
    {
        "name": "Filter DNS queries",
        "tool": "network_tshark_filter",
        "args": {"display_filter": "dns", "fields": "dns.qry.name,dns.a"},
        "purpose": "Find suspicious domain lookups",
        "on_finding": "flag DGA-looking domains, known-bad domains",
        "on_empty": "continue",
    },
    {
        "name": "Filter HTTP traffic",
        "tool": "network_tshark_filter",
        "args": {"display_filter": "http", "fields": "http.host,http.request.uri,http.user_agent"},
        "purpose": "Find web-based C2 or data exfiltration",
        "on_finding": "flag unusual user agents, encoded URIs",
        "on_empty": "continue",
    },
    {
        "name": "Check for unusual ports",
        "tool": "network_tshark_filter",
        "args": {"display_filter": "tcp.port > 1024 && tcp.port < 65535"},
        "purpose": "Find connections on non-standard ports",
        "on_finding": "cross-reference with memory if available",
        "on_empty": "continue",
    },
]


PLAYBOOKS = {
    "memory": MEMORY_PLAYBOOK,
    "disk": DISK_PLAYBOOK,
    "network": NETWORK_PLAYBOOK,
}
