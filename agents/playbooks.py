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
        "args": {"plugin": "windows.malware.malfind.Malfind"},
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
        "name": "Extract DNS queries",
        "tool": "network_dns_queries",
        "args": {},
        "purpose": "Extract all queried domains for DGA and tunneling detection",
        "on_finding": "flag DGA-looking domains, DNS TXT tunneling, suspicious TLDs",
        "on_empty": "continue",
    },
    {
        "name": "Extract HTTP requests",
        "tool": "network_http_hosts",
        "args": {},
        "purpose": "Surface C2 URLs, suspicious User-Agents, exfiltration POSTs",
        "on_finding": "flag unusual user agents, encoded URIs, POSTs to raw IPs",
        "on_empty": "continue",
    },
    {
        "name": "Summarize connections",
        "tool": "network_connections_summary",
        "args": {},
        "purpose": "Detect beaconing patterns, large transfers, lateral movement",
        "on_finding": "cross-reference with memory netscan if available",
        "on_empty": "continue",
    },
]


TIMELINE_PLAYBOOK = [
    {
        "name": "Get Plaso storage info",
        "tool": "timeline_info",
        "args": {},
        "purpose": "Determine parsers used, event count, and time range of the timeline",
        "on_finding": "continue with filtered analysis",
        "on_empty": "abort",
    },
    {
        "name": "Filter recent events as JSON",
        "tool": "timeline_filter",
        "args": {"output_format": "json_line"},
        "purpose": "Extract timeline events in structured JSON for analysis",
        "on_finding": "flag suspicious file modifications, process executions, lateral movement timestamps",
        "on_empty": "self-correct",
    },
    {
        "name": "Filter for execution-related events",
        "tool": "timeline_filter",
        "args": {"output_format": "json_line", "date_filter": "source_short == 'WEBHIST' OR source_short == 'EVT' OR source_short == 'PE'"},
        "purpose": "Narrow to web history, event logs, and PE compilation timestamps",
        "on_finding": "flag suspicious URLs, logon events, recently compiled binaries",
        "on_empty": "note and continue",
    },
    {
        "name": "Filter for file system activity",
        "tool": "timeline_filter",
        "args": {"output_format": "l2tcsv", "date_filter": "source_short == 'FILE'"},
        "purpose": "Identify file creation, modification, and deletion patterns",
        "on_finding": "flag files in temp dirs, executables in unusual locations, timestomping anomalies",
        "on_empty": "note and continue",
    },
    {
        "name": "Filter for registry events",
        "tool": "timeline_filter",
        "args": {"output_format": "json_line", "date_filter": "source_short == 'REG'"},
        "purpose": "Find persistence mechanisms and configuration changes in registry",
        "on_finding": "flag Run/RunOnce keys, service installations, suspicious registry modifications",
        "on_empty": "continue",
    },
]


EVTX_PLAYBOOK = [
    {
        "name": "Parse event log to CSV",
        "tool": "log_evtx_parse",
        "args": {},
        "purpose": "Dump all records of an .evtx file into a structured CSV for review",
        "on_finding": "continue with filtered views",
        "on_empty": "abort",
    },
    {
        "name": "Look for Sysmon process-create events",
        "tool": "log_evtx_parse",
        "args": {"output_dir": "./reports/evtx/sysmon"},
        "purpose": "Parse Sysmon Event ID 1 events for process-create telemetry",
        "on_finding": "flag LOLBins, temp-dir launches, unusual parents",
        "on_empty": "continue",
    },
    {
        "name": "Look for logon / authentication events",
        "tool": "log_evtx_parse",
        "args": {"output_dir": "./reports/evtx/logon"},
        "purpose": "Parse Security.evtx for logon (4624/4625) and privilege-use events",
        "on_finding": "flag failed logons, RDP/lateral logons, explicit-cred logons",
        "on_empty": "continue",
    },
    {
        "name": "Look for PowerShell script-block events",
        "tool": "log_evtx_parse",
        "args": {"output_dir": "./reports/evtx/powershell"},
        "purpose": "Parse Microsoft-Windows-PowerShell/Operational for EID 4104 script blocks",
        "on_finding": "flag encoded commands, IEX download cradles, AMSI bypass patterns",
        "on_empty": "continue",
    },
]


REGISTRY_PLAYBOOK = [
    {
        "name": "RegRipper autodetect profile",
        "tool": "registry_rip",
        "args": {"profile": "system"},
        "purpose": "Run the RegRipper system profile against the hive",
        "on_finding": "review services/Run keys for persistence",
        "on_empty": "self-correct",
    },
    {
        "name": "RegRipper software profile",
        "tool": "registry_rip",
        "args": {"profile": "software"},
        "purpose": "Extract software-installed, uninstall, Run/RunOnce, autostart data",
        "on_finding": "flag unsigned binaries, suspicious install paths",
        "on_empty": "continue",
    },
    {
        "name": "RegRipper ntuser profile",
        "tool": "registry_rip",
        "args": {"profile": "ntuser"},
        "purpose": "Extract per-user MRU, UserAssist, TypedPaths, RecentDocs",
        "on_finding": "flag execution artifacts in user hives",
        "on_empty": "continue",
    },
]


PLAYBOOKS = {
    "memory": MEMORY_PLAYBOOK,
    "disk": DISK_PLAYBOOK,
    "network": NETWORK_PLAYBOOK,
    "timeline": TIMELINE_PLAYBOOK,
    "log": EVTX_PLAYBOOK,
    "registry": REGISTRY_PLAYBOOK,
}
