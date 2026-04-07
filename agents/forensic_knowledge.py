"""Forensic domain knowledge for tool response enrichment.

When a tool returns output, we wrap it with contextual knowledge:
- caveats: what this output does NOT prove
- anomaly_indicators: what to look for (the "what's suspicious" checklist)
- corroboration: what other tools to run to cross-validate
- field_notes: what specific fields/columns actually mean

This is the key pattern from Valhuntir: domain knowledge injected
at the point of use beats a giant system prompt. Claude sees the
guidance right when it's interpreting the output.
"""
from __future__ import annotations


TOOL_KNOWLEDGE: dict[str, dict] = {
    # ─── VOLATILITY: PROCESS LISTING ─────────────────────────────────────
    "windows.pslist": {
        "caveats": [
            "Only shows processes in the active process list (EPROCESS doubly-linked list).",
            "Rootkits can unlink processes from this list to hide them.",
            "Does NOT show terminated processes that have been cleaned up.",
        ],
        "anomaly_indicators": [
            "Process name mimicking a legitimate name with typos (e.g., scvhost.exe, lssas.exe)",
            "svchost.exe with a parent other than services.exe (PID usually 500-700)",
            "lsass.exe running from anywhere other than C:\\Windows\\System32\\",
            "csrss.exe or smss.exe with a PPID other than System (PID 4) or smss.exe",
            "Multiple instances of lsass.exe (should only be one)",
            "Processes running from C:\\Users\\, C:\\Temp\\, C:\\ProgramData\\, or other writable paths",
            "32-bit process (Wow64=True) on a 64-bit server that doesn't need 32-bit apps",
            "Process with a very short or truncated name (may indicate packed/obfuscated malware)",
            "Explorer.exe or cmd.exe spawned by unexpected parents",
            "PowerShell spawned by processes other than explorer.exe or cmd.exe",
        ],
        "corroboration": {
            "hidden_processes": "Run windows.psscan to find processes not in the active list. Diff pslist vs psscan — any process in psscan but not pslist is hiding.",
            "process_context": "Run windows.cmdline for the suspicious PID to see launch arguments.",
            "network_activity": "Run windows.netscan to check if the suspicious process has network connections.",
            "code_injection": "Run windows.malfind for the suspicious PID to check for injected code.",
            "loaded_dlls": "Run windows.dlllist with --pid to see what DLLs the process loaded.",
        },
        "field_notes": {
            "Wow64": "True means 32-bit process on 64-bit OS. Legitimate for some apps, but suspicious for system processes or on servers.",
            "Threads=0": "Zero threads means the process has exited but the EPROCESS structure remains in memory.",
            "PPID": "Parent PID. If the parent is no longer running, this can help reconstruct the process tree.",
        },
    },

    "windows.psscan": {
        "caveats": [
            "Pool tag scanning finds ALL process structures in memory, including terminated and hidden ones.",
            "May include processes from BEFORE the incident timeframe — check timestamps.",
            "Can produce false positives from recycled memory containing old EPROCESS structures.",
        ],
        "anomaly_indicators": [
            "All indicators from pslist apply here too.",
            "Processes found by psscan but NOT by pslist are potentially hidden by a rootkit.",
            "Terminated processes with timestamps during the incident window are forensically valuable.",
            "Rar.exe, 7z.exe, or other archiving tools may indicate data staging for exfiltration.",
        ],
        "corroboration": {
            "hidden_check": "Compare against pslist output. Processes only in psscan are hiding from the active list.",
            "process_context": "Run windows.cmdline for suspicious PIDs.",
            "network_activity": "Run windows.netscan and filter for suspicious PIDs.",
        },
        "field_notes": {
            "ExitTime": "If set, the process has terminated. The time shows when it exited.",
            "Offset(V)": "Virtual address of the EPROCESS structure. Useful for manual analysis.",
        },
    },

    # ─── VOLATILITY: NETWORK ─────────────────────────────────────────────
    "windows.netscan": {
        "caveats": [
            "Shows network connections found by scanning pool tags in memory.",
            "Includes CLOSED connections from the past — not just active ones.",
            "Connection timestamps may not be available for all entries.",
            "Source port reuse means a single local port may appear with multiple foreign addresses.",
        ],
        "anomaly_indicators": [
            "Connections to external IPs on unusual ports (not 80, 443, 53, 445, 389)",
            "Connections from processes that shouldn't need network access (e.g., notepad.exe, calc.exe)",
            "High-numbered destination ports (common for C2 callbacks)",
            "Connections from suspicious PIDs identified in process analysis",
            "ESTABLISHED connections to RFC1918 addresses you don't recognize (lateral movement)",
            "Connections on port 4444, 5555, 8080, 8443, 1337 (common Metasploit/C2 defaults)",
            "lsass.exe making outbound connections (credential theft tool phoning home)",
            "Multiple connections from the same process to different external IPs (C2 failover)",
        ],
        "corroboration": {
            "process_check": "Cross-reference PIDs with psscan/pslist to identify the owning process.",
            "dns_check": "If you have a PCAP, filter for DNS queries to resolve the foreign IP.",
            "lateral_movement": "Internal connections (RFC1918) on ports 445, 135, 3389, 5985 suggest lateral movement.",
        },
        "field_notes": {
            "State": "ESTABLISHED = active connection. CLOSED = historical. LISTENING = waiting for inbound.",
            "Owner": "Process name that owns the connection. May be truncated.",
        },
    },

    "windows.netstat": {
        "caveats": [
            "Shows connections from the kernel's active connection table.",
            "Less coverage than netscan — only sees current connections, not historical.",
            "If netscan works, prefer it over netstat for broader coverage.",
        ],
        "anomaly_indicators": [
            "Same as netscan indicators.",
        ],
        "corroboration": {
            "broader_view": "Run windows.netscan for historical connections too.",
        },
        "field_notes": {},
    },

    # ─── VOLATILITY: CODE INJECTION ──────────────────────────────────────
    "windows.malfind": {
        "caveats": [
            "Finds VADs (Virtual Address Descriptors) with PAGE_EXECUTE_READWRITE that contain PE headers.",
            "FALSE POSITIVES are common: .NET CLR JIT-compiled code, Java, and some legitimate apps allocate RWX memory.",
            "A malfind hit does NOT automatically mean malware — it means code was injected or RWX memory contains a PE header.",
            "Absence of malfind hits does NOT mean no malware — reflective DLL injection and other techniques can evade this.",
        ],
        "anomaly_indicators": [
            "MZ header (4D 5A) at the start of an RWX VAD — strong indicator of injected PE",
            "Process that should never have injected code (e.g., svchost.exe, explorer.exe, lsass.exe)",
            "Multiple malfind hits in the same process — likely shellcode loader",
            "VAD marked as PAGE_EXECUTE_READWRITE with no associated file on disk",
        ],
        "corroboration": {
            "process_check": "Verify the process is legitimate via psscan/cmdline.",
            "dump_and_scan": "Dump the process memory and run YARA rules against it.",
            "dll_check": "Run dlllist for the PID to see if the injected code correlates with a loaded DLL.",
            "network_check": "Check if this process has network connections via netscan.",
        },
        "field_notes": {
            "Protection": "PAGE_EXECUTE_READWRITE is the key indicator. RWX = Read-Write-Execute.",
            "Hexdump": "Look for MZ (4D 5A) header bytes at the start — confirms injected PE.",
        },
    },

    # ─── VOLATILITY: COMMAND LINES ───────────────────────────────────────
    "windows.cmdline": {
        "caveats": [
            "Shows the command line stored in the PEB (Process Environment Block).",
            "Malware can overwrite its own PEB to hide the real command line.",
            "Some processes (especially those started very early in boot) may not have command lines.",
        ],
        "anomaly_indicators": [
            "Base64-encoded arguments (especially with powershell.exe -EncodedCommand)",
            "Processes launched from C:\\Users\\Public\\, C:\\Temp\\, or other unusual directories",
            "Command lines containing IP addresses or URLs",
            "Living-off-the-land binaries (LOLBins): certutil, mshta, regsvr32, rundll32 with network/download args",
            "Very long command lines (may contain embedded scripts)",
            "cmd.exe /c with chained commands",
            "PowerShell with -NoProfile -NonInteractive -WindowStyle Hidden flags",
        ],
        "corroboration": {
            "file_check": "Check if the executable path exists on disk (if disk image available).",
            "parent_check": "Use pstree to understand what launched this process.",
        },
        "field_notes": {},
    },

    # ─── VOLATILITY: DLLs AND MODULES ────────────────────────────────────
    "windows.dlllist": {
        "caveats": [
            "Lists DLLs from the PEB's InLoadOrder module list.",
            "Rootkits can unlink DLLs from this list to hide them.",
            "Compare with windows.modules/modscan for discrepancies.",
        ],
        "anomaly_indicators": [
            "DLLs loaded from C:\\Temp\\, C:\\Users\\, or other non-standard paths",
            "DLL names that mimic system DLLs but from wrong locations (DLL side-loading)",
            "Very recently timestamped DLLs compared to the rest",
            "Unknown DLLs in processes that typically load a well-known set",
        ],
        "corroboration": {
            "hidden_check": "Run windows.modules and compare — DLLs in modules but not dlllist may be hidden.",
            "yara_scan": "If you can dump the DLL, scan it with YARA rules.",
        },
        "field_notes": {},
    },

    # ─── VOLATILITY: SERVICES ────────────────────────────────────────────
    "windows.svcscan": {
        "caveats": [
            "Scans for Windows service structures in memory.",
            "Deleted services may still appear if the memory hasn't been reused.",
        ],
        "anomaly_indicators": [
            "Services with binary paths pointing to C:\\Temp\\, C:\\Users\\, or C:\\ProgramData\\",
            "Service names that look random or mimic legitimate services with slight changes",
            "Services set to AUTO_START that run unknown executables",
            "Services with blank or generic descriptions",
            "svchost.exe services with unusual -k group names",
        ],
        "corroboration": {
            "registry_check": "Run windows.registry.printkey on HKLM\\SYSTEM\\CurrentControlSet\\Services\\ for the service name.",
            "file_check": "Verify the service binary exists and check its hash.",
        },
        "field_notes": {
            "Start": "2=AUTO_START, 3=DEMAND_START, 4=DISABLED. AUTO_START services run at boot.",
            "State": "SERVICE_RUNNING, SERVICE_STOPPED, etc.",
        },
    },

    # ─── VOLATILITY: REGISTRY ────────────────────────────────────────────
    "windows.registry.hivelist": {
        "caveats": [
            "Lists registry hive files loaded in memory.",
            "Not all hives may be loaded — depends on what was active at capture time.",
        ],
        "anomaly_indicators": [
            "Hives from unusual locations (not C:\\Windows\\System32\\config\\ or user NTUSERs)",
            "Multiple SAM or SECURITY hives (could indicate credential harvesting tools)",
        ],
        "corroboration": {
            "key_check": "Use windows.registry.printkey to examine specific keys in hives of interest.",
            "persistence_check": "Check Run/RunOnce keys for persistence mechanisms.",
        },
        "field_notes": {},
    },

    # ─── SLEUTH KIT ──────────────────────────────────────────────────────
    "disk_partitions": {
        "caveats": [
            "Shows the partition table as stored on disk.",
            "A wiped or corrupted partition table will produce no results.",
            "Sector size is typically 512 bytes — multiply offset by sector size for byte offset.",
        ],
        "anomaly_indicators": [
            "Partitions of unexpected type (hidden, encrypted, or unknown type codes)",
            "Gaps between partitions that could hide data (slack space between partitions)",
            "Unusual partition layouts for the OS type",
        ],
        "corroboration": {
            "filesystem_check": "Run fsstat on each partition to verify the filesystem type.",
        },
        "field_notes": {
            "Start": "Sector offset. Use this as the -o flag for fls, icat, istat, fsstat.",
            "Length": "Partition size in sectors.",
        },
    },

    "disk_list_files": {
        "caveats": [
            "Deleted files show with an asterisk (*) prefix — they may be partially or fully overwritten.",
            "File names can be spoofed — always check file content, not just the name.",
            "Recursive listing on large volumes produces massive output — filter by directory when possible.",
        ],
        "anomaly_indicators": [
            "Executables in C:\\Users\\*\\AppData\\Local\\Temp\\ or C:\\Windows\\Temp\\",
            "Recently deleted files, especially executables or archives",
            "Files with double extensions (e.g., document.pdf.exe)",
            "Executable files in directories they shouldn't be in (e.g., .exe in C:\\Windows\\Fonts\\)",
            "Large .rar, .zip, .7z files in user directories (data staging)",
            "PowerShell scripts (.ps1) or batch files (.bat) in temp directories",
            "Alternate Data Streams (ADS) — shown with colon notation",
        ],
        "corroboration": {
            "file_extract": "Use icat to extract suspicious files for further analysis.",
            "timeline": "Create a bodyfile and timeline to see when files were created/modified.",
            "metadata": "Use istat to get full timestamps (MACB) for suspicious files.",
        },
        "field_notes": {
            "inode": "The number before the filename. Use this with icat to extract the file.",
            "d/d": "Directory entry. r/r = regular file. v/v = virtual (filesystem metadata).",
            "*": "Asterisk prefix means the file is deleted.",
        },
    },

    # ─── NETWORK ─────────────────────────────────────────────────────────
    "network_pcap_info": {
        "caveats": [
            "Metadata about the capture, not the content itself.",
            "Capture duration and packet count help gauge coverage.",
        ],
        "anomaly_indicators": [],
        "corroboration": {
            "protocol_analysis": "Run Zeek for structured logs, or tshark with display filters.",
        },
        "field_notes": {},
    },

    "network_tshark_filter": {
        "caveats": [
            "Display filters only show matching packets — you may miss context.",
            "Encrypted traffic (TLS/SSL) won't show payload content.",
            "Packet captures may not cover the full incident timeframe.",
        ],
        "anomaly_indicators": [
            "DNS queries for DGA-looking domains (long random strings, unusual TLDs)",
            "HTTP POST requests to external IPs (data exfiltration)",
            "Unusual User-Agent strings (default Metasploit, Empire, Cobalt Strike patterns)",
            "Beaconing patterns (regular-interval connections to the same host)",
            "DNS TXT queries (potential DNS tunneling for C2)",
            "Connections to known-bad IP ranges or Tor exit nodes",
        ],
        "corroboration": {
            "process_check": "If you have a memory dump, correlate IPs/ports with netscan results.",
            "dns_check": "Resolve foreign IPs to see if they map to suspicious domains.",
        },
        "field_notes": {},
    },

    "network_dns_queries": {
        "caveats": [
            "Only shows DNS queries (not responses) — a query doesn't prove successful resolution.",
            "DNS over HTTPS (DoH) or DNS over TLS (DoT) queries are NOT visible here.",
            "Cached DNS responses may mean the malware queried before the capture started.",
        ],
        "anomaly_indicators": [
            "Domain names with high entropy / random-looking strings (DGA — Domain Generation Algorithm)",
            "Unusually long subdomains (DNS tunneling encodes data in subdomain labels)",
            "TXT record queries (common C2 channel for DNS tunneling)",
            "Queries for recently registered domains or unusual TLDs (.tk, .top, .xyz, .pw)",
            "Burst of queries to many unique domains in a short time (DGA enumeration)",
            "Queries from processes that shouldn't need DNS (check source IP against netscan PIDs)",
        ],
        "corroboration": {
            "http_check": "Run network_http_hosts to see if resolved domains were contacted via HTTP.",
            "connections": "Run network_connections_summary to see traffic volume to resolved IPs.",
            "memory_check": "If memory dump available, run netscan to correlate DNS with process connections.",
        },
        "field_notes": {
            "dns.qry.type": "1=A (IPv4), 28=AAAA (IPv6), 16=TXT, 15=MX, 5=CNAME. TXT queries are suspicious.",
            "ip.src": "Source of the DNS query — helps identify which host/process is doing the lookup.",
        },
    },

    "network_http_hosts": {
        "caveats": [
            "Only captures unencrypted HTTP — HTTPS traffic shows as TLS, not HTTP.",
            "User-Agent strings can be spoofed by malware to blend in.",
            "HTTP/2 and HTTP/3 may not be fully decoded by older tshark versions.",
        ],
        "anomaly_indicators": [
            "Default tool User-Agents: 'Mozilla/4.0' (Metasploit), 'Mozilla/5.0 (compatible; MSIE' (Empire/CobaltStrike)",
            "HTTP POST to external IPs with no prior GET (possible data exfiltration)",
            "Requests to raw IPs instead of domain names (C2 without DNS)",
            "Unusual URI patterns: /submit, /beacon, /upload, base64-encoded path segments",
            "Large Content-Length in POST requests (data staging / exfiltration)",
            "Requests to known hosting providers (Cloudflare Workers, AWS Lambda, Ngrok) used as C2 redirectors",
        ],
        "corroboration": {
            "dns_check": "Run network_dns_queries to see how the host was resolved.",
            "connections": "Run network_connections_summary to see total data volume to that host.",
            "process_check": "Correlate destination IP with netscan results if memory dump available.",
        },
        "field_notes": {
            "http.host": "The Host header — shows the domain the malware thinks it's connecting to.",
            "http.user_agent": "Default/uncommon UAs are a strong C2 indicator.",
            "http.request.uri": "The URI path — look for encoded data, beaconing paths, or exfil endpoints.",
        },
    },

    "network_connections_summary": {
        "caveats": [
            "Shows aggregate statistics, not individual packet details.",
            "Short-lived connections may be underrepresented in byte counts.",
            "Does not show protocol-level details — use tshark_filter for deeper inspection.",
        ],
        "anomaly_indicators": [
            "Regular-interval connections to the same host (beaconing — check duration vs packet count)",
            "Disproportionately large byte count from internal host to external IP (exfiltration)",
            "Many connections to different external IPs from one internal host (scanning or DGA)",
            "Connections on ports 445, 135, 3389, 5985 between internal hosts (lateral movement)",
            "Single conversation with very high packet count but low bytes (keep-alive / C2 heartbeat)",
        ],
        "corroboration": {
            "dns_check": "Run network_dns_queries to resolve external IPs to domains.",
            "http_check": "Run network_http_hosts for HTTP-level detail on suspicious conversations.",
            "process_check": "Correlate IPs with netscan results if memory dump available.",
        },
        "field_notes": {
            "Bytes A->B / B->A": "Asymmetric transfers suggest exfiltration (large A->B to external) or download (large B->A).",
            "Duration": "Long-duration conversations with regular packets = beaconing.",
        },
    },

    # ─── YARA ────────────────────────────────────────────────────────────
    "yara_scan": {
        "caveats": [
            "YARA matches are pattern-based — a match means the pattern exists, not that the file is malicious.",
            "False positives occur with generic rules that match common byte sequences.",
            "No match does NOT mean the file is clean — rules may not cover the specific threat.",
        ],
        "anomaly_indicators": [
            "Matches on rules for known malware families",
            "Matches on rules for packers/crypters (UPX, Themida, etc.)",
            "Multiple rule matches on the same file — increases confidence",
        ],
        "corroboration": {
            "strings_check": "Run strings on the matched file for IOCs.",
            "file_type": "Verify the file type matches expectations.",
            "hash_check": "Hash the file and check against threat intel.",
        },
        "field_notes": {},
    },

    # ─── HASHING ─────────────────────────────────────────────────────────
    "hash_evidence": {
        "caveats": [
            "Hashing verifies integrity — a changed hash means the file was modified.",
            "Hash alone doesn't tell you WHAT changed or WHEN.",
        ],
        "anomaly_indicators": [],
        "corroboration": {},
        "field_notes": {},
    },

    # ─── FILE ANALYSIS ───────────────────────────────────────────────────
    "extract_strings": {
        "caveats": [
            "Strings extraction shows printable character sequences — not all are meaningful.",
            "Packed or encrypted malware will show very few readable strings.",
            "Strings can be planted to mislead analysis.",
        ],
        "anomaly_indicators": [
            "URLs, IP addresses, or domain names embedded in binaries",
            "File paths referencing other systems (lateral movement artifacts)",
            "Registry key paths (persistence mechanisms)",
            "Command-line patterns (cmd /c, powershell -enc, etc.)",
            "Known malware family strings or C2 protocol markers",
            "Base64-encoded blocks within binaries",
            "Error messages or debug strings from malware development",
        ],
        "corroboration": {
            "yara_scan": "Scan with YARA rules to classify the file.",
            "file_type": "Verify the file type matches what the strings suggest.",
        },
        "field_notes": {},
    },
}


def enrich_tool_response(tool_name: str, raw_output: str, return_code: int) -> str:
    """Wrap raw tool output with forensic knowledge for LLM consumption.

    Returns the enriched response as a formatted string that Claude
    will see when the tool returns. The knowledge is contextual —
    it appears right when Claude is interpreting the output.
    """
    knowledge = TOOL_KNOWLEDGE.get(tool_name)

    parts = []
    parts.append(f"## Tool Output: {tool_name}")
    parts.append(f"Return code: {return_code}")
    parts.append("")

    if return_code != 0:
        parts.append("**WARNING: Tool returned non-zero exit code. Output may be incomplete or erroneous.**")
        parts.append("")

    # Truncate very large output but keep enough for analysis
    if len(raw_output) > 80000:
        parts.append(f"**Output truncated from {len(raw_output)} to 80000 characters.**")
        parts.append("")
        raw_output = raw_output[:80000] + "\n[...TRUNCATED...]"

    parts.append("### Raw Output")
    parts.append("```")
    parts.append(raw_output.strip() if raw_output.strip() else "(empty)")
    parts.append("```")

    if not knowledge:
        return "\n".join(parts)

    parts.append("")

    if knowledge.get("caveats"):
        parts.append("### Caveats (what this output does NOT prove)")
        for c in knowledge["caveats"]:
            parts.append(f"- {c}")
        parts.append("")

    if knowledge.get("anomaly_indicators"):
        parts.append("### What to Look For")
        for a in knowledge["anomaly_indicators"]:
            parts.append(f"- {a}")
        parts.append("")

    if knowledge.get("corroboration"):
        parts.append("### Suggested Next Steps (cross-validate findings)")
        for key, desc in knowledge["corroboration"].items():
            parts.append(f"- **{key}**: {desc}")
        parts.append("")

    if knowledge.get("field_notes"):
        parts.append("### Field Notes")
        for field, note in knowledge["field_notes"].items():
            parts.append(f"- **{field}**: {note}")

    return "\n".join(parts)
