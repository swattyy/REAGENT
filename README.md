# Reagent — Autonomous DFIR Agent

**SANS FIND EVIL! Hackathon 2026** | Skyler Watson (swatyy)

An autonomous digital forensics and incident response agent that investigates memory dumps, disk images, and network captures end-to-end. Claude Code reasons like a senior analyst — triaging evidence, chaining tools, self-correcting across three tiers of fallback, and correlating findings across cases — while a custom MCP server enforces architectural guardrails that no prompt can bypass.

**15 findings across 2 cases. 0 false positives. 0 hallucinations. 16/16 YARA validated. 27 MCP tools. 113 tests passing.**

## Architecture

```
                        Claude Code (Max plan)
                     The autonomous reasoning agent
                    Decides tools, interprets results,
                  self-corrects, builds attack narratives
                                  |
                    +-------------+-------------+
                    |                           |
          Coordinator Layer              Cross-Case KB
       Playbook sequencing,             SQLite: IOCs, TTPs,
       three-tier self-correction,      YARA hits, findings
       completion verification          "This IP seen in Case A"
                    |
        +-----------+-----------+
        |                       |
  Forensic Knowledge       Session Sandbox
  17 tool knowledge bases  Large output -> file,
  Caveats, anomaly flags,  session_read/search
  corroboration hints       query without overload
        |                       |
        +-----------+-----------+
                    |
      Custom MCP Server (FastMCP)
      27 typed forensic tools
      FK enrichment on every response
                    |
      Architectural Guardrails
      Command allowlist (38 binaries)
      No shell=True, injection blocking
      Path enforcement, audit logging
                    |
      Docker Container — SIFT Workstation
      Volatility 3, Sleuth Kit, YARA,
      tshark, Zeek, strings, Plaso
      Evidence mounted read-only
```

**Claude Code IS the agent.** No wrapper framework. No separate API keys. Claude reasons through the investigation autonomously while the MCP server provides type-safe tools with domain knowledge injected at the point of use.

## Key Differentiators

| Feature | What It Does | Why It Matters |
|---------|-------------|----------------|
| **Three-Tier Self-Correction** | Tier 1: format change. Tier 2: fallback plugin (17 mappings). Tier 3: string search on raw evidence. | Agent recovers from failures autonomously — judges' #1 criterion |
| **Forensic Knowledge Enrichment** | Every tool response includes caveats, anomaly indicators, corroboration suggestions | Claude interprets output like a senior analyst, not a script |
| **Session-Based Data Sandboxing** | Large output (>10KB) saved to session files, queryable via `session_read`/`session_search` | Handles 200K+ token outputs without context window overload |
| **Cross-Case Knowledge Base** | SQLite stores IOCs, TTPs, YARA hits. Auto-extracts IPs/domains/hashes from findings. 5 MCP query tools for live lookup. | "This IP was also seen in Case A" — real cross-case correlation mid-investigation |
| **Completion Promise** | Agent verifies all playbook steps ran before declaring `TASK_COMPLETE` | Prevents premature completion — judges check for this |
| **Finding Extractors** | Automated parsing of memory, disk, and network tool output into structured findings | Suspicious paths, DGA domains, deleted executables flagged automatically |
| **Architectural Guardrails** | Security in code, not prompts. 30+ bypass scenarios tested, all blocked. | LLM cannot bypass regardless of prompt injection |

## Results

### Case 1: SRL-2018 — Metasploit Intrusion (Windows Server 2012 R2)

Full autonomous investigation of a 2GB memory dump:

- **Attack chain**: WMI lateral movement -> PowerShell download cradle -> Meterpreter C2
- **C2 domain**: `squirreldirectory.com` (decoded from base64 PowerShell payload)
- **C2 server**: `172.16.4.10:8080`
- **Compromised account**: `shieldbase\spsql` with plaintext password in WMI commands
- **7+ targeted hosts**: Domain controller, mail server, workstations, DMZ
- **Tools detected**: PowerView (Invoke-UserHunter), Metasploit RunAs32 stager, Meterpreter sysnative migration
- **YARA**: 9/9 custom rules matched
- **MITRE ATT&CK**: 14 techniques mapped
- **Self-correction**: `pslist` returned empty -> agent pivoted to `psscan` (pool scanning)

### Case 2: nromanoff — Coreflood RAT (Windows 7 SP1 x86)

- **Attack chain**: Dropper (`a.exe`) -> `spinlock.exe` PyInstaller backdoor -> PsExec lateral movement -> Coreflood RAT
- **C2 server**: `199.73.28.114:443` (self-signed certificate)
- **Persistence**: Fake `svchost.exe` at `c:\windows\system32\dllhost\svchost.exe`
- **Lateral movement**: PsExec service creation targeting multiple hosts
- **YARA**: 7/7 custom rules matched
- **Self-correction**: `handles` plugin failed -> agent pivoted to `filescan`

Full reports: [`docs/investigation_report.md`](docs/investigation_report.md) | [`docs/accuracy_report.md`](docs/accuracy_report.md)

## Quick Start

### Prerequisites
- Docker Desktop

### Setup

```bash
# 1. Clone and build
git clone https://github.com/swattyy/FIND-EVIL.git
cd FIND-EVIL
docker compose up -d

# 2. Install Python dependencies
pip install -r requirements.txt

# 3. Place evidence files in test_data/
# (mounted read-only at /evidence/ inside the container)

# 4. Open in Claude Code or Cursor — MCP server connects automatically via .mcp.json
```

### Run an Investigation

Tell Claude Code:
```
Investigate /evidence/base-file-memory.img for signs of compromise
```

Claude will autonomously:
1. Detect evidence type and select the appropriate playbook
2. Triage with Volatility (psscan, netscan, malfind, cmdline)
3. Self-correct when tools fail (three-tier fallback)
4. Extract findings with automated pattern detection
5. Cross-validate with YARA rules and string search
6. Verify completion before declaring done
7. Generate a structured report with MITRE ATT&CK mapping

### Run Tests

```bash
python -m pytest tests/ -v
# 102 tests covering guardrails, self-correction, models, FK enrichment,
# session sandboxing, knowledge base, coordinator, finding extraction
```

## MCP Tools (27)

### Memory Forensics
| Tool | Description |
|------|-------------|
| `volatility_run` | Run any Volatility 3 plugin (pslist, psscan, netscan, malfind, cmdline, dlllist, svcscan, etc.) — CSV default for ~50% token reduction |

### Disk Forensics
| Tool | Description |
|------|-------------|
| `disk_partitions` | Partition layout via mmls |
| `disk_list_files` | File listing with deleted file detection via fls |
| `disk_extract_file` | Extract files by inode via icat |
| `disk_inode_info` | File metadata and timestamps via istat |
| `disk_filesystem_info` | Filesystem details via fsstat |
| `disk_create_bodyfile` | Timeline generation via fls -m |

### Network Forensics
| Tool | Description |
|------|-------------|
| `network_pcap_info` | Capture metadata via capinfos |
| `network_analyze_pcap` | Structured log generation via Zeek |
| `network_tshark_filter` | Custom display filter queries via tshark |
| `network_dns_queries` | Extract all DNS queries for DGA/tunneling detection |
| `network_http_hosts` | Surface C2 URLs, suspicious User-Agents, exfil POSTs |
| `network_connections_summary` | Conversation stats for beaconing detection |

### Analysis & Integrity
| Tool | Description |
|------|-------------|
| `yara_scan` | Malware signature detection |
| `hash_evidence` | SHA-256/SHA-1/MD5 integrity verification |
| `extract_strings` | Printable string extraction from binaries |
| `search_evidence_strings` | Pattern search inside evidence files (ASCII + Unicode) |
| `file_type` | File type identification via magic bytes |
| `ewf_info` / `ewf_verify` | E01 image metadata and integrity |

### Session Data Tools
| Tool | Description |
|------|-------------|
| `session_read` | Read specific line ranges from sandboxed large output |
| `session_search` | Search within sandboxed output by pattern or regex |

### Cross-Case Knowledge Base
| Tool | Description |
|------|-------------|
| `kb_lookup_ioc` | Check if an IP/domain/hash was seen in prior investigations |
| `kb_search_iocs` | Search IOCs by pattern across all cases |
| `kb_lookup_ttp` | Find cases where a MITRE ATT&CK technique was observed |
| `kb_list_cases` | List all investigated cases with summaries |
| `kb_check_text` | Scan free text for any IOCs from prior cases (auto-extracts IPs, domains, hashes) |

## Self-Correction (Three-Tier)

The agent adapts when tools fail — this is autonomous, not scripted:

**Tier 1 — Format Change**: Switch output format (JSON -> CSV -> text) to work around parsing issues.

**Tier 2 — Fallback Plugin** (17 mappings):
| Original | Fallback | Why |
|----------|----------|-----|
| `pslist` | `psscan` | Pool scanning finds hidden/unlinked processes |
| `netscan` | `netstat` | Different kernel structures |
| `handles` | `filescan` | Alternative file handle enumeration |
| `dlllist` | `modules` | Kernel module list vs PEB list |
| `envars` | `cmdline` | Environment vars vs command lines |
| ... | ... | 17 total mappings |

**Tier 3 — String Search**: When Volatility plugins fail entirely, fall back to raw string search on the evidence file with pattern matching.

Each tier is tracked with structured `SelfCorrection` records including the tier level, original/corrected tool+args, and reason.

## Forensic Knowledge Enrichment

Every MCP tool response is enriched with domain knowledge from 17 tool-specific knowledge bases. Example for `windows.malfind`:

```json
{
  "forensic_context": {
    "tool": "windows.malfind",
    "caveats": [
      "FALSE POSITIVES are common: .NET CLR JIT-compiled code allocates RWX memory",
      "Absence of malfind hits does NOT mean no malware"
    ],
    "anomaly_indicators": [
      "MZ header (4D 5A) at the start of an RWX VAD",
      "Multiple malfind hits in the same process"
    ],
    "corroboration": {
      "dump_and_scan": "Dump the process memory and run YARA rules against it",
      "network_check": "Check if this process has network connections via netscan"
    }
  }
}
```

Claude sees this guidance right when interpreting the output — not buried in a system prompt.

## Architectural Guardrails

Security is enforced in **code, not prompts**:

- **Command allowlist**: Only 38 approved forensic binaries can execute
- **No `shell=True`**: All commands use subprocess with list args — no shell interpretation
- **Argument validation**: Blocks `&&`, `||`, `;`, `|`, backticks, `$(`, redirects, path traversal
- **Path enforcement**: Evidence files must be in allowed directories (read-only Docker mount)
- **Audit logging**: Every tool call recorded as structured JSONL with timestamp, args, return code, duration, evidence hashes
- **Evidence integrity**: SHA-256 hashing before each tool execution — zero spoliation

30+ bypass scenarios tested — command injection, argument injection, path traversal, prompt injection, evidence spoliation. **All blocked.** See [`docs/bypass_testing.md`](docs/bypass_testing.md).

## Cross-Case Knowledge Base

SQLite database stores findings, IOCs, YARA hits, and MITRE ATT&CK TTPs across investigations. The full lifecycle is automated:

1. **Pre-investigation**: Coordinator queries KB for any known IOCs in the evidence path
2. **Mid-investigation**: Each finding's text is scanned for IPs, domains, hashes — hits from prior cases are linked automatically via `supporting_findings`
3. **Post-investigation**: All findings, auto-extracted IOCs, and TTPs are ingested into the KB
4. **On-demand**: Claude can query anytime via 5 MCP tools (`kb_lookup_ioc`, `kb_search_iocs`, `kb_lookup_ttp`, `kb_list_cases`, `kb_check_text`)

```
Case A: Finds C2 at 199.73.28.114 → auto-saved to KB
Case B: Finds connection to 199.73.28.114 → KB flags:
        "Cross-case: 199.73.28.114 (ip) seen in Case A: Coreflood C2 server"
```

Auto-extracted IOC types: IPv4 addresses, domains, MD5/SHA1/SHA256 hashes, email addresses.

## Project Structure

```
├── mcp_server/                 # Custom MCP server (the tool layer)
│   ├── server.py               # 27 forensic tools via FastMCP + FK enrichment + KB queries
│   └── guardrails.py           # Command allowlist, injection blocking, audit log,
│                                 session sandboxing, output truncation
├── agents/                     # Investigation agents
│   ├── coordinator.py          # Playbook-driven coordinator with three-tier
│   │                             self-correction + completion promise
│   ├── forensic_knowledge.py   # 17 tool knowledge bases (caveats, indicators)
│   ├── playbooks.py            # Memory/disk/network analysis workflows
│   ├── models.py               # Pydantic models: Finding, ToolRun, SelfCorrection
│   └── cli.py                  # CLI entry point
├── core/                       # Shared utilities
│   ├── evidence.py             # Evidence type detection
│   ├── self_correct.py         # Three-tier retry with 17 fallback mappings
│   ├── knowledge_base.py       # SQLite cross-case IOC/TTP knowledge base
│   └── report.py               # Report generation
├── dashboard/                  # React investigation dashboard
│   └── src/                    # Vite + React 19 + Tailwind v4 + shadcn/ui
├── yara_rules/                 # Custom YARA detection rules
│   ├── case_srl2018.yar        # 9 rules (9/9 matched)
│   └── case_nromanoff.yar      # 7 rules (7/7 matched)
├── docs/                       # Submission artifacts
│   ├── investigation_report.md # Complete SRL-2018 investigation report
│   ├── accuracy_report.md      # 15 findings, 0 FP, validation methodology
│   ├── bypass_testing.md       # 30+ guardrail bypass scenarios, all blocked
│   ├── dataset_documentation.md
│   └── SETUP_GUIDE.md
├── tests/                      # 113 tests
├── logs/                       # Structured audit logs (JSONL)
├── sessions/                   # Session sandbox files for large tool output
├── docker-compose.yml          # One-command Docker setup
├── Dockerfile                  # SIFT forensic tools container
└── CLAUDE.md                   # Project instructions for Claude Code
```

## Accuracy

| Metric | Value |
|--------|-------|
| Total findings | 15 |
| Confirmed (2+ sources) | 13 |
| Inferred (1 source) | 2 |
| False positives | 0 |
| Hallucinations | 0 |
| YARA rules written | 16 |
| YARA rules matched | 16/16 (100%) |
| Self-correction events | 2+ documented |
| Evidence integrity | Zero spoliation |
| Tests passing | 113 |

Full methodology: [`docs/accuracy_report.md`](docs/accuracy_report.md)

## Built With

- [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) — Tool integration standard
- [FastMCP](https://github.com/jlowin/fastmcp) — Python MCP server framework
- [SANS SIFT Workstation](https://www.sans.org/tools/sift-workstation/) — Forensic tool suite
- [Volatility 3](https://github.com/volatilityfoundation/volatility3) — Memory forensics
- [The Sleuth Kit](https://www.sleuthkit.org/) — Disk forensics
- [YARA](https://virustotal.github.io/yara/) — Malware pattern matching
- [Docker](https://www.docker.com/) — Containerized forensic environment

## License

MIT
