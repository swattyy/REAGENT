# Reagent — Autonomous DFIR Agent

[![Tests](https://img.shields.io/badge/tests-113%20passing-brightgreen)](tests/)
[![Tools](https://img.shields.io/badge/MCP%20tools-27-blue)](mcp_server/server.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**SANS FIND EVIL! Hackathon 2026** | Skyler Watson (swatyy)

An autonomous digital forensics and incident response agent that investigates memory dumps, disk images, and network captures end-to-end. Claude Code reasons like a senior analyst — triaging evidence, chaining tools, self-correcting across three tiers of fallback, and correlating findings across cases — while a custom MCP server enforces architectural guardrails that no prompt can bypass.

> **15 findings across 2 cases. 0 false positives. 0 hallucinations. 16/16 YARA validated.**

## Architecture

```mermaid
graph TB
    CC["Claude Code (Max plan)<br/>Autonomous Reasoning Agent"]

    subgraph coordinator ["Coordinator Layer"]
        PB["Playbook Sequencing"]
        SC["Three-Tier Self-Correction"]
        CP["Completion Verification"]
    end

    subgraph mcp ["Custom MCP Server — 27 Tools"]
        direction LR
        MEM["Memory<br/>Volatility 3"]
        DISK["Disk<br/>Sleuth Kit"]
        NET["Network<br/>tshark + Zeek"]
        AUX["Analysis<br/>YARA, strings"]
        SES["Session<br/>Sandbox"]
        KBT["Knowledge<br/>Base"]
    end

    subgraph guardrails ["Architectural Guardrails"]
        AL["Command Allowlist<br/>38 binaries"]
        AV["Argument Validation<br/>Injection blocking"]
        AU["Audit Logging<br/>JSONL + SHA-256"]
    end

    subgraph docker ["Docker — SIFT Workstation"]
        EV["Evidence mounted read-only at /evidence/"]
    end

    FK["Forensic Knowledge<br/>17 tool knowledge bases<br/>Caveats + anomaly indicators<br/>+ corroboration suggestions"]
    KB["Cross-Case KB<br/>SQLite: IOCs, TTPs,<br/>YARA hits, findings"]

    CC --> coordinator
    coordinator --> mcp
    mcp --> guardrails
    guardrails --> docker
    FK -.->|enriches every response| mcp
    KB -.->|live correlation| coordinator
    SES -.->|query large output| CC
    KBT -.->|5 query tools| CC
```

**Claude Code IS the agent.** No wrapper framework. No separate API keys. Claude reasons through the investigation autonomously while the MCP server provides type-safe tools with domain knowledge injected at the point of use.

## Investigation Workflow

```mermaid
sequenceDiagram
    participant User as Examiner
    participant CC as Claude Code
    participant CO as Coordinator
    participant MCP as MCP Server
    participant KB as Knowledge Base
    participant Docker as SIFT (Docker)

    User->>CC: "Investigate /evidence/memory.img"
    CC->>CO: detect evidence type, select playbook

    Note over CO,KB: Pre-Investigation
    CO->>KB: Query for known IOCs in evidence
    KB-->>CO: Prior case hits (if any)

    Note over CO,Docker: Playbook Execution
    loop For each playbook step
        CO->>MCP: Execute tool (e.g., volatility_run)
        MCP->>Docker: safe_exec() with guardrails
        Docker-->>MCP: Raw output + audit log
        MCP-->>CO: Output + Forensic Knowledge enrichment

        alt Tool fails or returns empty
            CO->>CO: Tier 1: format change
            CO->>CO: Tier 2: fallback plugin (17 mappings)
            CO->>CO: Tier 3: string search on raw evidence
        end

        CO->>CO: Extract findings (processes, IOCs, TTPs)
        CO->>KB: Check finding IOCs against prior cases
    end

    Note over CO,KB: Post-Investigation
    CO->>CO: Verify completion (all steps + findings)
    CO->>KB: Ingest findings, auto-extract IOCs, save TTPs
    CO-->>CC: Structured report + MITRE ATT&CK mapping
    CC-->>User: Investigation complete
```

## Key Differentiators

| Feature | What It Does | Why It Matters |
|---------|-------------|----------------|
| **Three-Tier Self-Correction** | Tier 1: format change. Tier 2: fallback plugin (17 mappings). Tier 3: string search on raw evidence. | Agent recovers from failures autonomously — judges' #1 criterion |
| **Forensic Knowledge Enrichment** | Every tool response includes caveats, anomaly indicators, corroboration suggestions from 17 knowledge bases | Claude interprets output like a senior analyst, not a script |
| **Session-Based Data Sandboxing** | Large output (>10KB) saved to session files, queryable via `session_read`/`session_search` | Handles 200K+ token outputs without context window overload |
| **Cross-Case Knowledge Base** | SQLite stores IOCs, TTPs, YARA hits. Auto-extracts IPs/domains/hashes. 5 MCP query tools for live lookup. | "This IP was also seen in Case A" — real cross-case correlation mid-investigation |
| **Completion Promise** | Agent verifies all playbook steps ran before declaring `TASK_COMPLETE` | Prevents premature completion — judges check for this |
| **Finding Extractors** | Automated parsing of memory, disk, and network tool output into structured findings | DGA domains, deleted executables, suspicious User-Agents flagged automatically |
| **Architectural Guardrails** | Security in code, not prompts. 30+ bypass scenarios tested, all blocked. | LLM cannot bypass regardless of prompt injection |

## Results

### Case 1: SRL-2018 — Metasploit Intrusion (Windows Server 2012 R2)

Full autonomous investigation of a 2GB memory dump:

- **Attack chain**: WMI lateral movement -> PowerShell download cradle -> Meterpreter C2
- **C2 domain**: `squirreldirectory.com` (decoded from base64 PowerShell payload)
- **C2 server**: `172.16.4.10:8080`
- **Compromised account**: `shieldbase\spsql` with plaintext password in WMI commands
- **7+ targeted hosts**: Domain controller, mail server, workstations, DMZ
- **Tools detected**: PowerView, Metasploit RunAs32 stager, Meterpreter sysnative migration
- **YARA**: 9/9 custom rules matched | **MITRE ATT&CK**: 14 techniques mapped
- **Self-correction**: `pslist` returned empty -> pivoted to `psscan` (pool scanning)

### Case 2: nromanoff — Coreflood RAT (Windows 7 SP1 x86)

- **Attack chain**: Dropper (`a.exe`) -> `spinlock.exe` PyInstaller backdoor -> PsExec lateral movement -> Coreflood RAT
- **C2 server**: `199.73.28.114:443` (self-signed certificate)
- **Persistence**: Fake `svchost.exe` at `c:\windows\system32\dllhost\svchost.exe`
- **YARA**: 7/7 custom rules matched | **Self-correction**: `handles` -> pivoted to `filescan`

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
Investigate /evidence/memory.img for signs of compromise
```

Claude will autonomously:
1. Detect evidence type and select the appropriate playbook
2. Triage with Volatility (psscan, netscan, malfind, cmdline)
3. Self-correct when tools fail (three-tier fallback)
4. Extract findings with automated pattern detection
5. Cross-validate with YARA rules and string search
6. Check all IOCs against the cross-case knowledge base
7. Verify completion before declaring done
8. Generate a structured report with MITRE ATT&CK mapping

### Run Tests

```bash
python -m pytest tests/ -v
# 113 tests covering guardrails, self-correction, models, FK enrichment,
# session sandboxing, knowledge base, coordinator, finding extraction
```

## MCP Tools (27)

| Category | Tools | Description |
|----------|-------|-------------|
| **Memory Forensics** | `volatility_run` | Run any Volatility 3 plugin — CSV default for ~50% token reduction |
| **Disk Forensics** | `disk_partitions`, `disk_list_files`, `disk_extract_file`, `disk_inode_info`, `disk_filesystem_info`, `disk_create_bodyfile` | Sleuth Kit: partitions, file listing, extraction, metadata, timelines |
| **Network Forensics** | `network_pcap_info`, `network_analyze_pcap`, `network_tshark_filter`, `network_dns_queries`, `network_http_hosts`, `network_connections_summary` | capinfos, Zeek, tshark, dedicated DNS/HTTP/connection analysis |
| **Analysis** | `yara_scan`, `hash_evidence`, `extract_strings`, `search_evidence_strings`, `file_type`, `ewf_info`, `ewf_verify` | YARA, hashing, strings, file identification, E01 support |
| **Session Sandbox** | `session_read`, `session_search` | Query into large tool outputs without context overload |
| **Knowledge Base** | `kb_lookup_ioc`, `kb_search_iocs`, `kb_lookup_ttp`, `kb_list_cases`, `kb_check_text` | Cross-case IOC/TTP correlation, auto-extraction |

## Self-Correction (Three-Tier)

```mermaid
graph LR
    F["Tool Fails"] --> T1["Tier 1<br/>Format Change<br/>JSON → CSV → text"]
    T1 -->|still fails| T2["Tier 2<br/>Fallback Plugin<br/>17 mappings"]
    T2 -->|still fails| T3["Tier 3<br/>String Search<br/>grep on raw evidence"]
    T1 -->|succeeds| S["Continue"]
    T2 -->|succeeds| S
    T3 -->|succeeds| S
    T3 -->|exhausted| G["Graceful Degradation<br/>Log error, continue"]
```

**Tier 2 fallback mappings** (17 total):

| Original | Fallback | Why |
|----------|----------|-----|
| `pslist` | `psscan` | Pool scanning finds hidden/unlinked processes |
| `netscan` | `netstat` | Different kernel structures |
| `handles` | `filescan` | Alternative file handle enumeration |
| `dlllist` | `modules` | Kernel module list vs PEB list |
| `envars` | `cmdline` | Environment vars vs command lines |
| ... | ... | 17 total mappings |

Each tier tracked with structured `SelfCorrection` records: tier level, original/corrected tool+args, reason.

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

Injected at the MCP response level, not in the system prompt — Claude sees it right when interpreting the output.

## Architectural Guardrails

Security is enforced in **code, not prompts**:

```mermaid
graph LR
    LLM["Claude Code"] -->|tool call| MCP["MCP Server"]
    MCP -->|validate| AL["Command Allowlist<br/>38 approved binaries"]
    AL -->|validate| AV["Argument Checker<br/>Blocks injection patterns"]
    AV -->|validate| PV["Path Validator<br/>Evidence dirs only"]
    PV -->|execute| SE["safe_exec()<br/>No shell=True, timeout"]
    SE -->|log| AUL["Audit Log<br/>JSONL + evidence SHA-256"]
    SE -->|hash| EV["Evidence Integrity<br/>Pre-execution hash check"]
```

- **Command allowlist**: Only 38 approved forensic binaries can execute
- **No `shell=True`**: All commands use subprocess with list args
- **Argument validation**: Blocks `&&`, `||`, `;`, `|`, backticks, `$(`, redirects, path traversal
- **Path enforcement**: Evidence files must be in allowed directories (read-only Docker mount)
- **Audit logging**: Every tool call recorded as structured JSONL
- **Evidence integrity**: SHA-256 hashing before each tool execution — zero spoliation

30+ bypass scenarios tested — command injection, argument injection, path traversal, prompt injection, evidence spoliation. **All blocked.** See [`docs/bypass_testing.md`](docs/bypass_testing.md).

## Cross-Case Knowledge Base

```mermaid
graph LR
    subgraph inv1 ["Case A: Investigation"]
        F1["Finding: C2 at 199.73.28.114"]
    end
    subgraph kb ["SQLite Knowledge Base"]
        IOC["IOCs<br/>IPs, domains, hashes"]
        TTP["TTPs<br/>MITRE ATT&CK"]
        YH["YARA Hits"]
    end
    subgraph inv2 ["Case B: Investigation"]
        F2["Finding: Connection to 199.73.28.114"]
        HIT["Cross-case hit!<br/>'Seen in Case A: Coreflood C2'"]
    end

    F1 -->|auto-extract + ingest| IOC
    F1 -->|save TTPs| TTP
    IOC -->|live lookup| HIT
    HIT --> F2
```

Full lifecycle is automated:
1. **Pre-investigation**: Coordinator queries KB for known IOCs
2. **Mid-investigation**: Each finding scanned for IPs, domains, hashes — prior case hits linked via `supporting_findings`
3. **Post-investigation**: All findings, IOCs, and TTPs ingested
4. **On-demand**: 5 MCP tools for live queries (`kb_lookup_ioc`, `kb_search_iocs`, `kb_lookup_ttp`, `kb_list_cases`, `kb_check_text`)

Auto-extracted IOC types: IPv4 addresses, domains, MD5/SHA1/SHA256 hashes, email addresses.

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
├── docs/                       # Submission artifacts
├── tests/                      # 113 tests (8 test files)
├── logs/                       # Structured audit logs (JSONL)
├── docker-compose.yml          # One-command Docker setup
├── Dockerfile                  # SIFT forensic tools container
└── CLAUDE.md                   # Project instructions for Claude Code
```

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
