# FIND EVIL! — Autonomous DFIR Agent


An autonomous digital forensics and incident response (DFIR) agent that investigates evidence files — memory dumps, disk images, network captures — using Claude Code as the reasoning engine and a custom MCP server wrapping 200+ SIFT Workstation tools inside Docker.

## How It Works

```
┌─────────────────────────────────────────────────────────┐
│  Claude Code (the reasoning agent)                      │
│  Decides what tools to run, interprets results,         │
│  self-corrects on failures, builds attack narratives    │
│                                                         │
│  ┌────────────────────────────────────────────────────┐  │
│  │  Custom MCP Server (tool layer)                    │  │
│  │  20+ forensic tools with architectural guardrails  │  │
│  │  Command allowlist, injection blocking, audit log  │  │
│  └──────────────────────┬─────────────────────────────┘  │
│                         │                                │
│  ┌──────────────────────▼─────────────────────────────┐  │
│  │  Docker Container — SIFT Workstation               │  │
│  │  Volatility 3, Sleuth Kit, YARA, tshark, strings   │  │
│  │  Evidence mounted read-only at /evidence/          │  │
│  └────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────┘
```

**Claude Code IS the agent.** It reasons like a senior DFIR analyst — triaging evidence, following evidence chains, self-correcting when tools fail, and separating observation from interpretation. The MCP server provides the tools. The Docker container provides the forensic environment.

## What It Found (SRL-2018 Case)

Full autonomous investigation of a 2GB Windows Server 2012 R2 memory dump:

- **Attack chain**: WMI lateral movement → PowerShell download cradle → Meterpreter C2
- **C2 domain**: `squirreldirectory.com` (decoded from base64 PowerShell payload)
- **C2 server**: `172.16.4.10:8080`
- **Compromised account**: `shieldbase\spsql` with plaintext password in WMI commands
- **7+ targeted hosts**: Domain controller, mail server, workstations, DMZ
- **Tools detected**: PowerView (Invoke-UserHunter), Metasploit RunAs32 stager
- **Data destruction**: Research document deleted
- **YARA**: 9/9 custom rules matched
- **MITRE ATT&CK**: 12 techniques mapped (T1047, T1059.001, T1055, T1078, etc.)

Full report: [`docs/investigation_report.md`](docs/investigation_report.md)

## Quick Start

### Prerequisites
- Docker Desktop

### Setup

```bash
# 1. Clone the repo
git clone https://github.com/SkylerLWatson/FIND-EVIL.git
cd FIND-EVIL

# 2. Build and start the SIFT container
docker compose up -d

# 3. Place evidence files in test_data/
# (mounted read-only at /evidence/ inside the container)

# 4. Open in Claude Code or Cursor — the MCP server connects automatically
```

### Run an Investigation

Just tell Claude Code:
```
Investigate /evidence/base-file-memory.img for signs of compromise
```

Claude will autonomously:
1. Triage with Volatility (psscan, netscan)
2. Hunt for IOCs with string search (C2 domains, encoded commands, credentials)
3. Decode PowerShell payloads
4. Trace process chains (parent-child relationships)
5. Cross-validate findings
6. Generate a structured report with MITRE ATT&CK mapping

### Headless Mode (no Claude Code needed)

```bash
# Set up OpenRouter API key
echo "OPENROUTER_API_KEY=your-key-here" > .env

# Run with Nemotron 120B (free)
python -m agents.investigator /evidence/memory.img --case CASE-001
```

## Project Structure

```
├── mcp_server/                 # Custom MCP server (the tool layer)
│   ├── server.py               # 20+ forensic tool wrappers via FastMCP
│   └── guardrails.py           # Architectural security — command allowlist,
│                                 injection blocking, audit logging
├── agents/                     # Investigation agents
│   ├── tools.py                # Docker exec routing, tool implementations
│   ├── investigator.py         # Headless LLM agent (OpenRouter/Nemotron)
│   ├── coordinator.py          # Fixed-playbook agent (no LLM needed)
│   ├── prompts.py              # Investigation methodology prompt
│   ├── forensic_knowledge.py   # Domain knowledge injected per-tool
│   └── playbooks.py            # Memory/disk/network analysis workflows
├── core/                       # Shared utilities
│   ├── evidence.py             # Evidence type detection
│   ├── self_correct.py         # Volatility plugin fallback mappings
│   └── report.py               # Report generation
├── yara_rules/                 # Custom YARA detection rules
│   └── case_srl2018.yar        # 9 rules — all validated against evidence
├── docs/                       # Documentation
│   └── investigation_report.md # Complete SRL-2018 investigation report
├── tests/                      # Test suite (48 tests)
├── docker-compose.yml          # One-command Docker setup
├── Dockerfile                  # SIFT forensic tools container
└── CLAUDE.md                   # Project instructions for Claude Code
```

## Key Tools

| MCP Tool | What It Does |
|----------|-------------|
| `volatility_run` | Run Volatility 3 plugins (psscan, netscan, malfind, modscan, etc.) |
| `search_evidence_strings` | Search for string patterns in evidence (C2 domains, credentials, event logs) |
| `hash_evidence` | SHA-256/MD5 integrity verification |
| `yara_scan` | Malware signature detection |
| `disk_partitions` / `disk_list_files` | Sleuth Kit disk forensics |
| `network_tshark_filter` | Network capture analysis |
| `extract_strings` | Raw string extraction from binaries |

## Architectural Guardrails

Security is enforced in **code, not prompts**. The LLM cannot bypass these regardless of prompt injection:

- **Command allowlist**: Only 32 approved forensic binaries can execute
- **No shell=True**: All commands use subprocess with list args
- **Argument validation**: Blocks `&&`, `||`, `;`, `|`, backticks, `$(`, redirects
- **Path enforcement**: Evidence files must be in `/evidence/` (read-only mount)
- **Audit logging**: Every tool call recorded with timestamp, args, return code, duration

## Self-Correction Examples

The agent adapts when tools fail:

| Failure | Self-Correction |
|---------|----------------|
| `pslist` returns empty | Switches to `psscan` (pool scanning vs list walking) |
| `cmdline`/`dlllist` empty for a PID | Uses `search_evidence_strings` to find command lines in memory |
| String search returns too much noise | Narrows pattern, switches encoding (ascii → unicode → both) |
| `netscan --pid` not supported | Drops the filter, runs full netscan |

## Judging Criteria Alignment

1. **Autonomous execution quality** (tiebreaker) — Claude Code drives the entire investigation, making tool decisions, following evidence chains, self-correcting
2. **IR accuracy** — Found all key indicators: C2, credentials, lateral movement, attack tools, data destruction
3. **Breadth & depth** — Deep analysis: decoded payloads, traced process chains, extracted event logs from memory, YARA scanning
4. **Constraint implementation** — Architectural guardrails in code, not prompts
5. **Audit trail quality** — Every tool call logged with JSON structure, timestamps, evidence hashes
6. **Usability** — `docker compose up -d` then ask Claude Code to investigate

## License

MIT
