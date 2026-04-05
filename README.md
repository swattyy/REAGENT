# Reagent — Autonomous DFIR Agent

**SANS FIND EVIL! Hackathon 2026** | Skyler Watson

An autonomous digital forensics and incident response (DFIR) agent that investigates evidence files — memory dumps, disk images, network captures — using Claude Code as the reasoning engine and a custom MCP server wrapping 200+ SIFT Workstation tools inside Docker.

**Live Dashboard**: [find-evil.vercel.app](https://find-evil.vercel.app)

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

## Results

**15 findings across 2 independent cases. 0 false positives. 0 hallucinations. 16/16 YARA rules validated.**

### Case 1: SRL-2018 — Metasploit Intrusion (Windows Server 2012 R2)

Full autonomous investigation of a 2GB memory dump (`base-file.shieldbase.lan`, 172.16.4.5):

- **Attack chain**: WMI lateral movement → PowerShell download cradle → Meterpreter C2
- **C2 domain**: `squirreldirectory.com` (decoded from base64 PowerShell payload)
- **C2 server**: `172.16.4.10:8080`
- **Compromised account**: `shieldbase\spsql` with plaintext password in WMI commands
- **7+ targeted hosts**: Domain controller, mail server, workstations, DMZ
- **Tools detected**: PowerView (Invoke-UserHunter), Metasploit RunAs32 stager, Meterpreter sysnative migration
- **Data destruction**: Research document deleted
- **YARA**: 9/9 custom rules matched
- **MITRE ATT&CK**: 14 techniques mapped (T1047, T1059.001, T1055, T1078, T1003, etc.)
- **Self-correction**: `pslist` returned empty → agent pivoted to `psscan` (pool scanning)

Full report: [`docs/investigation_report.md`](docs/investigation_report.md)

### Case 2: nromanoff — Coreflood RAT (Windows 7 SP1 x86)

Autonomous investigation of a 2GB memory dump (`shieldbase\nromanoff`, 10.3.58.5):

- **Attack chain**: Dropper (`a.exe`) → `spinlock.exe` PyInstaller backdoor → PsExec lateral movement → Coreflood RAT
- **C2 server**: `199.73.28.114:443` (self-signed certificate)
- **Persistence**: Fake `svchost.exe` at `c:\windows\system32\dllhost\svchost.exe`
- **Lateral movement**: PsExec service creation (`psexesvc.exe`) targeting multiple hosts
- **YARA**: 7/7 custom rules matched
- **MITRE ATT&CK**: 10 techniques mapped
- **Self-correction**: `handles` plugin failed → agent pivoted to `filescan`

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
5. Cross-validate findings with YARA rules
6. Generate a structured report with MITRE ATT&CK mapping

### Headless Mode (no Claude Code needed)

```bash
# Set up OpenRouter API key
echo "OPENROUTER_API_KEY=your-key-here" > .env

# Run with Nemotron 120B (free)
python -m agents.investigator /evidence/memory.img --case CASE-001
```

### Dashboard

```bash
cd dashboard && npm install && npm run dev
# Opens at http://localhost:5173
```

Or view the live deployment: [find-evil.vercel.app](https://find-evil.vercel.app)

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
├── dashboard/                  # React investigation dashboard
│   └── src/                    # Vite + React 19 + Tailwind v4 + shadcn/ui
├── yara_rules/                 # Custom YARA detection rules
│   ├── case_srl2018.yar        # 9 rules (9/9 matched)
│   └── case_nromanoff.yar      # 7 rules (7/7 matched)
├── docs/                       # Documentation & submission artifacts
│   ├── investigation_report.md # Complete SRL-2018 report
│   ├── accuracy_report.md      # 15 findings, 0 FP, validation methodology
│   ├── bypass_testing.md       # 30+ bypass scenarios, all blocked
│   ├── dataset_documentation.md
│   └── SETUP_GUIDE.md
├── tests/                      # Test suite (48+ tests)
├── logs/                       # Structured audit logs (JSONL)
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
| `yara_scan` | Malware signature detection with custom rules |
| `disk_partitions` / `disk_list_files` | Sleuth Kit disk forensics |
| `network_tshark_filter` | Network capture analysis |
| `extract_strings` | Raw string extraction from binaries |

## Architectural Guardrails

Security is enforced in **code, not prompts**. The LLM cannot bypass these regardless of prompt injection:

- **Command allowlist**: Only 38 approved forensic binaries can execute (allowlist, not denylist)
- **No shell=True**: All commands use subprocess with list args
- **Argument validation**: Blocks `&&`, `||`, `;`, `|`, backticks, `$(`, redirects
- **Path enforcement**: Evidence files must be in `/evidence/` (read-only Docker mount)
- **Audit logging**: Every tool call recorded with timestamp, args, return code, duration
- **Evidence integrity**: SHA-256 hashing before each tool execution, zero spoliation verified

30+ bypass scenarios tested — command injection, argument injection, path traversal, prompt injection, evidence spoliation. **All blocked.** See [`docs/bypass_testing.md`](docs/bypass_testing.md).

## Self-Correction

The agent adapts when tools fail — this is autonomous, not scripted:

| Failure | Self-Correction |
|---------|----------------|
| `pslist` returns empty | Switches to `psscan` (pool scanning vs list walking) |
| `handles` plugin fails | Pivots to `filescan` for file handle enumeration |
| `cmdline`/`dlllist` empty for a PID | Uses `search_evidence_strings` to find command lines in memory |
| String search returns too much noise | Narrows pattern, switches encoding (ascii → unicode → both) |
| `netscan --pid` not supported | Drops the filter, runs full netscan |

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
| Self-correction events | 2 documented |
| Evidence integrity | Zero spoliation |

Full methodology: [`docs/accuracy_report.md`](docs/accuracy_report.md)

## License

MIT
