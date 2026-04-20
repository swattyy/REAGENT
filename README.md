# Reagent

[![Tests](https://img.shields.io/badge/tests-113%20passing-brightgreen)](tests/)
[![Tools](https://img.shields.io/badge/MCP%20tools-30-blue)](mcp_server/server.py)
[![SIFT Tools](https://img.shields.io/badge/SIFT%20tools-200%2B-orange)](https://www.sans.org/tools/sift-workstation/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://python.org)
[![Docker](https://img.shields.io/badge/docker-required-blue)](https://docker.com)

An autonomous digital forensics and incident response (DFIR) agent. Reagent investigates memory dumps, disk images, network captures, and timelines through a custom MCP server that wraps 200+ SIFT Workstation tools with type-safe interfaces, forensic domain knowledge, and architectural security guardrails.

Built for the [SANS FIND EVIL! Hackathon 2026](https://findevil.devpost.com/) by [swatyy](https://github.com/swattyy).

---

## Table of Contents

- [How It Works](#how-it-works)
- [Architecture](#architecture)
- [Setup Guide](#setup-guide)
- [Usage](#usage)
- [Results](#results)
- [MCP Tools](#mcp-tools)
- [Self-Correction](#self-correction)
- [Forensic Knowledge Enrichment](#forensic-knowledge-enrichment)
- [Guardrails](#guardrails)
- [Cross-Case Knowledge Base](#cross-case-knowledge-base)
- [Live Investigation Dashboard](#live-investigation-dashboard)
- [Project Structure](#project-structure)
- [Built With](#built-with)

---

## How It Works

Claude Code drives the investigation autonomously. A custom MCP server provides 30 forensic tools backed by the core [SANS SIFT Workstation](https://www.sans.org/tools/sift-workstation/) stack running inside a Docker container (Volatility 3, Sleuth Kit, Plaso, tshark, YARA, EWF tools, and more). Every tool response is enriched with domain knowledge (caveats, anomaly indicators, corroboration suggestions) from 17 forensic knowledge bases, so Claude interprets output with the context a senior analyst would have.

```
Examiner                Claude Code              MCP Server          SIFT Workstation
   |                        |                        |                    (Docker)
   |-- "Investigate this" ->|                        |                      |
   |                        |-- detect evidence ---->|                      |
   |                        |   type & playbook      |                      |
   |                        |                        |                      |
   |                        |-- query KB for ------->|                      |
   |                        |   known IOCs           |                      |
   |                        |                        |                      |
   |                        |   [for each step]      |                      |
   |                        |-- run tool ----------->|-- safe_exec() ------>|
   |                        |                        |   (guardrails)       |
   |                        |                        |<-- raw output -------|
   |                        |<-- output + forensic --|                      |
   |                        |   knowledge enrichment |                      |
   |                        |                        |                      |
   |                        |-- extract findings --->|                      |
   |                        |-- cross-check KB ----->|                      |
   |                        |                        |                      |
   |                        |   [if tool fails]      |                      |
   |                        |-- self-correct ------->|                      |
   |                        |   tier 1/2/3 fallback  |                      |
   |                        |                        |                      |
   |                        |-- verify completion -->|                      |
   |                        |-- ingest to KB ------->|                      |
   |<-- report + ATT&CK ----|                        |                      |
```

## Architecture

```mermaid
graph TB
    CC["Claude Code<br/>Reasoning Engine"]

    subgraph coordinator ["Coordinator"]
        PB["Playbook<br/>Sequencing"]
        SC["Self-Correction<br/>3-Tier Fallback"]
        CP["Completion<br/>Verification"]
    end

    subgraph mcp ["MCP Server (30 Tools)"]
        direction LR
        MEM["Memory<br/>Volatility 3"]
        DISK["Disk<br/>Sleuth Kit"]
        NET["Network<br/>tshark"]
        TL["Timeline<br/>Plaso"]
        AUX["Analysis<br/>YARA, strings"]
        SES["Session<br/>Sandbox"]
        KBT["Knowledge<br/>Base"]
    end

    subgraph guardrails ["Guardrails (Code-Level)"]
        AL["Allowlist<br/>38 binaries"]
        AV["Arg Validation<br/>Injection blocking"]
        AU["Audit Log<br/>JSONL + SHA-256"]
    end

    subgraph sift ["SIFT Stack (Docker container)"]
        EV["Evidence files<br/>read-only mount"]
        TOOLS["Core forensic tools<br/>Volatility 3, TSK, Plaso,<br/>tshark, YARA, EWF"]
    end

    FK["17 Forensic Knowledge Bases"]
    KB["Cross-Case KB (SQLite)"]

    CC --> coordinator
    coordinator --> mcp
    mcp --> guardrails
    guardrails --> sift
    FK -.->|enriches every response| mcp
    KB -.->|live IOC correlation| coordinator
```

---

## Setup Guide

Everything you need to go from zero to running forensic investigations.

### Prerequisites

| Requirement | Required | Download |
|-------------|----------|----------|
| **Docker Desktop** (or Docker Engine + Compose v2 on Linux) | Yes | [docker.com](https://www.docker.com/products/docker-desktop/) |
| **Claude Code** | Yes | [claude.ai/claude-code](https://claude.ai/claude-code) (VS Code extension or CLI) |
| **Git** | Yes | [git-scm.com](https://git-scm.com/downloads) |
| **Node.js** | Optional (dashboard) | [nodejs.org](https://nodejs.org/) |

> **Note**: You do NOT need to install any forensic tools manually. Volatility 3, Sleuth Kit, Plaso, tshark, YARA, EWF tools, and everything else ship inside the Docker image.

### Step 1: Clone and Build

```bash
git clone https://github.com/swattyy/REAGENT.git
cd REAGENT
bash setup.sh
```

`setup.sh` is a thin wrapper that:

1. Verifies Docker Desktop is installed and running
2. Runs `docker compose build` to produce the `reagent-sift` image (~5–10 minutes the first time; cached after that)
3. Runs the in-container healthcheck to verify Volatility, Sleuth Kit, Plaso, tshark, YARA, and EWF tools are all wired up
4. Creates the host-side working directories (`test_data/`, `cases/`, `logs/`, `live/`)

If you'd rather build by hand instead of using the wrapper:

```bash
docker compose build
docker compose run --rm --entrypoint /app/healthcheck.sh sift
```

**Uninstall** is `docker compose down && docker rmi reagent-sift` — nothing else is installed on the host.

### Step 2: Add Evidence Files

Place your evidence files in the `test_data/` directory:

```
test_data/
  memory.vmem          # Memory dumps (.vmem, .raw, .dmp, .lime, .mem)
  disk.dd              # Disk images (.dd, .E01, .img, .vhd, .vmdk)
  capture.pcap         # Network captures (.pcap, .pcapng)
  timeline.plaso       # Plaso timelines (.plaso)
```

Evidence is always accessed **read-only**. Your evidence files are never modified.

> **Sample case data** is available from SANS: [sansorg.egnyte.com/fl/HhH7crTYT4JK](https://sansorg.egnyte.com/fl/HhH7crTYT4JK)

### Step 3: Open in Claude Code

Open the `REAGENT` folder in VS Code with the [Claude Code extension](https://marketplace.visualstudio.com/items?itemName=anthropic.claude-code) installed.

The MCP server connects automatically via `.mcp.json` — no manual server start needed. You should see `sift-forensics` in your MCP server list (check with `/mcp` in Claude Code).

### Troubleshooting

<details>
<summary><b>Docker build fails</b></summary>

Check `docker-build.log` in the repo root — `setup.sh` redirects the full build output there. The most common failures are network-flakiness during the `apt-get` steps (rerun `bash setup.sh`) and the occasional buildkit snapshot race on Windows (`docker compose build` a second time clears it).
</details>

<details>
<summary><b>sift-forensics MCP failed to connect</b></summary>

1. Make sure Docker Desktop is running (`docker info` should succeed).
2. Make sure the image exists: `docker image ls reagent-sift`. If not, run `docker compose build`.
3. Confirm `.mcp.json` points at `docker compose run ...`. If you edited it, restore from git.
4. Re-open Claude Code — it only re-reads `.mcp.json` on session start.
</details>

<details>
<summary><b>Investigation can't find the evidence file</b></summary>

If you're invoking the CLI from Git Bash on Windows, MSYS rewrites leading-slash paths — prefix with `MSYS_NO_PATHCONV=1`. Evidence paths inside the container always live under `/evidence/...` (the `./test_data` host directory is mounted read-only there).
</details>

<details>
<summary><b>E01 disk images fail with "Unable to open source image"</b></summary>

`docker-compose.yml` already ships `devices: [/dev/fuse]` and `cap_add: [SYS_ADMIN]` so `ewfmount` can expose E01 segments to Sleuth Kit. If this still fails, confirm Docker Desktop's WSL2 backend has FUSE support enabled (Settings → Resources → Advanced) and that the E01 file and all its segment files live under `./test_data/`.
</details>

<details>
<summary><b>Start over from scratch</b></summary>

```bash
docker compose down
docker rmi reagent-sift
bash setup.sh
```
</details>

<details>
<summary><b>Tests fail</b></summary>

```bash
docker compose run --rm --entrypoint python3 sift -m pytest tests/ -v
```

All 113 tests should pass inside the container. Running pytest on the host works too, but only if you've manually installed Python deps with `pip install -r requirements.txt`.
</details>

---

## Usage

### Run an Investigation

**Option A — Claude Code (recommended).** Open the `REAGENT` folder in VS Code with the [Claude Code extension](https://marketplace.visualstudio.com/items?itemName=anthropic.claude-code) installed. The MCP server connects automatically via `.mcp.json` — check with `/mcp` in Claude Code. Then tell Claude what to do:

```
Investigate /evidence/memory.vmem for signs of compromise
```

**Option B — one-shot wrapper.** Runs the full investigation end-to-end: Docker coordinator, case artifacts, PDF report, and (if `REAGENT_VAULT` is set) an Obsidian vault note.

```bash
bash investigate.sh MY-CASE-001 /evidence/memory.vmem
```

Output streams live in your terminal (per-step progress, findings as they're identified, elapsed time). It's also tee'd to `cases/MY-CASE-001/run.log`. Want a second view in another terminal?

```bash
tail -f cases/MY-CASE-001/run.log          # Linux / macOS / Git Bash
Get-Content -Wait -Tail 50 cases/MY-CASE-001/run.log   # PowerShell
```

**Option C — direct CLI.** Skip the wrapper and just run the coordinator:

```bash
MSYS_NO_PATHCONV=1 docker compose run --rm \
  --entrypoint python3 sift \
  -m agents.cli /evidence/memory.vmem --case MY-CASE-001
```

(Drop the `MSYS_NO_PATHCONV=1` on Linux/macOS — it's only needed inside Git Bash on Windows.)

Claude will:
1. Detect evidence type and select the appropriate playbook (memory, disk, network, or timeline)
2. Triage with the right toolset (Volatility for memory, tshark for PCAPs, Sleuth Kit for disk, Plaso for timelines)
3. Self-correct when tools fail (three-tier fallback)
4. Extract findings with automated pattern detection
5. Cross-check IOCs against the knowledge base for prior case correlation
6. Verify all playbook steps completed before finishing
7. Generate a structured report with MITRE ATT&CK mapping

Each investigation lands the following artifacts on the host:

| Path | Content |
|------|---------|
| `cases/<CASE-ID>/report.json` | Raw `InvestigationReport` (audit trail) |
| `cases/<CASE-ID>/report.txt` | Human-readable summary |
| `cases/<CASE-ID>/case.json` | Dashboard-format case JSON (feeds the PDF + React UI) |
| `cases/<CASE-ID>/progress.json` | Per-step coordinator progress |
| `cases/<CASE-ID>/run.log` | Full stdout of the run (when invoked through `investigate.sh`) |
| `reports/DFIR_Report_<CASE-ID>.pdf` | 13-section Mandiant/CrowdStrike-style PDF deliverable |

### Start a Named Case (Optional)

```bash
bash new-case.sh CASE-001 /path/to/evidence "Your Name"
cd cases/CASE-001
claude    # Opens Claude Code scoped to this case
```

This creates a case directory with its own `CLAUDE.md` and MCP config, useful for organizing multi-case work.

### Live Dashboard (Optional)

```bash
cd dashboard && npm run dev     # React UI at http://localhost:5173
python live/server.py            # WebSocket server for real-time events
```

Watch tool calls and findings stream in real time as Claude investigates.

### Run Tests

```bash
python -m pytest tests/ -v
# 113 tests across guardrails, self-correction, coordinator, models,
# evidence detection, FK enrichment, knowledge base, and sessions
```

---

## Results

### Case 1: SRL-2018 (Metasploit Intrusion)

Windows Server 2012 R2 memory dump, 2GB.

- WMI lateral movement to PowerShell download cradle to Meterpreter C2
- C2 domain `squirreldirectory.com` decoded from base64 PowerShell payload
- C2 server at `172.16.4.10:8080`
- Compromised service account `shieldbase\spsql` with plaintext password in WMI commands
- 7+ targeted hosts including domain controller, mail server, and workstations
- Tools: PowerView, Metasploit RunAs32 stager, Meterpreter sysnative migration
- 9/9 YARA rules matched, 14 MITRE ATT&CK techniques mapped
- Self-correction: `pslist` returned empty, pivoted to `psscan` (pool tag scanning)

### Case 2: nromanoff (Coreflood RAT)

Windows 7 SP1 x86 memory dump.

- Dropper `a.exe` to `spinlock.exe` PyInstaller backdoor to PsExec lateral movement to Coreflood RAT
- C2 at `199.73.28.114:443` with self-signed certificate
- Persistence via fake `svchost.exe` at `c:\windows\system32\dllhost\svchost.exe`
- 7/7 YARA rules matched
- Self-correction: `handles` plugin failed, pivoted to `filescan`

### Case 3: CTU-13 (Neris Botnet)

Network capture, 323K packets over 4.8 hours.

- Infected host `147.32.84.165` running Neris botnet
- Multi-channel C2: IRC (`irc.zief.pl`), HTTP (`nucleardiscover.com`, `mewgost.com`, `finalcortex.com`)
- DGA activity: `jidsfijw.com`, `ksdiiewj.com`, `fgiiawee.com`, `hcuewgbbnfdu1ew.com`
- 6 malware executables downloaded from `nocomcom.com`, `coolnuff.com`, `ebatmoyhuy.com`
- Spam relay infrastructure: MX lookups for gmail/hotmail/yahoo/aol, SMTP relay attempts
- 11MB data exfiltration to `212.117.171.138`
- Raw IP C2 on non-standard ports: `77.79.4.96:41422`, `60.199.114.56:10298`

Full reports: [`docs/investigation_report.md`](docs/investigation_report.md) | [`docs/accuracy_report.md`](docs/accuracy_report.md)

### Accuracy

| Metric | Value |
|--------|-------|
| Findings | 15+ across 3 cases |
| False positives | 0 |
| Hallucinations | 0 |
| YARA rules | 16/16 matched (100%) |
| Self-corrections | 2+ documented |
| Evidence integrity | Zero spoliation |
| Tests | 113 passing |

---

## MCP Tools

30 tools organized by forensic discipline:

| Category | Tools | Description |
|----------|-------|-------------|
| **Memory** | `volatility_run` | Any Volatility 3 plugin. Defaults to Vol3's tab-separated text renderer so the coordinator's TSV extractors work; `csv`/`json` available on request. |
| **Disk** | `disk_partitions`, `disk_list_files`, `disk_extract_file`, `disk_inode_info`, `disk_filesystem_info`, `disk_create_bodyfile` | Sleuth Kit: partition tables, file listing, extraction, inode metadata, timelines |
| **Network** | `network_pcap_info`, `network_analyze_pcap`, `network_tshark_filter`, `network_dns_queries`, `network_http_hosts`, `network_connections_summary` | capinfos, Zeek logs, tshark filters, plus dedicated DNS/HTTP/connection analysis |
| **Analysis** | `yara_scan`, `hash_evidence`, `extract_strings`, `search_evidence_strings`, `file_type`, `ewf_info`, `ewf_verify` | YARA scanning, SHA-256 hashing, string extraction, file identification, E01 support |
| **Session** | `session_read`, `session_search` | Query into large tool outputs (200K+ tokens) without flooding the context window |
| **Timeline** | `timeline_info`, `timeline_filter` | Plaso/log2timeline: timeline metadata, filtered event queries |
| **Knowledge Base** | `kb_lookup_ioc`, `kb_search_iocs`, `kb_lookup_ttp`, `kb_list_cases`, `kb_check_text` | Cross-case IOC and TTP correlation with auto-extraction |
| **Dashboard** | `emit_finding` | Stream findings to the live investigation dashboard in real time |

---

## Self-Correction

When a tool fails, the agent retries through three tiers before moving on:

```mermaid
graph LR
    F["Tool Fails"] --> T1["Tier 1: Format Change<br/>JSON → CSV → text"]
    T1 -->|still fails| T2["Tier 2: Fallback Plugin<br/>17 plugin mappings"]
    T2 -->|still fails| T3["Tier 3: String Search<br/>grep on raw evidence"]
    T1 -->|works| OK["Continue<br/>Investigation"]
    T2 -->|works| OK
    T3 -->|works| OK
    T3 -->|exhausted| GD["Log + Skip<br/>Graceful Degradation"]
```

If all three tiers fail, the agent logs the failure and continues with remaining steps.

<details>
<summary>All 17 fallback mappings</summary>

| Original | Fallback | Reason |
|----------|----------|--------|
| `pslist` | `psscan` | Pool scanning finds hidden/unlinked processes |
| `netscan` | `netstat` | Different kernel structures |
| `handles` | `filescan` | Alternative file handle enumeration |
| `dlllist` | `modules` | Kernel module list vs PEB list |
| `envars` | `cmdline` | Environment variables vs command lines |
| `hivelist` | `printkey` | Direct registry access |
| `svcscan` | `pslist` | Service list from process list |
| `modscan` | `modules` | Pool scanning vs linked list |
| `driverscan` | `modules` | Driver scanning via module list |
| `vadinfo` | `malfind` | VAD analysis via injection detection |
| `netstat` | `netscan` | Reverse: pool scanning for connections |
| `getsids` | `privileges` | Security context via privilege list |
| `timeliner` | `pslist` | Timeline from process timestamps |
| `dumpfiles` | `filescan` | File dump via scan results |
| `printkey` | `hivelist` | Registry key from hive list |
| `privileges` | `getsids` | Privileges from SID information |
| `modules` | `modscan` | Linked list vs pool scanning |

</details>

---

## Forensic Knowledge Enrichment

Every tool response is enriched with context from 17 knowledge bases. This is injected at the MCP response level (not in the system prompt), so Claude sees it alongside the data it's interpreting.

Example for `windows.malfind`:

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

---

## Guardrails

Security is enforced in code, not prompts. Every tool call passes through a validation pipeline before reaching the SIFT Workstation:

```mermaid
graph LR
    TC["Tool Call"] --> AL["Command<br/>Allowlist<br/>(38 binaries)"]
    AL --> AV["Argument<br/>Validation<br/>(injection blocking)"]
    AV --> PV["Path<br/>Enforcement<br/>(evidence dirs only)"]
    PV --> SE["safe_exec()<br/>subprocess, no shell"]
    SE --> LOG["Audit Log<br/>JSONL + SHA-256"]
```

- **Command allowlist**: Only 38 approved forensic binaries can execute
- **No shell execution**: All commands use `subprocess` with argument lists, never `shell=True`
- **Argument validation**: Blocks `&&`, `||`, `;`, `|`, backticks, `$(`, redirects, and path traversal
- **Path enforcement**: Evidence files must be in allowed directories (read-only access)
- **Audit logging**: Every tool call logged as structured JSONL with timestamps
- **Evidence integrity**: SHA-256 hash computed before each tool execution to detect tampering

30+ bypass scenarios tested (command injection, argument injection, path traversal, prompt injection, evidence spoliation). All blocked. See [`docs/bypass_testing.md`](docs/bypass_testing.md).

---

## Cross-Case Knowledge Base

Findings from each investigation are ingested into a SQLite database with auto-extracted IOCs (IPv4 addresses, domains, MD5/SHA1/SHA256 hashes, email addresses). During subsequent investigations, the agent checks every new finding against prior cases in real time.

```mermaid
graph LR
    subgraph case_a ["Case A"]
        FA["Finding: C2 at<br/>199.73.28.114"]
    end
    subgraph kb ["SQLite KB"]
        IOC["IOCs"]
        TTP["TTPs"]
    end
    subgraph case_b ["Case B"]
        FB["New finding mentions<br/>199.73.28.114"]
        HIT["Cross-case hit:<br/>seen in Case A"]
    end

    FA -->|auto-extract + ingest| IOC
    FA -->|map techniques| TTP
    IOC -->|live lookup| HIT
    HIT --> FB
```

**Lifecycle:**

1. **Pre-investigation**: Query KB for known IOCs related to the evidence
2. **Mid-investigation**: Each finding is scanned for IOCs and checked against prior cases
3. **Post-investigation**: All findings, IOCs, and TTPs are ingested for future reference
4. **On-demand**: 5 MCP query tools available for manual lookups

---

## Live Investigation Dashboard

A React dashboard connects to the MCP server's audit log via WebSocket for real-time investigation monitoring.

```bash
cd dashboard && npm run dev     # React UI at http://localhost:5173
python live/server.py            # WebSocket server (port 8800/8801)
```

The dashboard shows tool calls as they execute, findings as they're identified, MITRE ATT&CK technique coverage lighting up in real time, and an attack chain progression tracker. KPI cards (tool calls, findings, confirmed, errors) carry sparklines for the event rhythm, a donut breaks down findings by confidence, and a tool-usage chart surfaces which tools are driving the investigation. Tool call events flow from the audit log (written by guardrails on every `safe_exec`). Finding events are emitted by Claude Code via the `emit_finding` MCP tool.

When no live investigation is running, the dashboard displays a pre-seeded SRL-2018 investigation as a demo.

---

## Session-Based Data Sandboxing

When a tool returns large output (over 10KB), the full data is written to a session file instead of flooding the context window. Two tools let the agent query into these sessions:

- `session_read(session_id, start_line, count)` reads specific line ranges
- `session_search(session_id, pattern)` finds matching lines with regex support

This handles outputs that would otherwise consume 200K+ tokens (common with Volatility scans on large memory dumps).

---

## Project Structure

```
REAGENT/
├── mcp_server/
│   ├── server.py              # 30 tools via FastMCP, FK enrichment, KB queries
│   └── guardrails.py          # Allowlist, injection blocking, audit log, session sandbox
│
├── agents/
│   ├── coordinator.py         # Playbook execution, self-correction, completion verification
│   ├── forensic_knowledge.py  # 17 tool knowledge bases
│   ├── playbooks.py           # Memory, disk, network, and timeline analysis workflows
│   ├── models.py              # Pydantic models (Finding, ToolRun, SelfCorrection)
│   └── cli.py                 # CLI entry point
│
├── core/
│   ├── evidence.py            # Evidence type detection (13 extensions → 5 types)
│   ├── self_correct.py        # Three-tier retry with 17 fallback mappings
│   ├── knowledge_base.py      # SQLite cross-case KB (IOCs, TTPs, YARA hits)
│   ├── report.py              # Report generation + PDF bridge
│   └── report_pdf.py          # Professional DFIR PDF reports (Mandiant-style)
│
├── dashboard/                 # React investigation dashboard (Vite + Tailwind)
├── live/
│   └── server.py              # WebSocket server for real-time dashboard events
├── yara_rules/                # Custom YARA detection rules per case
├── docs/                      # Investigation reports, accuracy report, bypass testing
├── tests/                     # 113 tests across 8 files
├── logs/                      # Structured JSONL audit logs
├── cases/                     # Per-case artifacts (report.json/txt, case.json, progress.json, run.log)
├── reports/                   # Generated DFIR_Report_<CASE-ID>.pdf deliverables
├── tools/
│   └── export_to_vault.py     # Host-side: push case results to Obsidian vault
│
├── Dockerfile                 # Ubuntu 22.04 + core SIFT toolkit (primary runtime)
├── docker-compose.yml         # Volumes, FUSE device, SYS_ADMIN cap for ewfmount
├── healthcheck.sh             # In-container tool verification script
├── setup.sh                   # One-command `docker compose build` wrapper
├── investigate.sh             # One-shot: Docker run + vault export, live streaming output
├── new-case.sh                # Case directory scaffolding
├── .mcp.json                  # Claude Code MCP server configuration
└── requirements.txt           # Python dependencies
```

---

## Built With

| Component | Purpose | Link |
|-----------|---------|------|
| **Model Context Protocol** | Tool interface standard | [modelcontextprotocol.io](https://modelcontextprotocol.io/) |
| **FastMCP** | MCP server framework | [github.com/jlowin/fastmcp](https://github.com/jlowin/fastmcp) |
| **SANS SIFT Workstation** | 200+ forensic tools | [sans.org/tools/sift-workstation](https://www.sans.org/tools/sift-workstation/) |
| **sift-saltstack** | SIFT installer for Docker/Ubuntu | [github.com/teamdfir/sift-saltstack](https://github.com/teamdfir/sift-saltstack) |
| **Volatility 3** | Memory forensics framework | [github.com/volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3) |
| **The Sleuth Kit** | Disk forensics toolkit | [sleuthkit.org](https://www.sleuthkit.org/) |
| **Plaso / log2timeline** | Timeline generation | [github.com/log2timeline/plaso](https://github.com/log2timeline/plaso) |
| **YARA** | Malware pattern matching | [virustotal.github.io/yara](https://virustotal.github.io/yara/) |
| **Zimmerman EZ Tools** | Windows artifact parsing (.NET) | [ericzimmerman.github.io](https://ericzimmerman.github.io/) |

---

## License

[MIT](LICENSE)
