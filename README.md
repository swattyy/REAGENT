# Reagent

[![CI](https://github.com/swattyy/REAGENT/actions/workflows/ci.yml/badge.svg)](https://github.com/swattyy/REAGENT/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)

Reagent is an autonomous digital forensics and incident response (DFIR) agent.
Claude Code drives the investigation through a custom MCP server with 30 typed
tools. Those tools call open-source forensic software from the
[SANS SIFT Workstation](https://www.sans.org/tools/sift-workstation/) toolset
(Volatility 3, The Sleuth Kit, Plaso, Zeek, tshark, YARA, libewf and Eric
Zimmerman's tools) inside a Docker container. A command allowlist, argument
checks, evidence-path enforcement and a JSONL audit log sit between the model
and those tools, enforced in code rather than in the prompt.

**Live demo:** [find-evil.vercel.app](https://find-evil.vercel.app) is the
dashboard replaying the three recorded investigations (no live backend).

Built by Skyler Watson ([@swattyy](https://github.com/swattyy)) for the
[SANS FIND EVIL! Hackathon 2026](https://findevil.devpost.com/).

---

## Contents

- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Running an investigation](#running-an-investigation)
- [Results](#results)
- [MCP tools](#mcp-tools)
- [Guardrails](#guardrails)
- [Self-correction](#self-correction)
- [Forensic knowledge enrichment](#forensic-knowledge-enrichment)
- [Cross-case knowledge base](#cross-case-knowledge-base)
- [Session sandboxing](#session-sandboxing)
- [Dashboard](#dashboard)
- [Tests and CI](#tests-and-ci)
- [Project structure](#project-structure)
- [Built with](#built-with)
- [License](#license)

---

## How it works

There are two ways to run an investigation. Both use the same guardrail layer
and audit log, inside the same container.

1. **Claude Code + MCP (LLM-driven).** Open the repo in Claude Code. It starts
   the `sift-forensics` MCP server (`.mcp.json`), picks tools, reads their
   output, follows leads, and writes findings labeled CONFIRMED, INFERRED or
   UNCERTAIN.
2. **Playbook CLI (deterministic, Docker only).** `investigate.sh` runs the
   coordinator in `agents/`, which picks a playbook from the evidence type, runs
   each step, retries failed steps through three fallback tiers, extracts
   findings with pattern rules, and writes case files plus a PDF report. It
   makes no LLM calls.

```mermaid
flowchart LR
    CC["Claude Code"]
    subgraph container ["reagent-sift Docker container"]
        MCP["MCP server<br/>30 tools"]
        CLI["Playbook coordinator<br/>(agents.cli)"]
        G["guardrails.safe_exec()<br/>allowlist · argument checks<br/>evidence paths · no shell"]
        T["Forensic tools<br/>Volatility 3 · Sleuth Kit · Plaso<br/>Zeek · tshark · YARA · libewf"]
        MCP --> G
        CLI --> G
        G --> T
    end
    CC -->|"MCP (stdio)"| MCP
    T --> E[("/evidence<br/>read-only mount")]
    G --> A[("JSONL audit log<br/>+ evidence SHA-256")]
    MCP -.-> KB[("Cross-case KB<br/>SQLite")]
    CLI -.-> KB
    A -.-> L["live/server.py<br/>WebSocket"] -.-> D["React dashboard"]
```

## Quick start

| Requirement | Needed for |
|-------------|------------|
| [Docker](https://www.docker.com/products/docker-desktop/) with Compose v2 | Everything. All forensic tools ship in the image. |
| [Claude Code](https://www.anthropic.com/claude-code) | The LLM-driven path only |
| Node.js 20.19+ | The dashboard (optional) |
| Python 3.10+ | Running the unit tests on the host (optional) |

```bash
git clone https://github.com/swattyy/REAGENT.git
cd REAGENT
bash setup.sh
```

`setup.sh` checks that Docker is running, builds the `reagent-sift` image
(Ubuntu 22.04; about 5 to 10 minutes the first time), runs the in-container
healthcheck, creates the working directories, and runs a short smoke test
against the bundled 25 KB Wireshark sample `test_data/http.cap`. To do it by
hand:

```bash
docker compose build
docker compose run --rm --entrypoint /app/healthcheck.sh sift
```

Put evidence in `test_data/`. It is mounted read-only at `/evidence/` inside
the container, so refer to files as `/evidence/<name>`. Supported types:
memory dumps (`.vmem`, `.raw`, `.dmp`, `.lime`, `.mem`), disk images (`.E01`,
`.dd`, `.img`, `.vhd`, `.vmdk`), network captures (`.pcap`, `.pcapng`), Plaso
timelines (`.plaso`), Windows event logs (`.evtx`) and registry hives. See
[`docs/GET_TEST_DATA.md`](docs/GET_TEST_DATA.md) for public datasets.

To remove everything: `docker compose down && docker rmi reagent-sift`.

<details>
<summary><b>Troubleshooting</b></summary>

- **Docker build fails.** `setup.sh` writes the full build log to
  `docker-build.log`. Network errors during `apt-get` usually clear on a rerun.
- **`sift-forensics` MCP server fails to connect.** Check that Docker is running
  (`docker info`) and the image exists (`docker image ls reagent-sift`), then
  restart Claude Code; it reads `.mcp.json` only at session start.
- **Evidence not found from Git Bash on Windows.** MSYS rewrites leading-slash
  paths. Prefix commands with `MSYS_NO_PATHCONV=1`.
- **E01 images fail with "Unable to open source image".** The compose file
  already grants `/dev/fuse` and `SYS_ADMIN` for `ewfmount`. Make sure every
  segment file (`.E01`, `.E02`, ...) is under `test_data/`.
- **Windows Defender flags evidence files.** Memory dumps contain malware
  strings. Exclude `test_data/` from scanning, as on any forensic workstation.

</details>

## Running an investigation

**Claude Code (LLM-driven).** Open the folder in Claude Code (CLI or the VS Code
extension) and check that `sift-forensics` is listed under `/mcp`. Then ask:

```
Investigate /evidence/memory.vmem for signs of compromise
```

`CLAUDE.md` and `case-template/CLAUDE.md` give Claude the evidence rules and a
triage, survey, deep-dive, correlation and report methodology. To keep a case
in its own folder:

```bash
bash new-case.sh CASE-001 /evidence/memory.vmem "Your Name"
cd cases/CASE-001 && claude
```

**Playbook CLI (no LLM).**

```bash
bash investigate.sh MY-CASE-001 /evidence/memory.vmem
```

This streams progress to the terminal and to `cases/MY-CASE-001/run.log`. If
`REAGENT_VAULT` points at an Obsidian vault, the case is also exported there as
a note. To skip the wrapper:

```bash
MSYS_NO_PATHCONV=1 docker compose run --rm --entrypoint python3 sift \
  -m agents.cli /evidence/memory.vmem --case MY-CASE-001
```

There are six playbooks: memory, disk, network, timeline, Windows event log
and registry. Evidence type is detected from 22 file extensions, using the
file name to tell memory images from disk images for ambiguous ones such as
`.img`.

Each CLI run writes:

| Path | Content |
|------|---------|
| `cases/<CASE-ID>/report.json` | Full investigation record: tool runs, findings, self-corrections |
| `cases/<CASE-ID>/report.txt` | Human-readable summary |
| `cases/<CASE-ID>/case.json` | Dashboard-format case file (feeds the PDF and the dashboard) |
| `cases/<CASE-ID>/progress.json` | Per-step progress |
| `reports/DFIR_Report_<CASE-ID>.pdf` | PDF report: executive summary, timeline, findings, IOCs, ATT&CK mapping, audit trail, recommendations |

---

## Results

Reagent was tested on three public datasets. Cases 1 and 2 were investigated
on 3 and 4 April 2026 with an earlier version of the toolset; Case 3 used the
MCP server's network tools on 7 April 2026. The recorded findings, IOCs, ATT&CK
mappings and condensed audit logs are in
[`dashboard/public/cases/`](dashboard/public/cases/), and each case has a
generated PDF in [`reports/`](reports/).

| Case | Evidence | Findings | ATT&CK techniques |
|------|----------|----------|-------------------|
| SRL-2018: Metasploit intrusion | Windows Server 2012 R2 memory image, 2 GB | 7 (6 CONFIRMED, 1 INFERRED) | 14 |
| nromanoff: Coreflood / Spinlock RAT | Windows 7 SP1 x86 memory image, 2 GB | 8 (6 CONFIRMED, 2 INFERRED) | 10 |
| CTU-13 Scenario 1: Neris botnet | Network capture, 323K packets over 4.8 hours | 10 (10 CONFIRMED) | 12 |

**SRL-2018.** WMI execution with a compromised service account
(`shieldbase\spsql`, plaintext password in the command line), a PowerShell
download cradle and Metasploit stager, Meterpreter C2 to
`squirreldirectory.com` and `172.16.4.10:8080`, PowerView reconnaissance, and
lateral movement to 7+ hosts including the domain controller. When
`windows.pslist` failed, the agent switched to `windows.psscan` (pool
scanning).

**nromanoff.** A dropper (`a.exe`) launching a PyInstaller backdoor
(`spinlock.exe`), C2 to `199.73.28.114:443` with a self-signed certificate, a
fake `svchost.exe` running from `c:\windows\system32\dllhost\`, PsExec lateral
movement, and Coreflood strings in memory. When `windows.handles` failed, the
agent switched to a `filescan` search for the dllhost path.

**CTU-13.** Infected host `147.32.84.165` with IRC C2 (`irc.zief.pl`), HTTP C2
with hex-encoded check-ins, DGA lookups, six malware downloads, spam relay
through public mail servers, and about 11 MB sent to `212.117.171.138`.

**How the results were checked.** Every finding was reviewed by hand against
the tool output it cites, and no false positives were found. No ground-truth
answer key was used, so this is a self-assessment. For the two memory cases,
16 YARA rules ([`yara_rules/`](yara_rules/)) were written after the
investigations from their findings and are recorded as matching the evidence;
raw scan output is not included. Details:
[`docs/accuracy_report.md`](docs/accuracy_report.md) (all three cases) and
[`docs/investigation_report.md`](docs/investigation_report.md) (SRL-2018 write-up).

---

## MCP tools

The server (`mcp_server/server.py`) exposes 30 tools:

| Category | Tools | What they call |
|----------|-------|----------------|
| Memory | `volatility_run` | Volatility 3, restricted to a list of Windows and Linux plugins |
| Disk | `disk_partitions`, `disk_list_files`, `disk_extract_file`, `disk_inode_info`, `disk_filesystem_info`, `disk_create_bodyfile` | The Sleuth Kit (`mmls`, `fls`, `icat`, `istat`, `fsstat`) |
| Network | `network_pcap_info`, `network_analyze_pcap`, `network_tshark_filter`, `network_dns_queries`, `network_http_hosts`, `network_connections_summary` | `capinfos`, Zeek, tshark |
| Timeline | `timeline_info`, `timeline_filter` | Plaso (`pinfo.py`, `psort.py`) |
| Analysis | `yara_scan`, `hash_evidence`, `extract_strings`, `search_evidence_strings`, `file_type`, `ewf_info`, `ewf_verify` | YARA, `sha256sum`, `strings`, `grep`, `file`, libewf |
| Sessions | `session_read`, `session_search` | Large saved outputs (see below) |
| Knowledge base | `kb_lookup_ioc`, `kb_search_iocs`, `kb_lookup_ttp`, `kb_list_cases`, `kb_check_text` | The cross-case SQLite database |
| Dashboard | `emit_finding` | The live dashboard's findings feed |

The Docker image also includes tools that only the playbooks use, such as
EvtxECmd for event logs and RegRipper for registry hives.

## Guardrails

Every forensic binary call goes through `safe_exec()` in
[`mcp_server/guardrails.py`](mcp_server/guardrails.py):

```mermaid
flowchart LR
    TC["Tool call"] --> AL["Command allowlist<br/>40 entries"]
    AL --> AV["Argument checks<br/>metacharacters, '..'"]
    AV --> PV["Evidence path check<br/>/evidence/ only"]
    PV --> SE["Subprocess<br/>list args, no shell"]
    SE --> LOG["JSONL audit log<br/>+ evidence SHA-256"]
```

- **Command allowlist.** Only 40 allowlisted names (39 distinct binaries) can
  run.
- **Argument checks.** 26 denied substrings (`;`, `|`, `&&`, `$(`, backticks,
  `>>`, `rm `, `curl `, `/proc/`, ...) plus standalone `>` and `<`, and `..`
  in any non-flag argument.
- **Evidence path check.** Every file passed as evidence must sit under
  `/evidence/`, `/mnt/evidence/` or `/tmp/evidence/` after normalization, for
  every tool. YARA rules may also come from `/app/yara_rules/`.
- **No shell.** `asyncio.create_subprocess_exec` with an argument list, plus a
  timeout on every call.
- **Read-only evidence.** `docker-compose.yml` mounts `./test_data` at
  `/evidence` with `:ro`.
- **Audit log.** Every call is logged with its arguments, return code,
  duration, output preview and the SHA-256 of each evidence file. Hashes are
  cached by path, size and modification time and are recorded, not compared.

The one call outside `safe_exec()` is `core/ewf.py`, which runs `ewfmount` and
`fusermount` to expose E01 images to The Sleuth Kit; it validates the image
path first. The bypass scenarios (command injection, argument injection, path
traversal, prompt injection, evidence tampering) are in
[`docs/bypass_testing.md`](docs/bypass_testing.md), and the code-level checks
are covered by `tests/test_guardrails.py`.

## Self-correction

When a playbook step returns an error or empty output, the coordinator retries
it up to three times, escalating through three tiers:

1. **Format change** (Volatility): JSON output becomes text, CSV becomes JSON.
2. **Fallback plugin:** 17 Volatility plugin mappings (below).
3. **String search:** for process, network, command-line, malfind and DLL
   plugins, search the raw evidence for related strings.

If every tier fails, the step is logged and the investigation continues. Each
retry is recorded in `report.json` and marked in the PDF report's audit trail.

<details>
<summary>The 17 fallback mappings (<code>core/self_correct.py</code>)</summary>

| Plugin | Falls back to |
|--------|---------------|
| `windows.info` | `windows.pslist` |
| `windows.pslist` | `windows.psscan` |
| `windows.psscan` | `windows.pslist` |
| `windows.pstree` | `windows.pslist` |
| `windows.netscan` | `windows.netstat` |
| `windows.netstat` | `windows.netscan` |
| `windows.dlllist` | `windows.modules` |
| `windows.modules` | `windows.modscan` |
| `windows.modscan` | `windows.modules` |
| `windows.svcscan` | `windows.handles` |
| `windows.handles` | `windows.svcscan` |
| `windows.filescan` | `windows.dumpfiles` |
| `windows.envars` | `windows.cmdline` |
| `windows.cmdline` | `windows.envars` |
| `windows.registry.printkey` | `windows.registry.hivelist` |
| `windows.registry.hivelist` | `windows.registry.printkey` |
| `windows.driverscan` | `windows.modules` |

</details>

## Forensic knowledge enrichment

`agents/forensic_knowledge.py` holds 19 knowledge entries: 9 for common
Volatility plugins and 10 for other tools. Responses from 11 MCP tools (and
from the coordinator's steps) carry the matching entry's caveats, anomaly
indicators and corroboration steps, so the model reads the context next to the
data instead of in the system prompt. Excerpt for `windows.malfind`:

```json
{
  "forensic_context": {
    "tool": "windows.malfind",
    "caveats": [
      "FALSE POSITIVES are common: .NET CLR JIT-compiled code, Java, and some legitimate apps allocate RWX memory.",
      "Absence of malfind hits does NOT mean no malware — reflective DLL injection and other techniques can evade this."
    ],
    "anomaly_indicators": [
      "MZ header (4D 5A) at the start of an RWX VAD — strong indicator of injected PE",
      "Multiple malfind hits in the same process — likely shellcode loader"
    ],
    "corroboration": {
      "dump_and_scan": "Dump the process memory and run YARA rules against it.",
      "network_check": "Check if this process has network connections via netscan."
    }
  }
}
```

## Cross-case knowledge base

Findings from each investigation go into a SQLite database
(`core/knowledge_base.py`), with IOCs extracted automatically: IPv4 addresses,
domains, MD5/SHA-1/SHA-256 hashes and email addresses, plus ATT&CK technique
IDs. The coordinator checks the database before an investigation and checks
each new finding against earlier cases; the five `kb_*` tools let Claude do
the same on demand.

## Session sandboxing

When a tool's output exceeds 10,000 bytes, the full output is saved to a
session file and the response carries a truncated preview plus a session ID.
`session_read` returns a line range and `session_search` returns matching lines
with line numbers, so a large Volatility scan does not flood the context
window.

## Dashboard

The React dashboard in [`dashboard/`](dashboard/) has a report view that loads
a case file (findings, IOCs, ATT&CK mapping, timeline, audit log) and a live
view that streams tool calls and findings during an investigation. The hosted
copy at [find-evil.vercel.app](https://find-evil.vercel.app) shows the three
recorded cases.

```bash
python live/server.py                  # WebSocket on :8801, simple HTML view on :8800
cd dashboard && npm ci && npm run dev  # React UI on http://localhost:5173
```

`live/server.py` tails the audit log and the findings that `emit_finding`
writes, and pushes them to connected dashboards.

## Tests and CI

```bash
pip install -r requirements-dev.txt
pytest
```

The suite has 134 tests in 10 files covering the guardrails, coordinator,
self-correction, models, evidence detection, knowledge enrichment, knowledge
base, sessions, CLI and disk-finding clustering. Tool execution is mocked, so
no Docker or SIFT tools are needed. Inside the container:
`docker compose run --rm --entrypoint python3 sift -m pytest tests/ -v`.

[GitHub Actions](.github/workflows/ci.yml) runs the tests on Python 3.10 (the
container's version) and 3.13, and lints and builds the dashboard.

## Project structure

```
REAGENT/
├── mcp_server/
│   ├── server.py              # 30 MCP tools, knowledge enrichment, KB queries
│   └── guardrails.py          # safe_exec: allowlist, argument and path checks, audit log, sessions
├── agents/
│   ├── coordinator.py         # Playbook runner, self-correction, finding extraction
│   ├── playbooks.py           # Memory, disk, network, timeline, event log, registry playbooks
│   ├── forensic_knowledge.py  # 19 tool knowledge entries
│   ├── models.py              # Pydantic models (Finding, ToolRun, SelfCorrection)
│   └── cli.py                 # CLI entry point (python -m agents.cli)
├── core/
│   ├── tool_dispatch.py       # Playbook tool name -> safe_exec call
│   ├── self_correct.py        # Three-tier retry logic and fallback mappings
│   ├── evidence.py            # Evidence type detection
│   ├── ewf.py                 # E01 mounting via ewfmount
│   ├── knowledge_base.py      # Cross-case SQLite KB
│   ├── live_emitter.py        # Findings feed for the live dashboard
│   ├── report.py              # Case files and text/JSON reports
│   └── report_pdf.py          # PDF report generation
├── dashboard/                 # React + Vite + Tailwind dashboard
├── live/                      # WebSocket server and simple live view
├── case-template/CLAUDE.md    # Per-case investigation instructions for Claude
├── yara_rules/                # YARA rules from the two memory cases
├── reports/                   # Sample PDF reports for the three cases
├── docs/                      # Accuracy, bypass testing, datasets, setup, architecture
├── tests/                     # Unit tests (no Docker needed)
├── tools/export_to_vault.py   # Optional Obsidian export
├── test_data/http.cap         # 25 KB smoke-test capture
├── Dockerfile                 # Ubuntu 22.04 + forensic toolset + MCP server
├── docker-compose.yml         # Mounts, FUSE device and SYS_ADMIN for ewfmount
├── .mcp.json                  # Claude Code MCP server configuration
├── setup.sh                   # Build, healthcheck, smoke test
├── investigate.sh             # One-shot playbook run
└── new-case.sh                # Case folder scaffolding
```

## Built with

| Component | Role |
|-----------|------|
| [Claude Code](https://www.anthropic.com/claude-code) | MCP client and reasoning engine for the LLM-driven path |
| [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) | MCP server (FastMCP API) |
| [SANS SIFT Workstation](https://www.sans.org/tools/sift-workstation/) | Source of the forensic toolset; the Docker image installs a subset |
| [Volatility 3](https://github.com/volatilityfoundation/volatility3) | Memory forensics |
| [The Sleuth Kit](https://www.sleuthkit.org/) | Disk forensics |
| [Plaso](https://github.com/log2timeline/plaso) | Timelines |
| [Zeek](https://zeek.org/) and [tshark](https://www.wireshark.org/) | Network forensics |
| [YARA](https://virustotal.github.io/yara/) | Pattern matching |
| [Eric Zimmerman's tools](https://ericzimmerman.github.io/) | Windows artifact parsing |
| [ReportLab](https://www.reportlab.com/) | PDF reports |
| React, Vite, Tailwind CSS | Dashboard |

## License

[MIT](LICENSE)
