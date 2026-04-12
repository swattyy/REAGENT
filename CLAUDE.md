# Reagent — SANS FIND EVIL! Hackathon

## Event
- **Hackathon**: FIND EVIL! by SANS Institute
- **DevPost**: https://findevil.devpost.com/
- **Slack**: 
- **Dates**: April 15 – June 15, 2026
- **Team**: Skyler Watson
- **Prizes**: $10K / $7.5K / $4.5K + SANS Summit passes + OnDemand courses

## Challenge
Build autonomous AI agents for incident response on the SANS SIFT Workstation. Agents must reason like senior analysts — sequencing approaches, recognizing inconsistencies, self-correcting autonomously. Process case data: disk images, memory captures, logs, network captures, remote endpoints.

## Environment
- Windows 11, Python 3.14 at `<local-path>`
- Use `python` not `python3` (Windows)
- **Docker Desktop is the only supported runtime.** Forensic tools run inside the `reagent-sift` image built from `Dockerfile` via `docker compose build`. Teammates pulling the repo run everything through `docker compose run --rm --entrypoint python3 sift ...` — no WSL, no host SIFT install.
- Evidence paths on the host (`./test_data/...`) are mounted read-only to `/evidence/...` in the container; cases/logs/live dirs are mounted read-write. The MCP server itself also runs inside the container (see `.mcp.json`).
- Git Bash on Windows mangles leading-slash paths — always prefix investigation commands with `MSYS_NO_PATHCONV=1` when invoking `docker compose run` from Git Bash.

## Architecture — Multi-Agent + Custom MCP Server
```
┌─────────────────────────────────────────────────────┐
│  Specialized Agents                                 │
│  ┌──────────┐ ┌──────────┐ ┌─────────┐ ┌─────────┐ │
│  │  Disk    │ │ Memory   │ │  Log    │ │ Network │ │
│  │ Forensics│ │ Analysis │ │ Analysis│ │Forensics│ │
│  │ Autopsy  │ │Volatility│ │Plaso/l2t│ │Zeek/Wshk│ │
│  └────┬─────┘ └────┬─────┘ └────┬────┘ └────┬────┘ │
│       └─────┬──────┴─────┬──────┘            │      │
│             ▼            ▼                   │      │
│  ┌──────────────────────────────────────────────┐   │
│  │  Investigation Router & Coordinator          │   │
│  │  Intent classification, evidence correlation,│   │
│  │  self-correction loop                        │   │
│  └──────────────────┬───────────────────────────┘   │
│                     ▼                               │
│  ┌──────────────────────────────────────────────┐   │
│  │  Custom MCP Server — SIFT Tool Wrappers      │   │
│  │  Type-safe, read-only enforcement,           │   │
│  │  structured output parsing, zero spoliation   │   │
│  └──────────────────┬───────────────────────────┘   │
│                     ▼                               │
│  ┌──────────────────────────────────────────────┐   │
│  │  SANS SIFT Workstation — 200+ IR Tools       │   │
│  └──────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────┘
```

## Supported Approaches (from hackathon rules)
1. **Direct Agent Extension** (Claude Code/OpenClaw) — enhance existing agent loops
2. **Custom MCP Server** — type-safe tool wrappers, prevents destructive commands
3. **Multi-Agent Frameworks** (AutoGen, CrewAI, LangGraph)
4. **Alternative Agentic IDEs** (Cursor, Cline, Aider)

We're combining approaches 1 + 2: Custom MCP server wrapping SIFT tools + Claude Code agents.

## Submission Requirements (All 9 Mandatory)
1. Working project — must demonstrate self-correction, accuracy validation, analytical reasoning
2. Public GitHub repo (MIT or Apache 2.0) with complete README
3. Access for judging — live deployment URL OR step-by-step local execution instructions
4. Text description on DevPost — what it does, how built, challenges, learnings, next steps
5. Demo video (5 min max) — live terminal with audio narration, show self-correction (YouTube/Vimeo)
6. Architecture diagram — security boundaries, prompt vs architectural guardrails distinguished
7. Dataset documentation — test data source, findings summary, reproducibility
8. Accuracy report — false positives, hallucinations, evidence integrity, spoliation testing
9. Structured execution logs — tool sequences + timestamps + token usage, finding→tool traceability

## Judging Criteria (Equally Weighted — order is tiebreaker priority)
1. Autonomous execution quality (first tiebreaker) — real-time reasoning, failure handling, self-correction
2. IR accuracy — correctness, hallucination detection/flagging, confirmed vs inferred distinction
3. Breadth & depth of analysis — depth on fewer types preferred over shallow breadth
4. Constraint implementation — architectural > prompt-based guardrails; bypass testing required
5. Audit trail quality — finding → tool execution traceability
6. Usability & documentation — deployment ease, practitioners can build upon it

## Key Tools / Dependencies
- **SIFT Workstation**: `curl -fsSL https://raw.githubusercontent.com/teamdfir/protocol-sift/main/install.sh | bash`
- **Protocol SIFT**: AI agent ↔ SIFT tool connector via MCP (the starter framework)
- **Volatility**: Memory forensics
- **Autopsy / Sleuth Kit**: Disk forensics
- **log2timeline / Plaso**: Timeline generation from logs
- **Zeek / Wireshark**: Network forensics

## Directory Structure
```
├── CLAUDE.md              # Project instructions (this file)
├── requirements.txt       # Python dependencies
├── mcp_server/            # Custom MCP server wrapping SIFT tools
│   ├── server.py          # MCP server entry point
│   ├── tools/             # Individual tool wrappers
│   └── guardrails.py      # Read-only enforcement, validation
├── agents/                # Investigation agents
│   ├── coordinator.py     # Playbook-driven investigation coordinator
│   ├── forensic_knowledge.py  # Domain knowledge for tool output enrichment
│   ├── playbooks.py       # Memory/disk/network analysis workflows
│   ├── models.py          # Pydantic models for findings/reports
│   └── cli.py             # CLI entry point
├── core/                  # Shared utilities
│   ├── evidence.py        # Evidence type detection
│   ├── self_correct.py    # Volatility plugin fallback mappings
│   └── report.py          # Report generation
├── test_data/             # Sample case data for testing
├── docs/                  # Architecture diagram, accuracy report
└── logs/                  # Structured execution logs
```

## Second Brain (Obsidian Vault)
Location: `<local-path>`

Claude Code can read/write markdown notes here for persistent memory across sessions.

### Vault Folders (relevant to this project)
- `cyber/` — Forensic techniques, security research, tool notes
- `cyber/investigations/` — Past case writeups and findings
- `ctf/` — CTF writeups (similar skillset)
- `projects/find-evil.md` — This project's status, decisions, blockers
- `reference/` — Tool cheatsheets (Volatility, YARA, Sleuth Kit, tshark)
- `daily/` — Daily logs

### How to Use
- After finishing a case, write the investigation summary to the vault
- Before starting a new case, check vault for relevant prior forensic knowledge
- Save reusable YARA rules and Volatility workflows to `reference/`
- Log architecture decisions and hackathon progress to `projects/find-evil.md`

## Conventions
- Identity: swatyy everywhere
- GitHub repos: **private** unless explicitly told otherwise
- Use `python` not `python3` (Windows host); inside the container everything is `python3`
- Docker is the *only* forensic runtime — WSL support has been removed. Submission + teammate onboarding go through `docker compose build` + `docker compose run`
- Evidence is always mounted read-only — never modify evidence files
- No separate API keys — Claude Code (Max plan) is the only LLM

## Resources
- SIFT Download: https://www.sans.org/tools/sift-workstation
- Protocol SIFT repo: https://github.com/teamdfir/protocol-sift
- Hackathon Slack: 
- Contact: aihackathon@sans.org
