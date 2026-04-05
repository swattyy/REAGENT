# FIND EVIL! — SANS AI Hackathon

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
- Docker Desktop installed at `C:\Program Files\Docker\Docker\resources\bin\docker.exe`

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
│   ├── coordinator.py     # Router / orchestrator
│   ├── disk_agent.py      # Disk forensics
│   ├── memory_agent.py    # Memory analysis
│   ├── log_agent.py       # Log analysis
│   └── network_agent.py   # Network forensics
├── core/                  # Shared utilities
│   ├── audit.py           # Execution logging / audit trail
│   ├── evidence.py        # Evidence chain tracking
│   └── self_correct.py    # Self-correction logic
├── test_data/             # Sample case data for testing
├── docs/                  # Architecture diagram, accuracy report
└── logs/                  # Structured execution logs
```

## Resources
- SIFT Download: https://www.sans.org/tools/sift-workstation
- Protocol SIFT repo: https://github.com/teamdfir/protocol-sift
- Hackathon Slack: 
- Contact: aihackathon@sans.org
