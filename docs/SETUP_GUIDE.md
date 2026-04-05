# Setup Guide — FIND EVIL!

## Getting Started

### What You Need
- **Docker Desktop** — [download here](https://www.docker.com/products/docker-desktop/)
- **Claude Code** — either through Cursor IDE or the Claude Code CLI
  - You can also use the Claude Code CLI: `npm install -g @anthropic-ai/claude-code`

### Step 1: Clone and Build

```bash
git clone https://github.com/SkylerLWatson/FIND-EVIL.git
cd FIND-EVIL

# Build the Docker container (installs all forensic tools)
docker compose up -d

# Verify it's running
docker ps
# Should show a container with image "find-evil-sift"
```

### Step 2: Get Evidence Files

Download the SRL-2018 case data from the hackathon shared folder:
- URL: https://sansorg.egnyte.com/fl/HhH7crTYT4JK
- Download `base-file-memory.7z` from the HACKATHON-2026 folder
- Extract it to `test_data/base-file-memory.img`

```bash
# After extracting, verify the file is there
ls -la test_data/base-file-memory.img
# Should be ~2GB
```

The Docker container mounts `test_data/` as `/evidence/` (read-only).

### Step 3: Open in Claude Code

Open the project in Cursor (or any editor with Claude Code):

```bash
cursor .
# or
claude  # if using CLI
```

The MCP server should connect automatically (configured in `.mcp.json`).

### Step 4: Run an Investigation

In Claude Code, just say:

```
Investigate /evidence/base-file-memory.img for signs of compromise
```

Claude will autonomously run Volatility plugins, search for IOCs, decode payloads, and build a report.

### Step 5: Headless Mode (Optional)

If you want to run the standalone LLM agent without Claude Code:

```bash
# Create .env with an OpenRouter API key
echo "OPENROUTER_API_KEY=your-key-here" > .env

# Run with Nemotron 120B (free)
python -m agents.investigator /evidence/base-file-memory.img --case CASE-001
```

Results are saved to `cases/CASE-001/`.

---

## What's in the Repo

| Directory | What's There |
|-----------|-------------|
| `mcp_server/` | The MCP server that wraps SIFT tools with guardrails |
| `agents/` | Investigation agents (tools, prompts, knowledge base) |
| `core/` | Evidence detection, self-correction, report generation |
| `yara_rules/` | Custom YARA rules (16 rules across 2 cases, all validated) |
| `docs/` | Investigation report, architecture plans |
| `tests/` | 48 tests covering all modules |
| `test_data/` | Evidence files (gitignored — download separately) |
| `cases/` | Investigation output (auto-generated) |

## Key Files to Read

1. **`docs/investigation_report.md`** — Full investigation report from the SRL-2018 case. This is what the agent produces.
2. **`mcp_server/guardrails.py`** — The architectural security layer. Every tool call goes through here.
3. **`agents/prompts.py`** — The investigation methodology that guides Claude's reasoning.
4. **`yara_rules/`** — 16 custom YARA rules across 2 cases (9 for SRL-2018, 7 for nromanoff), all matched.

## Troubleshooting

**"No such container"**: The Docker container name might differ. Check with `docker ps` and set:
```bash
export SIFT_DOCKER_CONTAINER=your-container-name
```

**MCP tools not connecting**: Make sure Docker is running and the container is up:
```bash
docker compose up -d
```

**Volatility returns empty**: Some plugins (pslist, cmdline, dlllist) return empty for certain memory images. This is a known Vol3 issue. Use psscan instead of pslist — it uses pool scanning which is more reliable.

**Windows Defender alerts**: The evidence files contain malware strings. Add the project folder to Defender exclusions (standard practice for forensic workstations).
