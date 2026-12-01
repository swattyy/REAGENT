# Setup Guide — Reagent

> Quick-start walkthrough. The [project README](../README.md) has the detailed version.

## What You Need

- **Docker Desktop** — [download here](https://www.docker.com/products/docker-desktop/). Docker Compose v2 must be available (bundled with recent Docker Desktop and `docker-ce` builds).
- **Claude Code** — VS Code extension or CLI, for the LLM-driven path (Option A). The playbook CLI (Option B) needs only Docker.
- **Git** — to clone the repo.

That's it. No host Python install, no WSL distro, no SIFT install. All forensic tools (Volatility 3, Sleuth Kit, Plaso, tshark, YARA, EWF tools) live inside the Docker image.

## Step 1: Clone and Build

```bash
git clone https://github.com/swattyy/REAGENT.git
cd REAGENT
bash setup.sh
```

`setup.sh` runs `docker compose build`, verifies the image with an in-container healthcheck, and creates the host directories (`test_data/`, `cases/`, `logs/`, `live/`). First build takes ~5–10 minutes; subsequent builds are cached.

To do it by hand:

```bash
docker compose build
docker compose run --rm --entrypoint /app/healthcheck.sh sift
mkdir -p test_data cases logs live
```

## Step 2: Drop Evidence in `test_data/`

```
test_data/
├── memory.vmem          # .vmem, .raw, .dmp, .lime, .mem, .img
├── disk.E01             # .E01, .dd, .img, .vhd, .vmdk
├── capture.pcap         # .pcap, .pcapng
└── timeline.plaso
```

Sample SANS FIND EVIL! case data: <https://sansorg.egnyte.com/fl/HhH7crTYT4JK> (HACKATHON-2026 folder).

Inside the container this directory is mounted read-only at `/evidence/`, so refer to files as `/evidence/<name>` when you kick off an investigation.

## Step 3: Run an Investigation

**Option A — Claude Code (recommended).** Open the repo in VS Code with the Claude Code extension installed. The MCP server auto-connects via `.mcp.json` (which invokes the server inside the container via `docker compose run`). Confirm with `/mcp` — you should see `sift-forensics` listed. Then:

```
Investigate /evidence/memory.vmem for signs of compromise
```

**Option B — direct CLI.** Skip Claude Code and run the playbook coordinator yourself. It runs a fixed playbook per evidence type and makes no LLM calls:

```bash
MSYS_NO_PATHCONV=1 docker compose run --rm \
  --entrypoint python3 sift \
  -m agents.cli /evidence/memory.vmem --case MY-CASE-001
```

Drop `MSYS_NO_PATHCONV=1` on Linux/macOS — it's only needed on Windows Git Bash to stop MSYS from mangling `/evidence/...` into `C:\Program Files\Git\evidence\...`.

Results land in `cases/MY-CASE-001/` on the host (mounted to `/app/cases/` inside the container).

## What's in the Repo

| Directory | What's There |
|-----------|-------------|
| `mcp_server/` | MCP server (30 tools over SIFT toolset utilities) + guardrails |
| `agents/` | Coordinator, playbooks, forensic knowledge enrichment, CLI |
| `core/` | Evidence detection, tool dispatch, self-correction, live emitter, report generation, KB |
| `yara_rules/` | Custom YARA rules (16 across 2 cases) |
| `docs/` | Investigation reports, architecture, accuracy report, bypass testing |
| `tests/` | Unit tests for guardrails, coordinator, models, evidence, FK, KB, sessions (no Docker needed) |
| `test_data/` | Evidence files (gitignored — drop your own in) |
| `cases/` | Investigation output (auto-generated per case) |

## Key Files to Read

1. **`docs/investigation_report.md`** — Full SRL-2018 case writeup, representative of what the agent produces end-to-end.
2. **`mcp_server/guardrails.py`** — The architectural security layer. Every forensic tool call flows through `safe_exec`.
3. **`agents/playbooks.py`** — Memory / disk / network / timeline / log / registry workflows that drive the coordinator.
4. **`agents/coordinator.py`** — Playbook execution, three-tier self-correction, completion verification.
5. **`yara_rules/`** — 16 YARA rules written from the findings of the two memory cases.

## Troubleshooting

**`.mcp.json` "failed to connect"**: Docker Desktop isn't running, or the image hasn't been built. Run `docker info` to confirm the daemon is up, then `docker image ls reagent-sift` to confirm the image exists. If missing, `docker compose build`.

**Evidence file "not found" from Git Bash**: MSYS path mangling. Prefix every command with `MSYS_NO_PATHCONV=1`.

**`windows.pslist` / `windows.cmdline` return empty**: Known Volatility 3 quirk on some memory builds. Self-correction kicks in automatically and falls back to `psscan` (pool scanning) — you'll see the tier-2 retry in the report.

**E01 image fails with "Unable to open source image(s)"**: Confirm the E01 file and all its segment files (`.E01`, `.E02`, …) live under `test_data/`. Docker Compose already wires `/dev/fuse` and `SYS_ADMIN`, so FUSE `ewfmount` works automatically.

**Windows Defender alerts on evidence files**: Evidence memory dumps contain malware strings. Add your `test_data/` folder to Defender exclusions (standard forensic-workstation practice).
