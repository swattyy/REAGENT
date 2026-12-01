# Reagent — instructions for Claude Code

Reagent is a DFIR agent. When this folder is open in Claude Code, the
`sift-forensics` MCP server (see `.mcp.json`) gives you 30 forensic tools that
run inside the `reagent-sift` Docker container.

## Investigating evidence

- Evidence lives under `/evidence/` inside the container (the host's
  `./test_data/` folder, mounted read-only). Pass container paths such as
  `/evidence/memory.vmem` to the tools, never host paths.
- Tools reject evidence paths outside `/evidence/`, `/mnt/evidence/` and
  `/tmp/evidence/`. Do not try to work around this.
- Never modify evidence. Write analysis output to `./analysis/`, `./reports/`
  or `./exports/` in the case directory.
- Follow the methodology in `case-template/CLAUDE.md`: triage, survey, deep
  dive, correlation, report. Label every finding CONFIRMED, INFERRED or
  UNCERTAIN and name the tool output that supports it.
- Call `emit_finding` for each significant finding so it shows on the live
  dashboard, and use the `kb_*` tools to check IOCs against earlier cases.
- Large outputs are saved to a session; read them with `session_read` and
  `session_search` instead of re-running the tool.

## Working on the code

- Docker is the only forensic runtime. Build with `docker compose build`;
  run commands with `docker compose run --rm --entrypoint python3 sift ...`.
- From Git Bash on Windows, prefix `docker compose run` with
  `MSYS_NO_PATHCONV=1` so `/evidence/...` paths are not rewritten.
- Unit tests need no Docker or SIFT tools:
  `pip install -r requirements-dev.txt && python -m pytest`.
- Every forensic binary call goes through `safe_exec()` in
  `mcp_server/guardrails.py`. Add new binaries to `ALLOWED_COMMANDS` there and
  pass evidence paths via `evidence_files` so they are validated and hashed.
- Dashboard: `cd dashboard && npm ci && npm run dev`.
