#!/usr/bin/env bash
# Run a REAGENT investigation end-to-end and auto-export the result to the
# Obsidian vault. Thin wrapper around `docker compose run` + the host-side
# vault exporter.
#
# Usage:
#     bash investigate.sh CASE-ID /evidence/path/to/file.ext
#
# Example:
#     bash investigate.sh NROMANOFF-001 /evidence/win7-32-nromanoff-memory/win7-32-nromanoff-memory-raw.001
#
# Requires: docker compose, Python 3 on PATH. The exporter writes into
# $REAGENT_VAULT (default <local-path>).
set -euo pipefail

CASE_ID="${1:?Usage: bash investigate.sh CASE-ID /evidence/path}"
EVIDENCE="${2:?Usage: bash investigate.sh CASE-ID /evidence/path}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

mkdir -p "cases/$CASE_ID"

MSYS_NO_PATHCONV=1 docker compose run --rm -e PYTHONUNBUFFERED=1 --entrypoint python3 sift \
    -u -m agents.cli "$EVIDENCE" --case "$CASE_ID" \
    2>&1 | tee "cases/$CASE_ID/run.log"

python tools/export_to_vault.py "$CASE_ID" || {
    echo "[investigate] vault export failed — case artifacts still in cases/$CASE_ID/"
    exit 2
}

echo "[investigate] done: cases/$CASE_ID/ + vault note + reports/DFIR_Report_${CASE_ID}.pdf"
