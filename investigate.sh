#!/usr/bin/env bash
# Run a REAGENT investigation end-to-end. Thin wrapper around
# `docker compose run` that streams output to the terminal and to
# cases/<CASE-ID>/run.log. The coordinator writes the case artifacts and
# reports/DFIR_Report_<CASE-ID>.pdf.
#
# Usage:
#     bash investigate.sh CASE-ID /evidence/path/to/file.ext
#
# Example:
#     bash investigate.sh NROMANOFF-001 /evidence/win7-32-nromanoff-memory/win7-32-nromanoff-memory-raw.001
#
# Requires: docker compose. Optional: if REAGENT_VAULT points at an Obsidian
# vault, the case is also exported there as a note (needs Python 3 on PATH;
# set PYTHON to override the interpreter).
set -euo pipefail

CASE_ID="${1:?Usage: bash investigate.sh CASE-ID /evidence/path}"
EVIDENCE="${2:?Usage: bash investigate.sh CASE-ID /evidence/path}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

mkdir -p "cases/$CASE_ID"

MSYS_NO_PATHCONV=1 docker compose run --rm -e PYTHONUNBUFFERED=1 --entrypoint python3 sift \
    -u -m agents.cli "$EVIDENCE" --case "$CASE_ID" \
    2>&1 | tee "cases/$CASE_ID/run.log"

if [ -n "${REAGENT_VAULT:-}" ]; then
    "${PYTHON:-python3}" tools/export_to_vault.py "$CASE_ID" || {
        echo "[investigate] vault export failed — case artifacts still in cases/$CASE_ID/"
        exit 2
    }
fi

echo "[investigate] done: cases/$CASE_ID/ + reports/DFIR_Report_${CASE_ID}.pdf"
