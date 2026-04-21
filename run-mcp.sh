#!/usr/bin/env bash
# Wrapper to launch the SIFT MCP server via Docker with correct PATH
export PATH="/c/Program Files/Docker/Docker/resources/bin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
exec docker run --rm -i \
  -v "./test_data:/evidence:ro" \
  -v "./cases:/cases" \
  -v "./logs:/app/logs" \
  -v "./live:/app/live" \
  -e "VOL_PATH=/usr/local/bin/vol" \
  -e "SIFT_WSL_EXEC=false" \
  find-evil-sift
