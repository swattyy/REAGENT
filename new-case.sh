#!/usr/bin/env bash
# Create a new investigation case directory.
# Usage: bash new-case.sh CASE-001 /path/to/evidence.img "Analyst Name"
set -euo pipefail

CASE_ID="${1:?Usage: bash new-case.sh CASE-ID /path/to/evidence [analyst-name]}"
EVIDENCE="${2:?Provide evidence file path}"
ANALYST="${3:-$(whoami)}"
DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASE_DIR="$SCRIPT_DIR/cases/$CASE_ID"

if [[ -d "$CASE_DIR" ]]; then
    echo "Case directory already exists: $CASE_DIR"
    exit 1
fi

mkdir -p "$CASE_DIR"/{analysis,reports,exports}

# Copy and customize the case template
sed \
    -e "s|REPLACE_WITH_CASE_ID|$CASE_ID|g" \
    -e "s|REPLACE_WITH_EVIDENCE_PATH|$EVIDENCE|g" \
    -e "s|REPLACE_WITH_NAME|$ANALYST|g" \
    -e "s|REPLACE_WITH_DATE|$DATE|g" \
    "$SCRIPT_DIR/case-template/CLAUDE.md" > "$CASE_DIR/CLAUDE.md"

# Symlink the MCP config so Claude Code connects to the forensic tools
cp "$SCRIPT_DIR/.mcp.json" "$CASE_DIR/.mcp.json"

echo "Case created: $CASE_DIR"
echo ""
echo "Next steps:"
echo "  cd $CASE_DIR"
echo "  claude"
echo ""
echo "Claude Code will read the CLAUDE.md and start investigating."
