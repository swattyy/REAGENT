#!/usr/bin/env bash
# ╔══════════════════════════════════════════════════════════════════╗
# ║  REAGENT — One-Command Setup                                    ║
# ║  Autonomous DFIR Investigation Agent for SANS FIND EVIL! 2026   ║
# ║                                                                  ║
# ║  Usage: bash setup.sh                                            ║
# ║                                                                  ║
# ║  What this does:                                                 ║
# ║    1. Finds Docker (handles Windows PATH quirks)                 ║
# ║    2. Builds the full SIFT Workstation container (~10GB)         ║
# ║    3. Verifies all forensic tools are working                    ║
# ║    4. Sets up project directories                                ║
# ╚══════════════════════════════════════════════════════════════════╝
set -uo pipefail

IMAGE_NAME="reagent-sift"

# ── helpers ─────────────────────────────────────────────────────────────────
info()  { printf '  \033[1;34m[info]\033[0m  %s\n' "$*"; }
ok()    { printf '  \033[1;32m[ ok ]\033[0m  %s\n' "$*"; }
warn()  { printf '  \033[1;33m[warn]\033[0m  %s\n' "$*"; }
fail()  { printf '  \033[1;31m[FAIL]\033[0m  %s\n' "$*"; }
die()   { printf '  \033[1;31m[FAIL]\033[0m  %s\n' "$*" >&2; exit 1; }

echo
echo "  ╔══════════════════════════════════════╗"
echo "  ║        REAGENT Setup                 ║"
echo "  ║   Autonomous DFIR Investigation      ║"
echo "  ╚══════════════════════════════════════╝"
echo

# ── Step 1: Find Docker ─────────────────────────────────────────────────────
# On Windows, Docker Desktop often isn't on PATH in Git Bash / VS Code terminal.
# We check common install locations before giving up.
DOCKER=""

if command -v docker >/dev/null 2>&1; then
    DOCKER="docker"
else
    # Common Docker install paths on Windows
    for candidate in \
        "/c/Program Files/Docker/Docker/resources/bin/docker.exe" \
        "/c/Program Files/Docker/Docker/resources/bin/docker" \
        "$PROGRAMFILES/Docker/Docker/resources/bin/docker.exe" \
        "$HOME/AppData/Local/Docker/wsl/docker.exe" \
    ; do
        if [[ -x "$candidate" ]] 2>/dev/null; then
            DOCKER="$candidate"
            break
        fi
    done
fi

if [[ -z "$DOCKER" ]]; then
    echo
    die "Docker not found. Please install Docker Desktop:"
    echo "     https://docker.com/products/docker-desktop"
    echo
    echo "  If Docker IS installed, add it to your PATH:"
    echo "     Windows: Add 'C:\\Program Files\\Docker\\Docker\\resources\\bin' to System PATH"
    echo "     Then restart your terminal."
    exit 1
fi

# Verify Docker is actually running
if ! "$DOCKER" info >/dev/null 2>&1; then
    echo
    die "Docker is installed but not running."
    echo "     Start Docker Desktop and wait for it to finish loading, then re-run:"
    echo "     bash setup.sh"
    exit 1
fi

DOCKER_VERSION=$("$DOCKER" --version 2>/dev/null | head -1)
ok "Docker found: $DOCKER_VERSION"

# ── Step 2: Build the SIFT container ────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Check if image already exists
if "$DOCKER" image inspect "$IMAGE_NAME" >/dev/null 2>&1; then
    EXISTING_SIZE=$("$DOCKER" image inspect "$IMAGE_NAME" --format='{{.Size}}' 2>/dev/null)
    EXISTING_MB=$((EXISTING_SIZE / 1024 / 1024))
    info "Existing image found: $IMAGE_NAME (${EXISTING_MB}MB)"
    info "Rebuilding (Docker will use cache for unchanged layers)..."
else
    info "Building full SIFT Workstation container..."
    info "First build takes 15-20 minutes and downloads ~8-10GB."
    info "Go grab a coffee."
fi

echo
if "$DOCKER" build -t "$IMAGE_NAME" . ; then
    ok "Container image built: $IMAGE_NAME"
else
    echo
    die "Docker build failed. Check the output above for errors."
fi

# ── Step 3: Verify forensic tools ───────────────────────────────────────────
echo
info "Verifying forensic tools inside container..."
echo

PASS=0
FAIL_COUNT=0
WARN_COUNT=0

check() {
    local name="$1" cmd="$2" required="${3:-yes}"
    if "$DOCKER" run --rm "$IMAGE_NAME" sh -c "$cmd" > /dev/null 2>&1; then
        ok "  $name"
        ((PASS++))
    elif [[ "$required" == "yes" ]]; then
        fail "  $name — NOT FOUND (required)"
        ((FAIL_COUNT++))
    else
        warn "  $name — not installed (optional)"
        ((WARN_COUNT++))
    fi
}

echo "  Core forensic tools:"
check "Sleuth Kit (fls)"       "fls -V"
check "Volatility 3 (vol)"    "vol -h"
check "YARA"                   "yara --version"
check "tshark"                 "tshark --version"
check "strings"                "strings --version"
check "Python 3"               "python3 --version"

echo
echo "  SIFT Workstation tools:"
check "Plaso (log2timeline)"   "log2timeline.py --version"
check "Plaso (psort)"          "psort.py --version"
check "bulk_extractor"         "bulk_extractor -h"           "no"
check "RegRipper (rip.pl)"    "rip.pl -h"                   "no"
check "ExifTool"               "exiftool -ver"               "no"
check "foremost"               "foremost -V"                 "no"
check "ssdeep"                 "ssdeep -V"                   "no"
check "hashdeep"               "hashdeep -V"                 "no"
check "ewfinfo"                "ewfinfo -V"                  "no"

echo
echo "  Zimmerman EZ Tools (.NET):"
check "MFTECmd"                "MFTECmd --help"              "no"
check "EvtxECmd"               "EvtxECmd --help"             "no"
check "RECmd"                  "RECmd --help"                "no"

echo
echo "  ────────────────────────────────────"
echo "  $PASS passed, $FAIL_COUNT failed, $WARN_COUNT warnings"

if [[ $FAIL_COUNT -gt 0 ]]; then
    echo
    warn "Some required tools are missing. The container may not have built correctly."
    warn "Try: docker build --no-cache -t $IMAGE_NAME ."
fi

# ── Step 4: Create project directories ──────────────────────────────────────
echo
mkdir -p test_data cases logs live
ok "Directories ready: test_data/ cases/ logs/ live/"

# ── Step 5: Verify MCP server starts ────────────────────────────────────────
echo
info "Checking MCP server starts..."
if "$DOCKER" run --rm "$IMAGE_NAME" timeout 5 python3 -c "import mcp_server.server; print('MCP server module OK')" 2>/dev/null; then
    ok "MCP server module loads"
else
    warn "MCP server module check failed — may need debugging"
fi

# ── Step 6: Optional extras ─────────────────────────────────────────────────
echo

# Python deps for local testing/reports
PY_CMD=""
if command -v python >/dev/null 2>&1; then
    PY_CMD="python"
elif command -v python3 >/dev/null 2>&1; then
    PY_CMD="python3"
fi

if [[ -n "$PY_CMD" ]]; then
    info "Installing local Python dependencies (for tests & reports)..."
    $PY_CMD -m pip install -r requirements.txt --quiet 2>/dev/null \
        && ok "Python dependencies installed" \
        || warn "pip install failed — run 'pip install -r requirements.txt' manually"
else
    warn "Python not found locally — needed for tests and report generation (not for investigations)"
fi

# Dashboard
if command -v npm >/dev/null 2>&1 && [[ -d "dashboard" ]]; then
    info "Installing dashboard dependencies..."
    (cd dashboard && npm install --silent 2>/dev/null) \
        && ok "Dashboard ready — run: cd dashboard && npm run dev" \
        || warn "npm install failed — run 'cd dashboard && npm install' manually"
fi

# ── Done ────────────────────────────────────────────────────────────────────
echo
echo "  ╔══════════════════════════════════════════════════════════════╗"
echo "  ║                    Setup Complete!                           ║"
echo "  ╠══════════════════════════════════════════════════════════════╣"
echo "  ║                                                              ║"
echo "  ║  Quick start:                                                ║"
echo "  ║    1. Put evidence files in test_data/                       ║"
echo "  ║       (mounted read-only at /evidence/ in Docker)            ║"
echo "  ║                                                              ║"
echo "  ║    2. Open this folder in VS Code with Claude Code           ║"
echo "  ║       The MCP server connects automatically via .mcp.json    ║"
echo "  ║                                                              ║"
echo "  ║    3. Tell Claude: 'Investigate /evidence/memory.vmem'       ║"
echo "  ║                                                              ║"
echo "  ║  Other commands:                                             ║"
echo "  ║    New case:    bash new-case.sh CASE-001 /evidence/file     ║"
echo "  ║    Run tests:   python -m pytest tests/ -v                   ║"
echo "  ║    Dashboard:   cd dashboard && npm run dev                  ║"
echo "  ║                                                              ║"
echo "  ╚══════════════════════════════════════════════════════════════╝"
echo
