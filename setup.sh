#!/usr/bin/env bash
# ╔══════════════════════════════════════════════════════════════════╗
# ║  REAGENT — One-Command Docker Setup                              ║
# ║  Autonomous DFIR Investigation Agent for SANS FIND EVIL! 2026   ║
# ║                                                                  ║
# ║  Usage: bash setup.sh                                            ║
# ║                                                                  ║
# ║  Builds the reagent-sift Docker image (Ubuntu 22.04 + SIFT       ║
# ║  tools + MCP server + agent pipeline). Docker Desktop must be    ║
# ║  installed and running before you invoke this script.            ║
# ╚══════════════════════════════════════════════════════════════════╝
set -uo pipefail

IMAGE_NAME="reagent-sift"
BUILD_LOG="docker-build.log"

# ── Helpers ────────────────────────────────────────────────────────────────
info()  { printf '  \033[1;34m[info]\033[0m  %s\n' "$*"; }
ok()    { printf '  \033[1;32m[ ok ]\033[0m  %s\n' "$*"; }
warn()  { printf '  \033[1;33m[warn]\033[0m  %s\n' "$*"; }
die()   { printf '  \033[1;31m[FAIL]\033[0m  %s\n' "$*" >&2; exit 1; }
step()  { printf '\n  \033[1;36m[%s]\033[0m  %s\n' "$1" "$2"; }

spinner() {
    local pid=$1 msg="$2"
    local chars='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'
    local i=0
    while kill -0 "$pid" 2>/dev/null; do
        printf '\r  \033[1;34m[%s]\033[0m  %s' "${chars:i%${#chars}:1}" "$msg"
        ((i++))
        sleep 0.1
    done
    printf '\r'
}

echo
echo "  ╔══════════════════════════════════════════════════════════════╗"
echo "  ║  REAGENT — Docker Setup                                      ║"
echo "  ╚══════════════════════════════════════════════════════════════╝"

# ── Step 1: Locate Docker ──────────────────────────────────────────────────
step "1/4" "Checking Docker"

DOCKER=""
if command -v docker >/dev/null 2>&1; then
    DOCKER="docker"
else
    for candidate in \
        "/c/Program Files/Docker/Docker/resources/bin/docker.exe" \
        "${PROGRAMFILES:-/c/Program Files}/Docker/Docker/resources/bin/docker.exe" \
    ; do
        if [[ -x "$candidate" ]] 2>/dev/null; then
            DOCKER="$candidate"
            break
        fi
    done
fi

[[ -z "$DOCKER" ]] && die "Docker not found. Install Docker Desktop from https://www.docker.com/products/docker-desktop/"
"$DOCKER" info >/dev/null 2>&1 || die "Docker not running. Start Docker Desktop and re-run."
ok "Docker: $("$DOCKER" --version | head -1)"

"$DOCKER" compose version >/dev/null 2>&1 || die "Docker Compose v2 plugin not available. Update Docker Desktop."
ok "Docker Compose v2 available"

# ── Step 2: Build image ────────────────────────────────────────────────────
step "2/4" "Building container"

info "Building reagent-sift image (~5-10 minutes first time; cached thereafter)..."
START_TIME=$SECONDS
"$DOCKER" compose build > "$BUILD_LOG" 2>&1 &
BUILD_PID=$!
spinner "$BUILD_PID" "Building reagent-sift (log → $BUILD_LOG)"
wait "$BUILD_PID"
BUILD_RC=$?
ELAPSED=$(( SECONDS - START_TIME ))
if [[ $BUILD_RC -ne 0 ]]; then
    tail -20 "$BUILD_LOG"
    die "Build failed. See $BUILD_LOG"
fi
ok "Built in ${ELAPSED}s"

# ── Step 3: Verify tools ───────────────────────────────────────────────────
step "3/4" "Verifying tools"
MSYS_NO_PATHCONV=1 "$DOCKER" compose run --rm --entrypoint /app/healthcheck.sh sift \
    || warn "Healthcheck reported issues — see output above"

# ── Step 4: Prep directories ───────────────────────────────────────────────
step "4/4" "Preparing directories"
mkdir -p test_data cases logs live
ok "Host directories ready (test_data, cases, logs, live)"

echo
echo "  ╔══════════════════════════════════════════════════════════════╗"
echo "  ║  Setup Complete!                                             ║"
echo "  ╠══════════════════════════════════════════════════════════════╣"
echo "  ║  1. Drop evidence into ./test_data/                          ║"
echo "  ║  2. Run an investigation:                                    ║"
echo "  ║     MSYS_NO_PATHCONV=1 docker compose run --rm \\            ║"
echo "  ║       --entrypoint python3 sift \\                           ║"
echo "  ║       -m agents.cli /evidence/<file> --case CASE-001         ║"
echo "  ║  3. Or open in Claude Code — .mcp.json is already wired.     ║"
echo "  ╚══════════════════════════════════════════════════════════════╝"
echo
