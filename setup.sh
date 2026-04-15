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

# Returns 0 if pid exits within timeout, 124 if timeout hit.
spinner_with_timeout() {
    local pid=$1 msg="$2" timeout_sec=$3
    local chars='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'
    local i=0
    local max_iters=$(( timeout_sec * 10 ))
    while kill -0 "$pid" 2>/dev/null; do
        printf '\r  \033[1;34m[%s]\033[0m  %s' "${chars:i%${#chars}:1}" "$msg"
        ((i++))
        sleep 0.1
        if (( i >= max_iters )); then
            printf '\r'
            return 124
        fi
    done
    printf '\r'
    return 0
}

echo
echo "  ╔══════════════════════════════════════════════════════════════╗"
echo "  ║  REAGENT — Docker Setup                                      ║"
echo "  ╚══════════════════════════════════════════════════════════════╝"

# ── Step 1: Locate Docker ──────────────────────────────────────────────────
step "1/5" "Checking Docker"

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
step "2/5" "Building container"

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
step "3/5" "Verifying tools"
MSYS_NO_PATHCONV=1 "$DOCKER" compose run --rm --entrypoint /app/healthcheck.sh sift \
    || warn "Healthcheck reported issues — see output above"

# ── Step 4: Prep directories ───────────────────────────────────────────────
step "4/5" "Preparing directories"
mkdir -p test_data cases logs live
ok "Host directories ready (test_data, cases, logs, live)"

# ── Step 5: Warmup smoke test ──────────────────────────────────────────────
# Docker Desktop on Windows is occasionally flaky the first ~30-60s after it
# starts: the container exits normally but the `compose run` call misses the
# signal and hangs. Absorbing one investigation here turns a silent 30-minute
# hang during a judge's demo into a loud failure during setup.
step "5/5" "Warmup smoke test"

WARMUP_TIMEOUT=120

if [[ ! -f test_data/http.cap ]]; then
    info "Skipping — test_data/http.cap not present (see docs/GET_TEST_DATA.md)"
else
    WARMUP_LOG="setup-warmup.log"
    info "One-shot investigation to warm Docker (hard ${WARMUP_TIMEOUT}s cap)..."
    START_TIME=$SECONDS
    (
        MSYS_NO_PATHCONV=1 "$DOCKER" compose run --rm \
            --entrypoint python3 sift \
            -m agents.cli /evidence/http.cap --case SMOKE-WARMUP \
            > "$WARMUP_LOG" 2>&1
    ) &
    WARMUP_PID=$!

    if spinner_with_timeout "$WARMUP_PID" "Warmup investigation (log → $WARMUP_LOG)" "$WARMUP_TIMEOUT"; then
        wait "$WARMUP_PID"
        WARMUP_RC=$?
        ELAPSED=$(( SECONDS - START_TIME ))
        if [[ $WARMUP_RC -ne 0 ]]; then
            tail -20 "$WARMUP_LOG"
            warn "Warmup exited rc=$WARMUP_RC after ${ELAPSED}s. See $WARMUP_LOG"
        else
            ok "Pipeline warmup OK (${ELAPSED}s)"
            rm -rf cases/SMOKE-WARMUP 2>/dev/null
        fi
    else
        kill "$WARMUP_PID" 2>/dev/null
        "$DOCKER" ps --filter "ancestor=reagent-sift" -q 2>/dev/null | xargs -r "$DOCKER" kill >/dev/null 2>&1
        warn "Warmup exceeded ${WARMUP_TIMEOUT}s — Docker Desktop may still be stabilizing."
        warn "Wait 30-60s, then rerun 'bash setup.sh'. If it keeps happening, file an issue."
    fi
fi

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
