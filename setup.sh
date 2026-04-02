#!/usr/bin/env bash
# FIND EVIL! — One-command setup
# Usage: bash setup.sh
set -euo pipefail

info()  { printf '\033[1;34m[info]\033[0m  %s\n' "$*"; }
ok()    { printf '\033[1;32m[ ok ]\033[0m  %s\n' "$*"; }
die()   { printf '\033[1;31m[fail]\033[0m  %s\n' "$*" >&2; exit 1; }

echo
echo "  ╔══════════════════════════════════════╗"
echo "  ║        FIND EVIL! Setup              ║"
echo "  ║     SANS AI Hackathon 2026           ║"
echo "  ╚══════════════════════════════════════╝"
echo

# ── check docker ─────────────────────────────────────────────────────────────
command -v docker >/dev/null 2>&1 || die "Docker not found. Install Docker Desktop: https://docker.com/products/docker-desktop"
docker info >/dev/null 2>&1 || die "Docker is installed but not running. Start Docker Desktop and try again."
ok "Docker is running"

# ── build image ──────────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

info "Building forensic tools container (first time takes a few minutes)..."
docker build -t find-evil-sift . || die "Docker build failed"
ok "Container image built: find-evil-sift"

# ── verify tools inside container ────────────────────────────────────────────
echo
info "Verifying forensic tools..."

PASS=0
FAIL=0

check() {
    local name="$1" cmd="$2"
    if docker run --rm find-evil-sift sh -c "$cmd" > /dev/null 2>&1; then
        ok "  $name"
        ((PASS++))
    else
        printf '\033[1;33m[warn]\033[0m  %s — NOT FOUND\n' "$name"
        ((FAIL++))
    fi
}

check "Sleuth Kit"    "fls -V"
check "Volatility 3"  "vol -h"
check "YARA"          "yara --version"
check "tshark"        "tshark --version"
check "ewfinfo"       "ewfinfo -V"
check "strings"       "strings --version"
check "Python 3"      "python3 --version"

echo
echo "  $PASS passed, $FAIL failed"

# ── create dirs ──────────────────────────────────────────────────────────────
mkdir -p test_data cases logs

# ── done ─────────────────────────────────────────────────────────────────────
echo
echo "  ╔══════════════════════════════════════╗"
echo "  ║          Setup Complete!             ║"
echo "  ╚══════════════════════════════════════╝"
echo
echo "  Open this folder in Claude Code and start investigating."
echo "  The MCP server connects automatically via .mcp.json."
echo
echo "  Put evidence files in test_data/ — they're mounted"
echo "  read-only inside the container at /evidence/."
echo
