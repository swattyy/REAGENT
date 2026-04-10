#!/usr/bin/env bash
# ╔══════════════════════════════════════════════════════════════════╗
# ║  REAGENT — One-Command Setup                                    ║
# ║  Autonomous DFIR Investigation Agent for SANS FIND EVIL! 2026   ║
# ║                                                                  ║
# ║  Usage: bash setup.sh              # Auto-detect best method     ║
# ║         bash setup.sh --wsl        # Force WSL + SIFT install   ║
# ║         bash setup.sh --docker     # Force Docker install        ║
# ╚══════════════════════════════════════════════════════════════════╝
set -uo pipefail

WSL_DISTRO="Ubuntu-22.04"
CAST_VERSION="v1.0.13"
CAST_URL="https://github.com/ekristen/cast/releases/download/${CAST_VERSION}/cast-${CAST_VERSION}-linux-amd64.deb"
IMAGE_NAME="reagent-sift"
BUILD_LOG="build.log"
FORCE_WSL=false
FORCE_DOCKER=false

for arg in "$@"; do
    case "$arg" in
        --wsl)    FORCE_WSL=true ;;
        --docker) FORCE_DOCKER=true ;;
    esac
done

# ── Helpers ────────────────────────────────────────────────────────────────
info()  { printf '  \033[1;34m[info]\033[0m  %s\n' "$*"; }
ok()    { printf '  \033[1;32m[ ok ]\033[0m  %s\n' "$*"; }
warn()  { printf '  \033[1;33m[warn]\033[0m  %s\n' "$*"; }
fail()  { printf '  \033[1;31m[FAIL]\033[0m  %s\n' "$*"; }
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
echo "  ╔══════════════════════════════════════╗"
echo "  ║        REAGENT Setup                 ║"
echo "  ║   Autonomous DFIR Investigation      ║"
echo "  ╚══════════════════════════════════════╝"
echo

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# ═══════════════════════════════════════════════════════════════════════════
# Detect platform and choose install method
# ═══════════════════════════════════════════════════════════════════════════
IS_WINDOWS=false
HAS_WSL=false
METHOD=""

if [[ "$OSTYPE" == "msys" ]] || [[ "$OSTYPE" == "cygwin" ]] || [[ -n "${WINDIR:-}" ]]; then
    IS_WINDOWS=true
    if command -v wsl >/dev/null 2>&1; then
        HAS_WSL=true
    fi
fi

# Choose method
if [[ "$FORCE_DOCKER" == "true" ]]; then
    METHOD="docker"
elif [[ "$FORCE_WSL" == "true" ]]; then
    METHOD="wsl"
elif [[ "$IS_WINDOWS" == "true" ]] && [[ "$HAS_WSL" == "true" ]]; then
    METHOD="wsl"
elif [[ "$IS_WINDOWS" == "false" ]]; then
    # Native Linux — install SIFT directly
    METHOD="native"
else
    METHOD="docker"
fi

info "Install method: $METHOD"

# ═══════════════════════════════════════════════════════════════════════════
# WSL + SIFT Install
# ═══════════════════════════════════════════════════════════════════════════
if [[ "$METHOD" == "wsl" ]]; then

    # ── Step 1: Check if Ubuntu-22.04 WSL distro exists ────────────────
    step "1/5" "Checking WSL distro: $WSL_DISTRO"

    DISTRO_EXISTS=false
    if wsl -d "$WSL_DISTRO" -- echo "ok" >/dev/null 2>&1; then
        DISTRO_EXISTS=true
        ok "$WSL_DISTRO is installed"
    fi

    if [[ "$DISTRO_EXISTS" == "false" ]]; then
        info "Installing $WSL_DISTRO..."
        wsl --install "$WSL_DISTRO" --no-launch 2>&1 | tr -d '\0' | grep -i "success\|install\|error" || true

        # Check if it installed
        if wsl -d "$WSL_DISTRO" -u root -- echo "ok" >/dev/null 2>&1; then
            ok "$WSL_DISTRO installed"
        else
            echo
            info "╔════════════════════════════════════════════════════════════╗"
            info "║  WSL needs initial user setup. Run this in PowerShell:    ║"
            info "║                                                            ║"
            info "║    wsl -d $WSL_DISTRO                              ║"
            info "║                                                            ║"
            info "║  Create a username (recommended: swatyy) and password.     ║"
            info "║  Then type 'exit' and re-run: bash setup.sh                ║"
            info "╚════════════════════════════════════════════════════════════╝"
            echo
            exit 0
        fi
    fi

    # ── Step 2: Check if user exists ───────────────────────────────────
    step "2/5" "Checking WSL user"

    WSL_USER=""
    # Try to find the first non-root user (UID >= 1000)
    WSL_USER=$(wsl -d "$WSL_DISTRO" -u root -- bash -c 'getent passwd 1000 2>/dev/null | cut -d: -f1' 2>/dev/null || true)

    if [[ -z "$WSL_USER" ]]; then
        echo
        info "╔════════════════════════════════════════════════════════════╗"
        info "║  No user found in $WSL_DISTRO.                     ║"
        info "║  Run this in PowerShell to create one:                     ║"
        info "║                                                            ║"
        info "║    wsl -d $WSL_DISTRO                              ║"
        info "║                                                            ║"
        info "║  Create a username and password, type 'exit', then re-run. ║"
        info "╚════════════════════════════════════════════════════════════╝"
        echo
        exit 0
    fi
    ok "WSL user: $WSL_USER"

    # ── Step 3: Check if SIFT is already installed ─────────────────────
    step "3/5" "Checking SIFT Workstation"

    SIFT_INSTALLED=false
    TOOLS_FOUND=0
    for tool in vol fls yara tshark log2timeline.py; do
        if wsl -d "$WSL_DISTRO" -- which "$tool" >/dev/null 2>&1; then
            ((TOOLS_FOUND++))
        fi
    done

    if [[ $TOOLS_FOUND -ge 3 ]]; then
        SIFT_INSTALLED=true
        ok "SIFT already installed ($TOOLS_FOUND/5 key tools found)"
    fi

    if [[ "$SIFT_INSTALLED" == "false" ]]; then
        # Install cast if needed
        if ! wsl -d "$WSL_DISTRO" -u root -- bash -c 'command -v cast' >/dev/null 2>&1; then
            info "Installing cast package manager..."
            wsl -d "$WSL_DISTRO" -u root -- bash -c "
                curl -sL '$CAST_URL' -o /tmp/cast.deb && \
                dpkg -i /tmp/cast.deb && \
                rm /tmp/cast.deb
            " 2>&1 | grep -v "^$" || true

            if wsl -d "$WSL_DISTRO" -u root -- bash -c 'command -v cast' >/dev/null 2>&1; then
                ok "cast installed"
            else
                die "Failed to install cast. Check network connection."
            fi
        else
            ok "cast already installed"
        fi

        # Install SIFT
        info "Installing SIFT Workstation (200+ forensic tools)..."
        info "This takes 15-20 minutes. Go grab a coffee."
        echo

        START_TIME=$SECONDS
        wsl -d "$WSL_DISTRO" -u root -- bash -c \
            "cast install --mode=server --user=$WSL_USER teamdfir/sift-saltstack 2>&1" \
            > sift-install.log 2>&1 &
        SIFT_PID=$!

        spinner "$SIFT_PID" "Installing SIFT Workstation (log → sift-install.log)"
        wait "$SIFT_PID"
        SIFT_EXIT=$?
        ELAPSED=$(( SECONDS - START_TIME ))

        if [[ $SIFT_EXIT -eq 0 ]]; then
            ok "SIFT installed in ${ELAPSED}s"
        else
            echo
            warn "SIFT install had errors (exit code $SIFT_EXIT)."
            warn "This is often normal — some optional tools fail."
            warn "Check sift-install.log for details."
            info "Continuing with verification..."
        fi
    fi

    # ── Step 4: Verify tools ───────────────────────────────────────────
    step "4/5" "Verifying forensic tools in WSL"
    echo

    PASS=0; FAIL_COUNT=0; WARN_COUNT=0

    check_wsl() {
        local name="$1" cmd="$2" required="${3:-yes}"
        if wsl -d "$WSL_DISTRO" -- bash -c "$cmd" >/dev/null 2>&1; then
            printf '  \033[1;32m✓\033[0m  %s\n' "$name"
            ((PASS++))
        elif [[ "$required" == "yes" ]]; then
            printf '  \033[1;31m✗\033[0m  %s\n' "$name"
            ((FAIL_COUNT++))
        else
            printf '  \033[1;33m○\033[0m  %s (optional)\n' "$name"
            ((WARN_COUNT++))
        fi
    }

    echo "  Core Forensic Tools"
    echo "  ───────────────────"
    check_wsl "Sleuth Kit (fls)"       "fls -V"
    check_wsl "Volatility 3"          "vol -h || /usr/local/bin/vol -h"
    check_wsl "YARA"                   "yara --version"
    check_wsl "tshark"                 "tshark --version"
    check_wsl "strings"                "strings --version"
    check_wsl "Python 3"              "python3 --version"

    echo
    echo "  SIFT Tools"
    echo "  ──────────"
    check_wsl "Plaso (log2timeline)"   "log2timeline.py --version"
    check_wsl "Plaso (psort)"          "psort.py --version"
    check_wsl "bulk_extractor"         "which bulk_extractor"
    check_wsl "RegRipper"              "test -f /usr/share/regripper/rip.pl || test -f /usr/local/bin/rip.pl"
    check_wsl "ExifTool"               "exiftool -ver"
    check_wsl "foremost"               "foremost -V"
    check_wsl "ssdeep"                 "ssdeep -V"
    check_wsl "hashdeep"               "hashdeep -V"
    check_wsl "ewfinfo"                "ewfinfo -V"                   "no"

    echo
    echo "  Network Forensics"
    echo "  ─────────────────"
    check_wsl "Zeek"                   "zeek --version || /opt/zeek/bin/zeek --version"  "no"
    check_wsl "capinfos"               "capinfos --version"           "no"

    echo
    echo "  Zimmerman Tools (.NET)"
    echo "  ──────────────────────"
    check_wsl "MFTECmd"                "MFTECmd --help"               "no"
    check_wsl "EvtxECmd"               "EvtxECmd --help"              "no"
    check_wsl "RECmd"                  "RECmd --help"                 "no"

    echo
    echo "  MCP Server"
    echo "  ──────────"
    # MCP server runs on Windows side, just check Python deps
    PY_CMD=""
    command -v python >/dev/null 2>&1 && PY_CMD="python"
    command -v python3 >/dev/null 2>&1 && PY_CMD="python3"
    if [[ -n "$PY_CMD" ]] && $PY_CMD -c "import mcp_server.server" >/dev/null 2>&1; then
        printf '  \033[1;32m✓\033[0m  MCP module\n'
        ((PASS++))
    else
        printf '  \033[1;33m○\033[0m  MCP module (run pip install -r requirements.txt)\n'
        ((WARN_COUNT++))
    fi

    echo
    echo "  ────────────────────────────────────"
    printf "  %d passed" "$PASS"
    [[ $FAIL_COUNT -gt 0 ]] && printf ", \033[1;31m%d failed\033[0m" "$FAIL_COUNT"
    [[ $WARN_COUNT -gt 0 ]] && printf ", %d warnings" "$WARN_COUNT"
    echo
    echo

    # ── Step 5: Configure MCP server ───────────────────────────────────
    step "5/5" "Configuring REAGENT"

    mkdir -p test_data cases logs live
    ok "Directories: test_data/ cases/ logs/ live/"

    # Update .mcp.json for WSL mode
    cat > .mcp.json << 'MCPEOF'
{
  "mcpServers": {
    "sift-forensics": {
      "command": "python",
      "args": ["mcp_server/server.py"],
      "env": {
        "SIFT_WSL_EXEC": "true",
        "WSL_DISTRO": "Ubuntu-22.04",
        "VOL_PATH": "/usr/local/bin/vol",
        "AUDIT_LOG_DIR": "./logs"
      }
    }
  }
}
MCPEOF
    ok "MCP server configured for WSL mode"

    # Install local Python deps
    if [[ -n "${PY_CMD:-}" ]]; then
        info "Installing local Python dependencies..."
        if $PY_CMD -m pip install -r requirements.txt --quiet 2>&1 | tail -3; then
            ok "Python dependencies installed"
        else
            warn "pip install had issues — run '$PY_CMD -m pip install -r requirements.txt' manually"
        fi
    fi

    # Dashboard
    if command -v npm >/dev/null 2>&1 && [[ -d "dashboard" ]]; then
        info "Installing dashboard..."
        (cd dashboard && npm install --silent 2>/dev/null) \
            && ok "Dashboard ready: cd dashboard && npm run dev" \
            || warn "npm install failed"
    fi

    # Done
    echo
    echo "  ╔══════════════════════════════════════════════════════════════╗"
    echo "  ║                    Setup Complete!                           ║"
    echo "  ╠══════════════════════════════════════════════════════════════╣"
    echo "  ║                                                              ║"
    echo "  ║  Mode: WSL ($WSL_DISTRO + SIFT Workstation)          ║"
    echo "  ║                                                              ║"
    echo "  ║  Quick start:                                                ║"
    echo "  ║    1. Put evidence in test_data/                             ║"
    echo "  ║    2. Open this folder in VS Code with Claude Code           ║"
    echo "  ║    3. Tell Claude: 'Investigate test_data/memory.vmem'       ║"
    echo "  ║                                                              ║"
    echo "  ║  Options:                                                    ║"
    echo "  ║    Docker mode:    bash setup.sh --docker                    ║"
    echo "  ║    Run tests:      python -m pytest tests/ -v                ║"
    echo "  ║    Dashboard:      cd dashboard && npm run dev               ║"
    echo "  ║                                                              ║"
    echo "  ╚══════════════════════════════════════════════════════════════╝"
    echo
    exit 0
fi

# ═══════════════════════════════════════════════════════════════════════════
# Native Linux Install (running directly on Ubuntu)
# ═══════════════════════════════════════════════════════════════════════════
if [[ "$METHOD" == "native" ]]; then
    step "1/4" "Checking SIFT Workstation"

    TOOLS_FOUND=0
    for tool in vol fls yara tshark log2timeline.py; do
        command -v "$tool" >/dev/null 2>&1 && ((TOOLS_FOUND++))
    done

    if [[ $TOOLS_FOUND -lt 3 ]]; then
        info "SIFT not fully installed. Install with:"
        info "  curl -sL '$CAST_URL' -o /tmp/cast.deb && sudo dpkg -i /tmp/cast.deb"
        info "  sudo cast install --mode=server --user=\$USER teamdfir/sift-saltstack"
        warn "Re-run setup.sh after SIFT is installed."
        exit 1
    fi
    ok "SIFT installed ($TOOLS_FOUND/5 key tools found)"

    step "2/4" "Installing Python dependencies"
    pip3 install -r requirements.txt --quiet 2>&1 | tail -3 \
        && ok "Python dependencies installed" \
        || warn "pip install had issues"

    step "3/4" "Configuring REAGENT"
    mkdir -p test_data cases logs live
    ok "Directories ready"

    cat > .mcp.json << 'MCPEOF'
{
  "mcpServers": {
    "sift-forensics": {
      "command": "python3",
      "args": ["mcp_server/server.py"],
      "env": {
        "SIFT_WSL_EXEC": "false",
        "VOL_PATH": "/usr/local/bin/vol",
        "AUDIT_LOG_DIR": "./logs"
      }
    }
  }
}
MCPEOF
    ok "MCP server configured for native mode"

    step "4/4" "Setup Complete"
    echo
    echo "  Run: Tell Claude 'Investigate test_data/memory.vmem'"
    echo
    exit 0
fi

# ═══════════════════════════════════════════════════════════════════════════
# Docker Install (fallback)
# ═══════════════════════════════════════════════════════════════════════════
if [[ "$METHOD" == "docker" ]]; then

    step "1/4" "Checking Docker"

    DOCKER=""
    if command -v docker >/dev/null 2>&1; then
        DOCKER="docker"
    else
        for candidate in \
            "/c/Program Files/Docker/Docker/resources/bin/docker.exe" \
            "$PROGRAMFILES/Docker/Docker/resources/bin/docker.exe" \
        ; do
            if [[ -x "$candidate" ]] 2>/dev/null; then
                DOCKER="$candidate"
                break
            fi
        done
    fi

    [[ -z "$DOCKER" ]] && die "Docker not found. Install Docker Desktop or use --wsl mode."
    "$DOCKER" info >/dev/null 2>&1 || die "Docker not running. Start Docker Desktop and re-run."
    ok "Docker: $("$DOCKER" --version | head -1)"

    step "2/4" "Building container"

    if "$DOCKER" image inspect "$IMAGE_NAME" >/dev/null 2>&1; then
        ok "Using existing image: $IMAGE_NAME"
    else
        info "Building container (~5-8 minutes first time)..."
        START_TIME=$SECONDS
        "$DOCKER" build -t "$IMAGE_NAME" . > "$BUILD_LOG" 2>&1 &
        BUILD_PID=$!
        spinner "$BUILD_PID" "Building REAGENT container (log → $BUILD_LOG)"
        wait "$BUILD_PID"
        ELAPSED=$(( SECONDS - START_TIME ))
        [[ $? -eq 0 ]] \
            && ok "Built in ${ELAPSED}s" \
            || { tail -20 "$BUILD_LOG"; die "Build failed. See $BUILD_LOG"; }
    fi

    step "3/4" "Verifying tools"
    MSYS_NO_PATHCONV=1 "$DOCKER" run --rm "$IMAGE_NAME" /app/healthcheck.sh

    step "4/4" "Configuring REAGENT"
    mkdir -p test_data cases logs live
    ok "Directories ready"

    cat > .mcp.json << 'MCPEOF'
{
  "mcpServers": {
    "sift-forensics": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i",
        "-v", "./test_data:/evidence:ro",
        "-v", "./cases:/cases",
        "-v", "./logs:/app/logs",
        "-v", "./live:/app/live",
        "-e", "VOL_PATH=/usr/local/bin/vol",
        "-e", "SIFT_WSL_EXEC=false",
        "reagent-sift"
      ]
    }
  }
}
MCPEOF
    ok "MCP server configured for Docker mode"

    echo
    echo "  ╔══════════════════════════════════════════════════════════════╗"
    echo "  ║  Setup Complete! (Docker mode)                               ║"
    echo "  ╠══════════════════════════════════════════════════════════════╣"
    echo "  ║  Put evidence in test_data/ and tell Claude to investigate.  ║"
    echo "  ║  For faster execution, try: bash setup.sh --wsl              ║"
    echo "  ╚══════════════════════════════════════════════════════════════╝"
    echo
    exit 0
fi
