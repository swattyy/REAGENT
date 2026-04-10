#!/usr/bin/env bash
# ╔══════════════════════════════════════════════════════════════════╗
# ║  REAGENT — One-Command Setup                                    ║
# ║  Autonomous DFIR Investigation Agent for SANS FIND EVIL! 2026   ║
# ║                                                                  ║
# ║  Usage: bash setup.sh                       # Auto-detect       ║
# ║         bash setup.sh --wsl                 # Force WSL + SIFT  ║
# ║         bash setup.sh --docker              # Force Docker      ║
# ║         bash setup.sh --distro NAME         # Custom distro name║
# ║         bash setup.sh --user NAME           # Custom WSL user   ║
# ║                                                                  ║
# ║  WSL mode creates a DEDICATED distro (default: REAGENT-SIFT)    ║
# ║  via 'wsl --import' from a downloaded Ubuntu 22.04 rootfs.      ║
# ║  Your other WSL distros are NEVER touched.                      ║
# ╚══════════════════════════════════════════════════════════════════╝
set -uo pipefail

WSL_DISTRO="${WSL_DISTRO:-REAGENT-SIFT}"
WSL_USER="${WSL_USER:-reagent}"
ROOTFS_URL="https://cloud-images.ubuntu.com/wsl/jammy/current/ubuntu-jammy-wsl-amd64-ubuntu22.04lts.rootfs.tar.gz"
IMAGE_NAME="reagent-sift"
BUILD_LOG="build.log"
FORCE_WSL=false
FORCE_DOCKER=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --wsl)        FORCE_WSL=true; shift ;;
        --docker)     FORCE_DOCKER=true; shift ;;
        --distro)     WSL_DISTRO="$2"; shift 2 ;;
        --distro=*)   WSL_DISTRO="${1#--distro=}"; shift ;;
        --user)       WSL_USER="$2"; shift 2 ;;
        --user=*)     WSL_USER="${1#--user=}"; shift ;;
        -h|--help)
            sed -n '2,15p' "$0" | sed 's/^# //; s/^#//'
            exit 0 ;;
        *) shift ;;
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

# ── Forensic toolkit install script (used by WSL + native paths) ─────────
# Tier 1 (set -e):  Bootstrap + core stack (Sleuth Kit, Plaso, Volatility).
#                   These MUST succeed — MCP server depends on them.
# Tier 2 (set +e):  Zeek + RegRipper. Third-party / network-dependent.
#                   Failures degrade functionality but don't block install.
INSTALL_FORENSIC_TOOLS=$(cat <<'INSTALL_EOF'
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive

# ── Tier 1 (hard fail): bootstrap + core forensic stack ──────────────────
set -e

apt-get update
apt-get install -y --no-install-recommends \
    ca-certificates curl wget gnupg sudo \
    software-properties-common \
    python3 python3-pip python3-venv \
    git file grep coreutils perl unzip libmagic1 \
    sleuthkit \
    tshark \
    yara \
    binutils \
    ssdeep \
    libimage-exiftool-perl

# Plaso + bulk_extractor + EWF tools (Gift PPA — pre-built debs)
# NOTE: gift PPA's `libewf` conflicts with Ubuntu's `libewf2`, which would
# silently uninstall Ubuntu's `ewf-tools`. Use gift's `libewf-tools` instead
# (provides the same ewfinfo/ewfacquire/ewfverify/ewfexport binaries).
add-apt-repository -y ppa:gift/stable
apt-get update
apt-get install -y --no-install-recommends \
    python3-plaso plaso-tools \
    bulk-extractor \
    libewf-tools

# Volatility 3 (isolated pip venv — MCP requires it)
python3 -m venv /opt/volatility3
/opt/volatility3/bin/pip install --quiet --no-cache-dir volatility3
ln -sf /opt/volatility3/bin/vol /usr/local/bin/vol
ln -sf /opt/volatility3/bin/volshell /usr/local/bin/volshell

# Make Volatility's symbol cache writable by non-root users.
# vol downloads kernel PDB symbols on first use of an unfamiliar Windows build,
# and writes them under symbols/windows/. Without this, the MCP server (which
# runs as the WSL user, not root) fails with "Cannot write necessary symbol file".
chmod -R go+w /opt/volatility3/lib/python*/site-packages/volatility3/symbols/ \
              /opt/volatility3/lib/python*/site-packages/volatility3/framework/symbols/

# ── Tier 2 (soft fail): third-party / network-dependent ──────────────────
set +e

# Zeek (openSUSE Build Service — third-party repo)
{
    echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /' \
        > /etc/apt/sources.list.d/zeek.list && \
    curl -fsSL 'https://download.opensuse.org/repositories/security:zeek/xUbuntu_22.04/Release.key' \
        | gpg --dearmor -o /etc/apt/trusted.gpg.d/zeek.gpg && \
    apt-get update && \
    apt-get install -y --no-install-recommends zeek && \
    ln -sf /opt/zeek/bin/zeek /usr/local/bin/zeek
} || echo "[WARN] Zeek install failed — network forensics degraded"

# RegRipper (no apt package — git clone from GitHub)
{
    git clone --depth 1 https://github.com/keydet89/RegRipper3.0.git /opt/regripper && \
    ln -sf /opt/regripper/rip.pl /usr/local/bin/rip.pl && \
    chmod +x /opt/regripper/rip.pl
} || echo "[WARN] RegRipper install failed — registry analysis degraded"

# Cleanup (best-effort)
apt-get clean || true
rm -rf /var/lib/apt/lists/* || true

exit 0
INSTALL_EOF
)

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

    # ── Step 1: Create dedicated WSL distro via wsl --import ───────────
    step "1/5" "Provisioning WSL distro: $WSL_DISTRO"

    DISTRO_EXISTS=false
    if wsl -d "$WSL_DISTRO" -u root -- echo "ok" >/dev/null 2>&1; then
        DISTRO_EXISTS=true
        ok "$WSL_DISTRO already exists — reusing it"
    fi

    if [[ "$DISTRO_EXISTS" == "false" ]]; then
        info "Creating dedicated distro '$WSL_DISTRO' (your other WSL distros are untouched)"

        # Resolve install paths in Windows format (wsl --import needs them)
        if [[ -z "${USERPROFILE:-}" ]]; then
            die "USERPROFILE is not set — are you running from Git Bash on Windows?"
        fi
        WSL_BASE_WIN="${USERPROFILE}\\AppData\\Local\\WSL"
        INSTALL_DIR_WIN="${WSL_BASE_WIN}\\${WSL_DISTRO}"
        ROOTFS_TMP_WIN="${USERPROFILE}\\AppData\\Local\\Temp\\reagent-jammy-rootfs.tar.gz"

        # Unix-style equivalents for bash file ops (cygpath if available)
        if command -v cygpath >/dev/null 2>&1; then
            INSTALL_DIR_UNIX="$(cygpath -u "$INSTALL_DIR_WIN")"
            ROOTFS_TMP_UNIX="$(cygpath -u "$ROOTFS_TMP_WIN")"
        else
            INSTALL_DIR_UNIX="$HOME/AppData/Local/WSL/$WSL_DISTRO"
            ROOTFS_TMP_UNIX="$HOME/AppData/Local/Temp/reagent-jammy-rootfs.tar.gz"
        fi

        mkdir -p "$INSTALL_DIR_UNIX" "$(dirname "$ROOTFS_TMP_UNIX")"

        # Download rootfs (cached if previously downloaded successfully)
        ROOTFS_MIN_SIZE=200000000   # 200 MB sanity floor
        CACHED_SIZE=0
        if [[ -f "$ROOTFS_TMP_UNIX" ]]; then
            CACHED_SIZE=$(stat -c%s "$ROOTFS_TMP_UNIX" 2>/dev/null || echo 0)
        fi

        if [[ $CACHED_SIZE -lt $ROOTFS_MIN_SIZE ]]; then
            info "Downloading Ubuntu 22.04 WSL rootfs (~325 MB)..."
            if ! command -v curl >/dev/null 2>&1; then
                die "curl not found. Install curl, or download manually:
    URL:  $ROOTFS_URL
    Save: $ROOTFS_TMP_WIN
  Then re-run: bash setup.sh"
            fi
            if ! curl -fL --progress-bar -o "$ROOTFS_TMP_UNIX" "$ROOTFS_URL"; then
                die "Failed to download rootfs from $ROOTFS_URL"
            fi
            DOWNLOADED_SIZE=$(stat -c%s "$ROOTFS_TMP_UNIX" 2>/dev/null || echo 0)
            if [[ $DOWNLOADED_SIZE -lt $ROOTFS_MIN_SIZE ]]; then
                rm -f "$ROOTFS_TMP_UNIX"
                die "Downloaded rootfs is too small ($DOWNLOADED_SIZE bytes) — likely corrupted. Re-run setup."
            fi
            ok "Rootfs downloaded ($(du -h "$ROOTFS_TMP_UNIX" 2>/dev/null | cut -f1))"
        else
            ok "Using cached rootfs ($(du -h "$ROOTFS_TMP_UNIX" 2>/dev/null | cut -f1))"
        fi

        # Import as new distro (WSL2)
        info "Importing $WSL_DISTRO into WSL2..."
        if ! MSYS_NO_PATHCONV=1 wsl --import "$WSL_DISTRO" "$INSTALL_DIR_WIN" "$ROOTFS_TMP_WIN" --version 2 2>&1 | tr -d '\0'; then
            die "wsl --import failed. Try: wsl --unregister $WSL_DISTRO ; bash setup.sh"
        fi

        if wsl -d "$WSL_DISTRO" -u root -- echo "ok" >/dev/null 2>&1; then
            ok "$WSL_DISTRO created and bootable"
        else
            die "$WSL_DISTRO imported but won't boot. Try: wsl --unregister $WSL_DISTRO"
        fi
    fi

    # ── Step 2: Create the WSL user non-interactively ──────────────────
    step "2/5" "Configuring WSL user: $WSL_USER"

    if wsl -d "$WSL_DISTRO" -u root -- id "$WSL_USER" >/dev/null 2>&1; then
        ok "User '$WSL_USER' already exists"
    else
        info "Creating user '$WSL_USER' (passwordless sudo, default user)..."
        if ! wsl -d "$WSL_DISTRO" -u root -- bash -c "
            set -e
            useradd -m -s /bin/bash $WSL_USER
            passwd -d $WSL_USER >/dev/null 2>&1 || true
            usermod -aG sudo $WSL_USER 2>/dev/null || true
            echo '$WSL_USER ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/$WSL_USER
            chmod 440 /etc/sudoers.d/$WSL_USER
            # [boot] systemd=true is REQUIRED — without it, NSS routes hostname
            # lookups through nss-resolve, which expects systemd-resolved on a
            # Unix socket that doesn't exist, and apt/curl/getent hang forever.
            # nslookup works (it skips NSS) which makes this look like a DNS
            # bug; it isn't. The cloud-image rootfs ships with 'resolve' in
            # /etc/nsswitch.conf and assumes systemd is up.
            printf '[boot]\nsystemd=true\n\n[user]\ndefault=$WSL_USER\n' > /etc/wsl.conf
        " 2>&1 | tr -d '\0'; then
            die "Failed to create user '$WSL_USER' inside $WSL_DISTRO"
        fi

        # Apply default-user change by terminating the distro
        wsl --terminate "$WSL_DISTRO" >/dev/null 2>&1 || true

        if wsl -d "$WSL_DISTRO" -- whoami 2>/dev/null | tr -d '\r\n\0' | grep -qx "$WSL_USER"; then
            ok "User '$WSL_USER' configured (default user, passwordless sudo)"
        else
            warn "User created but default-user wsl.conf may not be active yet — continuing"
        fi
    fi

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
        info "Installing forensic toolkit (direct apt — no Salt)..."
        info "This takes ~5-8 minutes."
        echo

        START_TIME=$SECONDS
        printf '%s\n' "$INSTALL_FORENSIC_TOOLS" \
            | wsl -d "$WSL_DISTRO" -u root -- bash -s \
            > sift-install.log 2>&1 &
        SIFT_PID=$!

        spinner "$SIFT_PID" "Installing forensic toolkit (log → sift-install.log)"
        wait "$SIFT_PID"
        SIFT_EXIT=$?
        ELAPSED=$(( SECONDS - START_TIME ))

        if [[ $SIFT_EXIT -eq 0 ]]; then
            ok "Forensic toolkit installed in ${ELAPSED}s"
            # Surface tier-2 warnings (Zeek/RegRipper) without failing the install
            if grep -q '^\[WARN\]' sift-install.log 2>/dev/null; then
                while IFS= read -r line; do warn "${line#[WARN] }"; done \
                    < <(grep '^\[WARN\]' sift-install.log)
            fi
        else
            echo
            tail -30 sift-install.log
            die "Install failed (exit $SIFT_EXIT). See sift-install.log."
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
    echo "  Forensic Tools"
    echo "  ──────────────"
    check_wsl "Plaso (log2timeline)"   "log2timeline.py --version"
    check_wsl "Plaso (psort)"          "psort.py --version"
    check_wsl "bulk_extractor"         "which bulk_extractor"
    check_wsl "ExifTool"               "exiftool -ver"
    check_wsl "ssdeep"                 "ssdeep -V"
    check_wsl "ewfinfo"                "ewfinfo -V"

    echo
    echo "  Network Forensics"
    echo "  ─────────────────"
    check_wsl "capinfos"               "capinfos --version"
    check_wsl "Zeek (tier-2)"          "zeek --version || /opt/zeek/bin/zeek --version"  "no"

    echo
    echo "  Registry"
    echo "  ────────"
    check_wsl "RegRipper (tier-2)"     "test -f /opt/regripper/rip.pl || test -f /usr/local/bin/rip.pl"  "no"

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

    # Update .mcp.json for WSL mode (interpolates current $WSL_DISTRO and $WSL_USER)
    cat > .mcp.json << MCPEOF
{
  "mcpServers": {
    "sift-forensics": {
      "command": "python",
      "args": ["mcp_server/server.py"],
      "env": {
        "SIFT_WSL_EXEC": "true",
        "WSL_DISTRO": "${WSL_DISTRO}",
        "WSL_USER": "${WSL_USER}",
        "VOL_PATH": "/usr/local/bin/vol",
        "AUDIT_LOG_DIR": "./logs"
      }
    }
  }
}
MCPEOF
    ok "MCP server configured for WSL mode (distro=$WSL_DISTRO, user=$WSL_USER)"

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
    echo "  ╚══════════════════════════════════════════════════════════════╝"
    echo
    echo "    Distro:  $WSL_DISTRO  (dedicated — no other distros touched)"
    echo "    User:    $WSL_USER"
    echo
    echo "    Quick start:"
    echo "      1. Put evidence in test_data/"
    echo "      2. Open this folder in VS Code with Claude Code"
    echo "      3. Tell Claude: 'Investigate test_data/memory.vmem'"
    echo
    echo "    Options:"
    echo "      Docker mode:   bash setup.sh --docker"
    echo "      Run tests:     python -m pytest tests/ -v"
    echo "      Dashboard:     cd dashboard && npm run dev"
    echo
    echo "    Uninstall:"
    echo "      wsl --unregister $WSL_DISTRO"
    echo
    exit 0
fi

# ═══════════════════════════════════════════════════════════════════════════
# Native Linux Install (running directly on Ubuntu)
# ═══════════════════════════════════════════════════════════════════════════
if [[ "$METHOD" == "native" ]]; then
    step "1/4" "Checking forensic tools"

    TOOLS_FOUND=0
    for tool in vol fls yara tshark log2timeline.py; do
        command -v "$tool" >/dev/null 2>&1 && ((TOOLS_FOUND++))
    done

    if [[ $TOOLS_FOUND -ge 3 ]]; then
        ok "Forensic tools already installed ($TOOLS_FOUND/5 key tools found)"
    else
        info "Installing forensic toolkit (direct apt — no Salt)..."
        info "This takes ~5-8 minutes. Sudo password may be required."
        echo

        if ! command -v sudo >/dev/null 2>&1; then
            die "sudo not found. Install sudo, or run setup.sh as root."
        fi

        START_TIME=$SECONDS
        printf '%s\n' "$INSTALL_FORENSIC_TOOLS" \
            | sudo bash -s \
            > sift-install.log 2>&1 &
        INSTALL_PID=$!

        spinner "$INSTALL_PID" "Installing forensic toolkit (log → sift-install.log)"
        wait "$INSTALL_PID"
        INSTALL_EXIT=$?
        ELAPSED=$(( SECONDS - START_TIME ))

        if [[ $INSTALL_EXIT -eq 0 ]]; then
            ok "Forensic toolkit installed in ${ELAPSED}s"
            if grep -q '^\[WARN\]' sift-install.log 2>/dev/null; then
                while IFS= read -r line; do warn "${line#[WARN] }"; done \
                    < <(grep '^\[WARN\]' sift-install.log)
            fi
        else
            echo
            tail -30 sift-install.log
            die "Install failed (exit $INSTALL_EXIT). See sift-install.log."
        fi
    fi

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
