# Reagent — Full SIFT Workstation + MCP Server
# Installs the complete SANS SIFT forensic toolkit via sift-saltstack,
# then layers the Reagent MCP server on top.
#
# Build:  docker build -t reagent-sift .
# Run:    docker run --rm -i -v ./test_data:/evidence:ro reagent-sift
#
# First build takes 15-20 min and produces a ~8-10GB image.
# Subsequent builds use Docker layer cache.

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV LANG=en_US.UTF-8
ENV PYTHONDONTWRITEBYTECODE=1

# ── Stage 1: Install SaltStack + Pre-add SIFT PPAs ──────────────────────────
# The sift-saltstack salt states try to add PPAs using a dead SKS keyserver
# (p80.pool.sks-keyservers.net). Pre-adding PPAs with add-apt-repository
# (which uses Ubuntu's keyserver) bypasses this and prevents cascading
# package install failures.
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        wget gnupg git curl ca-certificates sudo \
        software-properties-common python3.10-venv \
        yara tshark binutils && \
    # Add SaltStack repo (3006 LTS)
    mkdir -p /etc/apt/keyrings && \
    wget -qO- "https://packages.broadcom.com/artifactory/api/security/keypair/SaltProjectKey/public" \
      | gpg --dearmor -o /etc/apt/keyrings/salt-archive-keyring.pgp && \
    wget -qO- "https://github.com/saltstack/salt-install-guide/releases/latest/download/salt.sources" \
      | tee /etc/apt/sources.list.d/salt.sources && \
    printf 'Package: salt-*\nPin: version 3006.*\nPin-Priority: 1001\n' \
      | tee /etc/apt/preferences.d/salt-pin-1001 && \
    apt-get update && \
    apt-get install -y salt-common && \
    # Pre-add SIFT PPAs (bypasses dead keyserver in salt states)
    add-apt-repository -y ppa:sift/stable && \
    add-apt-repository -y ppa:gift/stable && \
    (add-apt-repository -y ppa:openjdk-r/ppa || true) && \
    (add-apt-repository -y ppa:dotnet/backports || true) && \
    apt-get update && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

# ── Stage 2: Clone sift-saltstack ───────────────────────────────────────────
RUN git clone --depth 1 https://github.com/teamdfir/sift-saltstack.git /srv/sift-saltstack

# ── Stage 3: Run salt states in groups for better reliability ────────────────
# Running sift.server all at once works but gives no visibility into failures.
# Running in groups lets each stage succeed independently.

# 3a. Repos (most will succeed since we pre-added PPAs above)
RUN salt-call --local -l warning \
    --file-root /srv/sift-saltstack \
    --state-output=mixed \
    state.sls sift.repos \
    pillar="{sift_user: root}" || true

# 3b. Core apt packages (~160 forensic tools)
RUN salt-call --local -l warning \
    --file-root /srv/sift-saltstack \
    --state-output=mixed \
    state.sls sift.packages \
    pillar="{sift_user: root}" || true

# 3c. Python3 packages (pip tools in venvs: analyzemft, plaso, mvt, etc.)
RUN salt-call --local -l warning \
    --file-root /srv/sift-saltstack \
    --state-output=mixed \
    state.sls sift.python3-packages \
    pillar="{sift_user: root}" || true

# 3d. Scripts (RegRipper, Zimmerman EZ Tools, ExifTool, etc.)
RUN salt-call --local -l warning \
    --file-root /srv/sift-saltstack \
    --state-output=mixed \
    state.sls sift.scripts \
    pillar="{sift_user: root}" || true

# 3e. Volatility 3 — NOT included in sift.server by default (orphaned state)
RUN salt-call --local -l warning \
    --file-root /srv/sift-saltstack \
    --state-output=mixed \
    state.sls sift.python3-packages.volatility3 \
    pillar="{sift_user: root}" || true

# ── Stage 4: Link tools salt downloaded but didn't install ────────────────────
# RegRipper: salt cloned the repo but may not have linked the binary
RUN if [ -d /srv/sift-saltstack/sift/files/regripper ]; then \
        mkdir -p /usr/share/regripper && \
        cp -r /srv/sift-saltstack/sift/files/regripper/* /usr/share/regripper/ && \
        ln -sf /usr/share/regripper/rip.pl /usr/local/bin/rip.pl && \
        chmod +x /usr/local/bin/rip.pl; \
    fi

# ── Stage 5: Ensure Volatility 3 works ──────────────────────────────────────
# Salt's vol3 state may have created a broken venv. Clean and recreate.
RUN rm -rf /opt/volatility3 && \
    python3 -m venv /opt/volatility3 && \
    /opt/volatility3/bin/pip install --no-cache-dir volatility3 && \
    ln -sf /opt/volatility3/bin/vol /usr/local/bin/vol && \
    ln -sf /opt/volatility3/bin/volshell /usr/local/bin/volshell

# ── Stage 6: Reagent MCP server ─────────────────────────────────────────────
WORKDIR /app

COPY requirements.txt ./
RUN pip3 install --no-cache-dir -r requirements.txt

COPY mcp_server/ ./mcp_server/
COPY agents/ ./agents/
COPY core/ ./core/

# Evidence mount point (read-only at runtime) and output dirs
RUN mkdir -p /evidence /cases /tmp/sift-output

# ── Stage 7: Cleanup ────────────────────────────────────────────────────────
RUN apt-get clean && \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* \
           /srv/sift-saltstack/.git \
           /root/.cache/pip

# ── Environment ─────────────────────────────────────────────────────────────
ENV SIFT_WSL_EXEC=false
ENV AUDIT_LOG_DIR=/app/logs
ENV VOL_PATH=/usr/local/bin/vol

# MCP server uses stdio transport — Claude Code talks to it directly
CMD ["python3", "mcp_server/server.py"]
