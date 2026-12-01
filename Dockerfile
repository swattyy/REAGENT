# Reagent — Direct-Install DFIR Toolkit + MCP Server
# No Salt. No bloat. Just the tools we use.
#
# Build:  docker build -t reagent-sift .
# Run:    docker run --rm -i -v ./test_data:/evidence:ro reagent-sift
#
# First build: ~5-8 min.  Rebuilds with cache: ~30s.
#
# Platform is pinned to linux/amd64 because several upstream repos
# (MS dotnet, opensuse zeek) don't publish arm64 packages. On Apple
# Silicon this runs under Rosetta 2 emulation — slower but correct.

FROM --platform=linux/amd64 ubuntu:22.04 AS base

ENV DEBIAN_FRONTEND=noninteractive
ENV LANG=en_US.UTF-8
ENV LANGUAGE=en_US:en
ENV LC_ALL=en_US.UTF-8
ENV PYTHONDONTWRITEBYTECODE=1

# ── 1. System packages + forensic tools (direct apt) ──────────────────────
# These are the exact tools our MCP server's ALLOWED_COMMANDS uses.
# No Salt, no PPAs for packages available in base Ubuntu repos.
# locales must be generated explicitly or Perl tools (RegRipper) spew
# "LC_ALL cannot be set" warnings on every invocation.
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        # Locale support (required for RegRipper / Perl tools)
        locales \
        # Build essentials (needed for pip compiles)
        build-essential python3-dev python3-pip python3-venv \
        # Core utilities
        ca-certificates curl wget git file grep coreutils perl \
        # The Sleuth Kit (fls, icat, istat, mmls, fsstat, etc.)
        sleuthkit \
        # Network forensics
        tshark \
        # YARA
        yara \
        # Strings
        binutils \
        # Hashing
        ssdeep hashdeep \
        # File carving
        foremost \
        # EWF (Expert Witness Format) tools
        ewf-tools \
        # Metadata
        libimage-exiftool-perl \
        # Misc
        libmagic1 unzip && \
    locale-gen en_US.UTF-8 && \
    update-locale LANG=en_US.UTF-8 && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

# ── 2. Plaso (log2timeline) + bulk_extractor via Gift PPA ────────────────
# Plaso has heavy C deps (libyal). The Gift PPA provides pre-built debs
# which is far easier than pip compilation.
#
# NOTE: We deliberately do NOT add ppa:sift/stable here. It was previously
# added but contributes zero packages we install (gift/stable already
# ships plaso + bulk_extractor), and its libewf package silently removes
# the base Ubuntu ewf-tools, breaking ewfinfo/ewfverify. Dropping it is
# a clean fix, not a workaround.
RUN apt-get update && \
    apt-get install -y --no-install-recommends software-properties-common gnupg && \
    add-apt-repository -y ppa:gift/stable && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
        python3-plaso plaso-tools \
        bulk-extractor \
        # gift PPA's libewf supersedes base Ubuntu's and silently breaks
        # ewf-tools (the binary utilities: ewfinfo/ewfverify/ewfmount).
        # libewf-tools is gift's replacement package that ships those
        # binaries linked against gift's libewf. Without it, our memory
        # + disk guardrails have no way to verify EWF evidence integrity.
        libewf-tools && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

# ── 3. Zeek (network security monitor) ────────────────────────────────────
RUN echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /' \
        > /etc/apt/sources.list.d/zeek.list && \
    curl -fsSL 'https://download.opensuse.org/repositories/security:zeek/xUbuntu_22.04/Release.key' \
        | gpg --dearmor -o /etc/apt/trusted.gpg.d/zeek.gpg && \
    apt-get update && \
    apt-get install -y --no-install-recommends zeek && \
    ln -sf /opt/zeek/bin/zeek /usr/local/bin/zeek && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

# ── 4. Volatility 3 + pre-cached Windows symbol tables ──────────────────
# Pre-cache Windows symbols at build time so first-run memory forensics
# doesn't stall downloading ~150MB from GitHub during a demo. Vol3
# auto-detects zip bundles in its symbols/ directory.
RUN python3 -m venv /opt/volatility3 && \
    /opt/volatility3/bin/pip install --no-cache-dir volatility3 && \
    ln -sf /opt/volatility3/bin/vol /usr/local/bin/vol && \
    ln -sf /opt/volatility3/bin/volshell /usr/local/bin/volshell && \
    VOL_SYMBOLS_DIR=$(/opt/volatility3/bin/python -c \
        "import volatility3, os; print(os.path.join(os.path.dirname(volatility3.__file__), 'symbols'))") && \
    mkdir -p "$VOL_SYMBOLS_DIR" && \
    curl -fsSL -o "$VOL_SYMBOLS_DIR/windows.zip" \
        https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip && \
    curl -fsSL -o "$VOL_SYMBOLS_DIR/mac.zip" \
        https://downloads.volatilityfoundation.org/volatility3/symbols/mac.zip && \
    curl -fsSL -o "$VOL_SYMBOLS_DIR/linux.zip" \
        https://downloads.volatilityfoundation.org/volatility3/symbols/linux.zip

# ── 5. Python forensic tools (analyzemft, python-evtx, indxparse) ─────────
RUN python3 -m venv /opt/forensic-tools && \
    /opt/forensic-tools/bin/pip install --no-cache-dir wheel && \
    /opt/forensic-tools/bin/pip install --no-cache-dir analyzemft && \
    /opt/forensic-tools/bin/pip install --no-cache-dir python-evtx && \
    # indxparse is installed from git (no PyPI package)
    /opt/forensic-tools/bin/pip install --no-cache-dir \
        git+https://github.com/williballenthin/INDXParse.git && \
    # Symlink all installed scripts
    for script in /opt/forensic-tools/bin/*; do \
        name=$(basename "$script"); \
        case "$name" in activate*|pip*|python*|wheel*|Activate*) continue ;; esac; \
        [ -f "$script" ] && [ -x "$script" ] && ln -sf "$script" /usr/local/bin/; \
    done; true

# ── 6. .NET 9 Runtime + Zimmerman Tools ───────────────────────────────────
RUN wget -q https://packages.microsoft.com/config/ubuntu/22.04/packages-microsoft-prod.deb -O /tmp/ms.deb && \
    dpkg -i /tmp/ms.deb && \
    apt-get update && \
    apt-get install -y --no-install-recommends dotnet-runtime-9.0 && \
    apt-get clean && rm -rf /var/lib/apt/lists/* /tmp/ms.deb

# Download Zimmerman tools (MFTECmd, EvtxECmd, RECmd)
# NOTE: These three zips unpack with inconsistent internal structure:
#   - MFTECmd.zip unpacks FLAT    -> /opt/zimmerman/MFTECmd/MFTECmd.dll
#   - EvtxECmd.zip unpacks NESTED -> /opt/zimmerman/EvtxECmd/EvtxeCmd/EvtxECmd.dll (lowercase 'e' subdir!)
#   - RECmd.zip unpacks NESTED    -> /opt/zimmerman/RECmd/RECmd/RECmd.dll
# We normalize by locating each .dll at runtime rather than hardcoding
# guessed paths — resilient if Zimmerman changes packaging again.
RUN mkdir -p /opt/zimmerman && \
    wget -q "https://download.ericzimmermanstools.com/net9/MFTECmd.zip" -O /tmp/MFTECmd.zip && \
    unzip -qo /tmp/MFTECmd.zip -d /opt/zimmerman/MFTECmd && \
    wget -q "https://download.ericzimmermanstools.com/net9/EvtxECmd.zip" -O /tmp/EvtxECmd.zip && \
    unzip -qo /tmp/EvtxECmd.zip -d /opt/zimmerman/EvtxECmd && \
    wget -q "https://download.ericzimmermanstools.com/net9/RECmd.zip" -O /tmp/RECmd.zip && \
    unzip -qo /tmp/RECmd.zip -d /opt/zimmerman/RECmd && \
    rm -f /tmp/*.zip && \
    # Resolve actual .dll paths (case-insensitive, any depth) and write wrappers
    MFTE_DLL=$(find /opt/zimmerman/MFTECmd -iname 'MFTECmd.dll' | head -1) && \
    EVTX_DLL=$(find /opt/zimmerman/EvtxECmd -iname 'EvtxECmd.dll' | head -1) && \
    RECMD_DLL=$(find /opt/zimmerman/RECmd -iname 'RECmd.dll' | head -1) && \
    test -n "$MFTE_DLL" && test -n "$EVTX_DLL" && test -n "$RECMD_DLL" && \
    printf '#!/bin/sh\ndotnet %s "$@"\n' "$MFTE_DLL"  > /usr/local/bin/MFTECmd && \
    printf '#!/bin/sh\ndotnet %s "$@"\n' "$EVTX_DLL"  > /usr/local/bin/EvtxECmd && \
    printf '#!/bin/sh\ndotnet %s "$@"\n' "$RECMD_DLL" > /usr/local/bin/RECmd && \
    chmod +x /usr/local/bin/MFTECmd /usr/local/bin/EvtxECmd /usr/local/bin/RECmd

# ── 7. RegRipper ──────────────────────────────────────────────────────────
RUN git clone --depth 1 https://github.com/keydet89/RegRipper3.0.git /opt/regripper && \
    ln -sf /opt/regripper/rip.pl /usr/local/bin/rip.pl && \
    chmod +x /usr/local/bin/rip.pl

# ── 8. Reagent MCP server ────────────────────────────────────────────────
WORKDIR /app

# requirements-dev.txt adds pytest so the test suite can also run in the
# container (tests/ is copied below).
COPY requirements.txt requirements-dev.txt ./
RUN pip3 install --no-cache-dir -r requirements-dev.txt

COPY mcp_server/ ./mcp_server/
COPY agents/ ./agents/
COPY core/ ./core/
COPY tests/ ./tests/

# Evidence mount point (read-only at runtime) and output dirs
RUN mkdir -p /evidence /cases /tmp/sift-output

# ── 9. Health check script ────────────────────────────────────────────────
# Strip CRLF in case the script was checked out on Windows with
# autocrlf=true — Linux exec of a CRLF shebang line fails with
# "no such file or directory" because it tries to run /bin/bash\r.
COPY healthcheck.sh /app/healthcheck.sh
RUN sed -i 's/\r$//' /app/healthcheck.sh && \
    chmod +x /app/healthcheck.sh
HEALTHCHECK --interval=60s --timeout=10s CMD ["/app/healthcheck.sh"]

# ── 10. Cleanup ───────────────────────────────────────────────────────────
RUN apt-get clean && \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* /root/.cache/pip

# ── Environment ──────────────────────────────────────────────────────────
ENV AUDIT_LOG_DIR=/app/logs
ENV VOL_PATH=/usr/local/bin/vol

# MCP server uses stdio transport
CMD ["python3", "mcp_server/server.py"]
