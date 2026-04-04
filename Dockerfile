# FIND EVIL! — SIFT Forensics Container
# All forensic tools pre-installed, ready to use via MCP server.
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONDONTWRITEBYTECODE=1
ENV PATH="/root/.local/bin:${PATH}"

# System packages + forensic tools
RUN apt-get update -qq && \
    apt-get install -y -qq --no-install-recommends \
        sleuthkit \
        yara \
        ewf-tools \
        binutils \
        python3 \
        python3-pip \
        python3-venv \
        tshark \
        libewf-dev \
        curl \
        git \
    && rm -rf /var/lib/apt/lists/*

# Python forensic tools
RUN pip3 install --no-cache-dir \
        volatility3 \
        yara-python \
        mcp \
        fastmcp \
        pydantic \
        structlog \
        rich \
        python-magic

# Project files
WORKDIR /app
COPY mcp_server/ ./mcp_server/
COPY agents/ ./agents/
COPY core/ ./core/
COPY requirements.txt ./

# Evidence mount point (read-only at runtime)
RUN mkdir -p /evidence /cases /tmp/sift-output

# Inside Docker, tools run natively — no WSL bridge needed
ENV SIFT_WSL_EXEC=false
ENV AUDIT_LOG_DIR=/app/logs

# MCP server uses stdio transport — Claude Code talks to it directly
CMD ["python3", "mcp_server/server.py"]
