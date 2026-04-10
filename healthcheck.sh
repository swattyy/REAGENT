#!/bin/bash
# Reagent — Container Health Check
# Verifies all forensic tools are available. Used by:
#   - Docker HEALTHCHECK instruction
#   - setup.sh verification step
# Exit 0 = all critical tools pass, 1 = something missing

PASS=0
FAIL=0
WARN=0

check() {
    local name="$1" cmd="$2" required="${3:-yes}"
    if eval "$cmd" > /dev/null 2>&1; then
        printf '  \033[1;32m✓\033[0m  %s\n' "$name"
        ((PASS++))
    elif [[ "$required" == "yes" ]]; then
        printf '  \033[1;31m✗\033[0m  %s\n' "$name"
        ((FAIL++))
    else
        printf '  \033[1;33m○\033[0m  %s (optional)\n' "$name"
        ((WARN++))
    fi
}

echo
echo "  Core Forensic Tools"
echo "  ───────────────────"
check "Sleuth Kit (fls)"       "fls -V"
check "Volatility 3"          "vol -h"
check "YARA"                   "yara --version"
check "tshark"                 "tshark --version"
check "Zeek"                   "zeek --version"
check "strings"                "strings --version"
check "Python 3"               "python3 --version"

echo
echo "  SIFT Tools"
echo "  ──────────"
check "Plaso (log2timeline)"   "log2timeline.py --version"
check "Plaso (psort)"          "psort.py --version"
check "bulk_extractor"         "which bulk_extractor"
check "RegRipper"              "test -f /usr/local/bin/rip.pl"
check "ExifTool"               "exiftool -ver"
check "foremost"               "foremost -V"
check "ssdeep"                 "ssdeep -V"
check "hashdeep"               "hashdeep -V"
check "ewfinfo"                "ewfinfo -V"                   "no"

echo
echo "  Python Forensic Tools"
echo "  ─────────────────────"
check "analyzeMFT"             "test -f /opt/forensic-tools/bin/analyzemft"
check "python-evtx"            "/opt/forensic-tools/bin/python -c 'import Evtx'"
check "indxparse"              "test -f /opt/forensic-tools/bin/INDXParse.py"

echo
echo "  Zimmerman Tools (.NET)"
echo "  ──────────────────────"
check "MFTECmd"                "MFTECmd --help"              "no"
check "EvtxECmd"               "EvtxECmd --help"             "no"
check "RECmd"                  "RECmd --help"                "no"

echo
echo "  MCP Server"
echo "  ──────────"
check "MCP module"             "python3 -c 'import mcp_server.server; print(\"ok\")'"

echo
echo "  ────────────────────────────────────"
printf "  %d passed" "$PASS"
[[ $FAIL -gt 0 ]] && printf ", \033[1;31m%d failed\033[0m" "$FAIL"
[[ $WARN -gt 0 ]] && printf ", %d warnings" "$WARN"
echo
echo

[[ $FAIL -eq 0 ]]
