# Investigation Coordinator V2 — Implementation Plan

> **For agentic workers:** REQUIRED: Use superpowers:subagent-driven-development (if subagents available) or superpowers:executing-plans to implement this plan. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the LLM-driven investigator actually work end-to-end against real evidence in Docker, producing investigation quality comparable to our manual analysis.

**Architecture:** The investigator runs on the host (needs Anthropic API key), and forensic tools execute inside the Docker container via `docker exec`. A new `search_evidence_strings` tool enables the deep string-based artifact hunting that found 80% of our critical evidence (C2 domains, plaintext credentials, PowerShell transcripts, event logs). Findings are collected in a structured store and rendered into a comprehensive report.

**Tech Stack:** Python 3.14, Anthropic SDK (tool_runner), Docker, Volatility 3, YARA, existing guardrails

---

## Gap Analysis (What Our Manual Investigation Found vs. What The Agent Would Miss)

| Finding | Manual Found It Via | Agent Has Tool? | Gap |
|---------|--------------------|----|-----|
| C2 domain squirreldirectory.com | `strings \| grep` | **NO** — extract_strings returns ALL strings (100K+ lines), no filtering | Need `search_evidence_strings` |
| Plaintext password sq1@dm1n! | `strings \| grep` | **NO** | Same |
| PowerShell encoded commands | `strings \| grep` + base64 decode | **NO** | Need `search_evidence_strings` + `decode_base64` |
| WMI lateral movement commands | `strings \| grep` | **NO** | Same |
| Windows event logs from memory | `strings \| grep` (unicode) | **NO** | Same |
| PowerView/PowerSploit in memory | `strings \| grep` | **NO** | Same |
| YARA detections (9/9 rules) | `yara_scan` MCP tool | Partially — SDK tools.py has it but rules path needs to be in container | Minor fix |
| Process tree (psscan) | `volatility_run windows.psscan` | YES ✓ | Works |
| Network connections | `volatility_run windows.netscan` | YES ✓ | Works |
| Kernel modules (Mnemosyne.sys) | `volatility_run windows.modscan` | YES ✓ | Works, but playbook doesn't include it |
| Docker execution | `docker exec` | **NO** — tools.py calls safe_exec locally | Need Docker routing |

**Critical missing capability:** String searching. This single tool gap means the agent would miss the C2 domain, credentials, lateral movement commands, PowerShell transcripts, event logs, and PowerView. That's ~80% of the high-value findings.

---

## File Structure

| File | Action | Responsibility |
|------|--------|---------------|
| `agents/tools.py` | **Modify** | Add `search_evidence_strings`, `decode_base64` tools; add Docker exec routing |
| `agents/prompts.py` | **Modify** | Upgrade with investigation patterns from our manual analysis |
| `agents/investigator.py` | **Modify** | Add finding collection, report generation, Docker container config |
| `agents/findings_store.py` | **Create** | Thread-safe finding collection store for tool_runner loop |
| `core/report_v2.py` | **Create** | Generate comprehensive reports matching our manual report quality |
| `tests/test_tools_docker.py` | **Create** | Integration tests that run tools against real evidence in Docker |
| `tests/test_investigator_e2e.py` | **Create** | End-to-end test: run investigator, verify key findings present |

---

### Task 1: Docker Exec Routing for Tools

The investigator runs on the host but tools must execute inside Docker. Add a Docker execution mode to `_exec_tool`.

**Files:**
- Modify: `agents/tools.py:21-67`

- [ ] **Step 1: Write failing test**

```python
# tests/test_tools_docker.py
import os
import pytest

# Skip if Docker not running
pytestmark = pytest.mark.skipif(
    os.system("docker ps -q -f name=find-evil-sift") != 0,
    reason="Docker container find-evil-sift not running"
)

def test_docker_exec_hash():
    """Tool should execute inside Docker container and return a hash."""
    from agents.tools import hash_evidence
    result = hash_evidence("/evidence/base-file-memory.img", "sha256")
    assert "4c192e5dc751350777be5ca3dec8bd264baaba73e08e98d759825983b5ce22fd" in result

def test_docker_exec_vol_psscan():
    """Volatility psscan should find processes in Docker."""
    from agents.tools import volatility_run
    result = volatility_run("/evidence/base-file-memory.img", "windows.psscan")
    assert "powershell.exe" in result
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_tools_docker.py -v`
Expected: FAIL — tools try to run locally, binary not found

- [ ] **Step 3: Add Docker exec mode to tools.py**

Replace the `_exec_tool` function to route through `docker exec` when `SIFT_DOCKER_CONTAINER` env var is set. Keep `safe_exec` for argument validation and audit logging, but build the command as `docker exec <container> <binary> <args>`.

Key changes to `agents/tools.py`:
```python
# At top of file
DOCKER_CONTAINER = os.environ.get("SIFT_DOCKER_CONTAINER", "find-evil-sift")
USE_DOCKER = os.environ.get("SIFT_USE_DOCKER", "true").lower() == "true"

def _exec_tool(tool_key, binary, args, evidence_files=None, timeout=300):
    """Execute a forensic tool and return enriched output."""
    if USE_DOCKER:
        # Route through docker exec — tools run inside the container
        import subprocess
        cmd = ["docker", "exec", DOCKER_CONTAINER, binary] + args
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, text=True)
        stdout, stderr, rc = proc.stdout, proc.stderr, proc.returncode
    else:
        result = _run_sync(safe_exec(binary, args, ...))
        stdout = result.get("stdout", "")
        stderr = result.get("stderr", "")
        rc = result.get("return_code", -1)

    if rc != 0 and not stdout.strip():
        raise ToolError(f"Tool returned error (rc={rc}).\nstderr: {stderr[:2000]}")

    # Still audit-log through guardrails
    from mcp_server.guardrails import get_audit_logger
    get_audit_logger().log_tool_call(
        command=binary, args=args, return_code=rc,
        duration_ms=0, stdout_preview=stdout[:2000],
        stderr_preview=stderr[:2000], evidence_hashes={},
    )

    return enrich_tool_response(tool_key, stdout, rc)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m pytest tests/test_tools_docker.py -v`
Expected: PASS — tools execute inside Docker

- [ ] **Step 5: Commit**

```bash
git add agents/tools.py tests/test_tools_docker.py
git commit -m "feat: add Docker exec routing for forensic tools"
```

---

### Task 2: Add search_evidence_strings Tool

This is the single most impactful addition. It enables the agent to search for C2 indicators, credentials, encoded commands, and event logs inside evidence files.

**Files:**
- Modify: `agents/tools.py` (add new tool)
- Modify: `agents/forensic_knowledge.py` (add knowledge for new tool)

- [ ] **Step 1: Write failing test**

```python
# Add to tests/test_tools_docker.py
def test_search_strings_finds_c2_domain():
    """search_evidence_strings should find squirreldirectory.com in memory."""
    from agents.tools import search_evidence_strings
    result = search_evidence_strings(
        "/evidence/base-file-memory.img",
        "squirreldirectory",
        encoding="both", max_results=10
    )
    assert "squirreldirectory" in result

def test_search_strings_finds_encoded_commands():
    """Should find PowerShell EncodedCommand patterns."""
    from agents.tools import search_evidence_strings
    result = search_evidence_strings(
        "/evidence/base-file-memory.img",
        "EncodedCommand",
        encoding="unicode", max_results=10
    )
    assert "EncodedCommand" in result
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_tools_docker.py::test_search_strings_finds_c2_domain -v`
Expected: FAIL — function doesn't exist

- [ ] **Step 3: Implement search_evidence_strings tool**

Add to `agents/tools.py`:
```python
@beta_tool
def search_evidence_strings(file_path: str, pattern: str,
                             encoding: str = "both",
                             max_results: int = 100) -> str:
    """Search for string patterns inside evidence files (memory dumps, disk images).

    This is your PRIMARY tool for finding IOCs (C2 domains, IP addresses,
    credentials, commands, event logs) embedded in evidence. Runs entirely
    inside the forensic container — no host AV interference.

    Use this to:
    - Find C2 domains and IP addresses
    - Extract PowerShell encoded commands
    - Find plaintext credentials in command history
    - Extract Windows event log fragments from memory
    - Find tool signatures (mimikatz, PowerView, Metasploit)

    Args:
        file_path: Path to evidence file (e.g., /evidence/memory.img)
        pattern: Fixed string to search for (case-insensitive)
        encoding: String encoding — ascii, unicode, or both.
            Use 'unicode' for Windows artifacts (PowerShell, event logs).
            Use 'both' for comprehensive searching.
        max_results: Maximum matching lines (default 100)
    """
    results = []

    if encoding in ("ascii", "both"):
        cmd = ["docker", "exec", DOCKER_CONTAINER, "bash", "-c",
               f"strings -a {file_path} | grep -iF -m {max_results} '{pattern}'"]
        # Note: we validate pattern is safe before passing
        _validate_search_pattern(pattern)
        ascii_out = _docker_exec_raw(
            f"strings -a {file_path} | grep -iF -m {max_results} '{pattern}'",
            timeout=300
        )
        if ascii_out:
            results.extend(ascii_out.strip().split("\n"))

    if encoding in ("unicode", "both"):
        unicode_out = _docker_exec_raw(
            f"strings -a -el {file_path} | grep -iF -m {max_results} '{pattern}'",
            timeout=300
        )
        if unicode_out:
            results.extend(unicode_out.strip().split("\n"))

    # Deduplicate preserving order
    seen = set()
    unique = []
    for line in results:
        if line not in seen:
            seen.add(line)
            unique.append(line)

    output = f"Found {len(unique)} matches for '{pattern}':\n\n"
    output += "\n".join(unique[:max_results])

    return enrich_tool_response("search_evidence_strings", output, 0)
```

Also add `_validate_search_pattern` and `_docker_exec_raw` helpers:
```python
def _validate_search_pattern(pattern: str):
    """Validate search pattern doesn't contain shell injection."""
    for dangerous in ["$(", "${", "`", "&&", "||", ";", ">", "<", "\n"]:
        if dangerous in pattern:
            raise ToolError(f"Pattern contains blocked character: {dangerous}")
    if len(pattern) > 500:
        raise ToolError("Pattern too long (max 500 chars)")

def _docker_exec_raw(shell_cmd: str, timeout: int = 300) -> str:
    """Execute a shell command inside the Docker container."""
    import subprocess
    cmd = ["docker", "exec", DOCKER_CONTAINER, "bash", "-c", shell_cmd]
    proc = subprocess.run(cmd, capture_output=True, timeout=timeout, text=True)
    return proc.stdout
```

- [ ] **Step 4: Add forensic knowledge for the new tool**

Add to `agents/forensic_knowledge.py`:
```python
"search_evidence_strings": {
    "caveats": [
        "String matches show presence, not execution — a string in memory doesn't prove it was run",
        "Partial strings may be fragmented across memory pages",
        "Unicode strings (encoding='unicode') find Windows-native artifacts like PowerShell, event logs",
    ],
    "what_to_look_for": [
        "C2 domains and IP addresses (correlate with netscan results)",
        "PowerShell encoded commands (base64 starting with SQBF, JABF, etc.)",
        "Plaintext credentials in WMI/PsExec/runas commands",
        "Tool signatures: mimikatz, PowerView, Invoke-*, Cobalt Strike",
        "Windows event log XML fragments (EventID, TimeCreated, SubjectUserName)",
        "PROXY or proxy configuration strings pointing to C2",
    ],
    "suggested_next_steps": [
        "Decode any base64-encoded PowerShell commands found",
        "Cross-reference C2 IPs with netscan connections",
        "Search for additional IOCs discovered in initial results",
        "Run YARA scan to confirm malware family identification",
    ],
},
```

- [ ] **Step 5: Run tests**

Run: `python -m pytest tests/test_tools_docker.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add agents/tools.py agents/forensic_knowledge.py tests/test_tools_docker.py
git commit -m "feat: add search_evidence_strings tool for deep artifact hunting"
```

---

### Task 3: Add decode_base64 Tool

Enables the agent to decode PowerShell -EncodedCommand payloads — the smoking gun in our investigation.

**Files:**
- Modify: `agents/tools.py`

- [ ] **Step 1: Write failing test**

```python
# Add to tests/test_tools_docker.py
def test_decode_base64_powershell():
    """Should decode PowerShell UTF-16LE base64 payloads."""
    from agents.tools import decode_base64
    encoded = "SQBFAFgAIAAoACgAbgBlAHcALQBvAGIAagBlAGMAdAAgAG4AZQB0AC4AdwBlAGIAYwBsAGkAZQBuAHQAKQAuAGQAbwB3AG4AbABvAGEAZABzAHQAcgBpAG4AZwAoACcAaAB0AHQAcAA6AC8ALwBzAHEAdQBpAHIAcgBlAGwAZABpAHIAZQBjAHQAbwByAHkALgBjAG8AbQAvAGEAJwApACkA"
    result = decode_base64(encoded, "utf-16-le")
    assert "squirreldirectory.com" in result
```

- [ ] **Step 2: Implement**

```python
@beta_tool
def decode_base64(encoded_string: str, encoding: str = "utf-16-le") -> str:
    """Decode a base64-encoded string.

    Essential for decoding PowerShell -EncodedCommand payloads, which use
    UTF-16LE encoding. Also handles standard UTF-8 and ASCII.

    Args:
        encoded_string: The base64-encoded string to decode
        encoding: Text encoding of the decoded bytes.
            - utf-16-le: PowerShell EncodedCommand (most common)
            - utf-8: Standard text
            - ascii: Plain ASCII
    """
    import base64
    try:
        decoded_bytes = base64.b64decode(encoded_string)
        decoded_text = decoded_bytes.decode(encoding, errors="replace")
        return f"Decoded ({encoding}):\n{decoded_text}"
    except Exception as e:
        raise ToolError(f"Decode failed: {e}")
```

- [ ] **Step 3: Add to ALL_TOOLS list, run tests, commit**

```bash
git add agents/tools.py tests/test_tools_docker.py
git commit -m "feat: add decode_base64 tool for PowerShell payload analysis"
```

---

### Task 4: Finding Collection Store

The current `record_finding` tool returns a string but doesn't persist findings. Create a thread-safe store that collects findings during the tool_runner loop.

**Files:**
- Create: `agents/findings_store.py`
- Modify: `agents/tools.py` (wire record_finding to store)
- Modify: `agents/investigator.py` (read findings after investigation)

- [ ] **Step 1: Write failing test**

```python
# tests/test_findings_store.py
from agents.findings_store import FindingsStore

def test_store_add_and_retrieve():
    store = FindingsStore()
    store.add("Test finding", "Description", "CONFIRMED",
              "Observation", "Interpretation", "volatility_run")
    assert len(store.findings) == 1
    assert store.findings[0]["title"] == "Test finding"

def test_store_to_report():
    store = FindingsStore()
    store.add("C2 Domain", "squirreldirectory.com found", "CONFIRMED",
              "String found in memory", "Active C2 channel", "search_evidence_strings")
    report = store.to_report_dict()
    assert len(report["findings"]) == 1
    assert report["findings"][0]["confidence"] == "CONFIRMED"
```

- [ ] **Step 2: Implement**

```python
# agents/findings_store.py
"""Thread-safe finding collection for the tool_runner investigation loop."""
from __future__ import annotations
import threading
from datetime import datetime, timezone

class FindingsStore:
    """Collects findings recorded during an investigation."""

    def __init__(self):
        self._findings: list[dict] = []
        self._lock = threading.Lock()

    def add(self, title, description, confidence, observation,
            interpretation, tools_used, supporting_evidence=""):
        with self._lock:
            self._findings.append({
                "title": title,
                "description": description,
                "confidence": confidence,
                "observation": observation,
                "interpretation": interpretation,
                "tools_used": tools_used,
                "supporting_evidence": supporting_evidence,
                "recorded_at": datetime.now(timezone.utc).isoformat(),
            })

    @property
    def findings(self):
        return list(self._findings)

    def to_report_dict(self):
        return {
            "findings": self._findings,
            "total": len(self._findings),
            "by_confidence": {
                "CONFIRMED": [f for f in self._findings if f["confidence"] == "CONFIRMED"],
                "INFERRED": [f for f in self._findings if f["confidence"] == "INFERRED"],
                "UNCERTAIN": [f for f in self._findings if f["confidence"] == "UNCERTAIN"],
            },
        }
```

- [ ] **Step 3: Wire into tools.py and investigator.py**

In `tools.py`, make `record_finding` write to a global `FindingsStore` instance.
In `investigator.py`, read the store after `runner.until_done()` and include in output.

- [ ] **Step 4: Run tests, commit**

```bash
git add agents/findings_store.py agents/tools.py agents/investigator.py tests/test_findings_store.py
git commit -m "feat: add finding collection store for structured evidence tracking"
```

---

### Task 5: Upgrade System Prompt

Incorporate the investigation patterns we discovered manually. This is what makes the agent "reason like a senior analyst."

**Files:**
- Modify: `agents/prompts.py`

- [ ] **Step 1: Add string-search investigation patterns**

Add after the existing "Investigation Flow for Memory Dumps" section:

```python
## Deep Analysis Patterns (Advanced)

### String-Based Artifact Hunting
After initial triage with Volatility, use search_evidence_strings to hunt for:
1. **C2 indicators**: Search for suspicious domains, external IPs found in netscan
2. **PowerShell artifacts**: Search for "EncodedCommand", "Invoke-", "downloadstring",
   "-exec bypass", "-nop". Decode any base64 payloads found.
3. **Credential exposure**: Search for "/password:", "/user:", "net user", "runas"
4. **Lateral movement**: Search for "wmic /node:", "Enter-PSSession",
   "Invoke-Command", "psexec", "process call create"
5. **Event logs in memory**: Search for "EventID" (unicode encoding) to find
   Windows Security event log fragments preserved in memory
6. **Tool signatures**: Search for "mimikatz", "PowerView", "Invoke-UserHunter",
   "beacon", "meterpreter"

### Process Chain Analysis
When you find a suspicious process via psscan:
1. Note the PPID → look up the parent process
2. If parent is WmiPrvSE.exe → WMI lateral movement (T1047)
3. If parent is wsmprovhost.exe → WinRM execution (T1021.006)
4. If process is 32-bit (WoW64) on 64-bit OS → possible Meterpreter
5. If process spawns many short-lived rundll32.exe → C2 post-exploitation modules

### Self-Correction Patterns
- If pslist/cmdline/dlllist return empty but psscan works → EPROCESS list issue.
  Use pool-scanning plugins (psscan, netscan, modscan) instead of list-walking ones.
- If extract_strings returns too much data → use search_evidence_strings with
  specific patterns instead
- If a tool times out on large evidence → narrow scope with pid filter or pattern
```

- [ ] **Step 2: Commit**

```bash
git add agents/prompts.py
git commit -m "feat: upgrade system prompt with deep investigation patterns"
```

---

### Task 6: Comprehensive Report Generator

Generate reports matching the quality of our manual investigation report.

**Files:**
- Create: `core/report_v2.py`

- [ ] **Step 1: Write test**

```python
# tests/test_report_v2.py
from core.report_v2 import generate_report

def test_report_has_required_sections():
    findings = [
        {"title": "C2 Domain", "confidence": "CONFIRMED",
         "observation": "squirreldirectory.com in memory", "interpretation": "Active C2",
         "tools_used": "search_evidence_strings"},
    ]
    report = generate_report("CASE-001", "/evidence/memory.img", findings, [])
    assert "## Executive Summary" in report or "Executive Summary" in report
    assert "CASE-001" in report
    assert "squirreldirectory.com" in report
```

- [ ] **Step 2: Implement report generator**

`core/report_v2.py` should produce markdown with:
- Executive summary
- System profile (from volatility_info results)
- Findings grouped by confidence
- IOC table
- MITRE ATT&CK mapping (auto-detect from finding descriptions)
- Tool execution audit trail
- Timeline (sorted by timestamp from findings)

- [ ] **Step 3: Wire into investigator.py, commit**

```bash
git add core/report_v2.py agents/investigator.py tests/test_report_v2.py
git commit -m "feat: add comprehensive report generator with MITRE ATT&CK mapping"
```

---

### Task 7: End-to-End Integration Test

The ultimate test: run the investigator against real evidence and verify it finds the key artifacts.

**Files:**
- Create: `tests/test_e2e_investigation.py`

- [ ] **Step 1: Write the test**

```python
# tests/test_e2e_investigation.py
"""End-to-end test: run full investigation against SRL-2018 memory dump.

Verifies the agent finds the ground-truth findings from our manual analysis.
Requires: Docker container running, ANTHROPIC_API_KEY set.
"""
import os
import pytest

pytestmark = [
    pytest.mark.skipif(not os.environ.get("ANTHROPIC_API_KEY"), reason="No API key"),
    pytest.mark.skipif(
        os.system("docker ps -q -f name=find-evil-sift") != 0,
        reason="Docker not running"
    ),
    pytest.mark.slow,
]

def test_full_investigation_finds_key_artifacts():
    from agents.investigator import Investigator

    investigator = Investigator()
    result = investigator.run("/evidence/base-file-memory.img", case_id="E2E-TEST")

    summary = result["summary"].lower()

    # Must find C2 domain
    assert "squirreldirectory" in summary, "Agent missed C2 domain"

    # Must find Meterpreter/PowerShell attack chain
    assert "powershell" in summary, "Agent missed PowerShell stager"

    # Must find network C2
    assert "172.16.4.10" in summary or "8080" in summary, "Agent missed C2 IP"

    # Must identify compromised account
    assert "spsql" in summary, "Agent missed compromised account"

    # Must find lateral movement
    assert "lateral" in summary or "wmi" in summary, "Agent missed lateral movement"
```

- [ ] **Step 2: Run (long test, ~5-10 min)**

Run: `python -m pytest tests/test_e2e_investigation.py -v -s --timeout=600`

- [ ] **Step 3: Iterate on prompt/tools if assertions fail**

If the agent misses key findings, adjust prompts or add tool guidance. This is the self-correction loop for our agent development itself.

- [ ] **Step 4: Commit**

```bash
git add tests/test_e2e_investigation.py
git commit -m "test: add end-to-end investigation test against SRL-2018 evidence"
```

---

### Task 8: CLI Polish & Demo Readiness

Make the one-command demo work: `python -m agents.investigator /evidence/memory.img`

**Files:**
- Modify: `agents/investigator.py` (output formatting, report saving)

- [ ] **Step 1: Add report auto-save and rich terminal output**

After investigation completes:
1. Save markdown report to `cases/<case_id>/report.md`
2. Save findings JSON to `cases/<case_id>/findings.json`
3. Save audit log to `cases/<case_id>/audit.jsonl`
4. Print colored summary to terminal using `rich`

- [ ] **Step 2: Test the full CLI flow**

Run: `python -m agents.investigator /evidence/base-file-memory.img --case DEMO-001 --stream`

Verify:
- Terminal shows progress (tool calls, findings as they're recorded)
- `cases/DEMO-001/report.md` is saved
- `cases/DEMO-001/findings.json` is saved
- Report quality matches our manual report

- [ ] **Step 3: Commit**

```bash
git add agents/investigator.py
git commit -m "feat: add report auto-save and rich CLI output"
```

---

## Execution Order

Tasks 1-3 are the critical path (Docker routing + new tools). Task 4-5 improve quality. Task 6 improves output. Task 7 validates everything. Task 8 polishes for demo.

```
Task 1 (Docker routing) → Task 2 (search_strings) → Task 3 (decode_base64)
                                                          ↓
Task 4 (findings store) ← ← ← ← ← ← ← ← ← ← ← ← ← ←
         ↓
Task 5 (prompts) → Task 6 (report) → Task 7 (E2E test) → Task 8 (CLI polish)
```

Tasks 1-3 can be parallelized. Tasks 4-6 can be parallelized after Task 1 is done.
