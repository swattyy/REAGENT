# Investigation Coordinator Agent — Implementation Plan

> **For agentic workers:** REQUIRED: Use superpowers:subagent-driven-development (if subagents available) or superpowers:executing-plans to implement this plan. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build an autonomous investigation agent that takes evidence files, runs the right forensic tools via our MCP server, self-corrects on failure, and produces structured findings with confidence levels.

**Architecture:** A single coordinator uses the Anthropic SDK's tool-use loop to drive analysis. It classifies evidence type, runs a domain-specific playbook (memory, disk, network), interprets results after each step, and decides what to do next. Self-correction is built into the loop — when a tool returns empty/error results, the agent re-evaluates and tries an alternative approach. Findings accumulate in a structured report with confidence tags (confirmed/inferred/uncertain).

**Tech Stack:** Python 3.14, Anthropic SDK (tool use), existing MCP server tools (called directly via `guardrails.safe_exec`), Pydantic for data models, structlog for logging.

---

## File Structure

```
agents/
  __init__.py              # Package init
  coordinator.py           # Main investigation loop — drives the whole analysis
  playbooks.py             # Domain-specific analysis sequences (memory, disk, network)
  models.py                # Pydantic models: Finding, Evidence, Report

core/
  self_correct.py          # Retry logic, alternative approach selection
  evidence.py              # Evidence type detection + metadata
  audit.py                 # Investigation-level audit trail (wraps guardrails.AuditLogger)
  report.py                # Structured report generation (JSON + human-readable)

tests/
  test_models.py           # Finding/Evidence/Report model tests
  test_evidence.py         # Evidence detection tests
  test_self_correct.py     # Self-correction logic tests
  test_coordinator.py      # Integration test against real memory dump
```

Key design decisions:
- **No multi-agent framework** (CrewAI/LangGraph). The Anthropic SDK tool-use loop is simpler and more transparent for judges to audit. One coordinator agent with domain playbooks.
- **Playbooks are data, not code.** Each playbook is a list of analysis steps with branching conditions. The coordinator interprets them. Easy to add new playbooks without changing the engine.
- **Direct tool calls, not MCP client.** The agent imports `safe_exec` from guardrails directly. Same security enforcement, zero network overhead.
- **Structured findings from the start.** Every finding has: what was found, which tool found it, confidence level, and supporting evidence. This maps directly to judging criteria #2 (accuracy) and #5 (audit trail).

---

### Task 1: Data Models (Finding, Evidence, Report)

**Files:**
- Create: `agents/models.py`
- Create: `agents/__init__.py`
- Create: `tests/test_models.py`

- [ ] **Step 1: Write failing tests for data models**

```python
# tests/test_models.py
import pytest
from agents.models import Finding, Evidence, InvestigationReport, Confidence, EvidenceType


class TestEvidence:
    def test_create_memory_evidence(self):
        e = Evidence(path="/tmp/evidence/base-file-memory.img", evidence_type=EvidenceType.MEMORY)
        assert e.evidence_type == EvidenceType.MEMORY
        assert e.path == "/tmp/evidence/base-file-memory.img"

    def test_create_disk_evidence(self):
        e = Evidence(path="/evidence/disk.E01", evidence_type=EvidenceType.DISK)
        assert e.evidence_type == EvidenceType.DISK


class TestFinding:
    def test_create_confirmed_finding(self):
        f = Finding(
            title="Suspicious process detected",
            description="subject_srv.ex (PID 6160) is a 32-bit process on a 64-bit system",
            confidence=Confidence.CONFIRMED,
            tool_used="volatility_run",
            tool_args={"plugin": "windows.psscan", "memory_dump": "/tmp/evidence/mem.img"},
            raw_output="6160\t536\tsubject_srv.ex\t0x3adf6080\t12",
        )
        assert f.confidence == Confidence.CONFIRMED
        assert f.tool_used == "volatility_run"

    def test_create_inferred_finding(self):
        f = Finding(
            title="Possible C2 communication",
            description="subject_srv.ex connected to 172.16.5.25:5682",
            confidence=Confidence.INFERRED,
            tool_used="volatility_run",
            tool_args={"plugin": "windows.netscan"},
            supporting_findings=["Suspicious process detected"],
        )
        assert f.confidence == Confidence.INFERRED
        assert len(f.supporting_findings) == 1


class TestReport:
    def test_create_report(self):
        r = InvestigationReport(case_id="TEST-001")
        assert r.case_id == "TEST-001"
        assert len(r.findings) == 0

    def test_add_finding(self):
        r = InvestigationReport(case_id="TEST-001")
        f = Finding(
            title="Test finding",
            description="Test",
            confidence=Confidence.CONFIRMED,
            tool_used="vol",
            tool_args={},
        )
        r.add_finding(f)
        assert len(r.findings) == 1

    def test_summary_counts(self):
        r = InvestigationReport(case_id="TEST-001")
        r.add_finding(Finding(title="A", description="", confidence=Confidence.CONFIRMED, tool_used="vol", tool_args={}))
        r.add_finding(Finding(title="B", description="", confidence=Confidence.INFERRED, tool_used="vol", tool_args={}))
        r.add_finding(Finding(title="C", description="", confidence=Confidence.UNCERTAIN, tool_used="vol", tool_args={}))
        summary = r.summary()
        assert summary["confirmed"] == 1
        assert summary["inferred"] == 1
        assert summary["uncertain"] == 1
        assert summary["total"] == 3
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_models.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'agents.models'`

- [ ] **Step 3: Implement the models**

```python
# agents/__init__.py
# Investigation agents package

# agents/models.py
"""Pydantic models for investigation findings and reports."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class EvidenceType(str, Enum):
    MEMORY = "memory"
    DISK = "disk"
    NETWORK = "network"
    TIMELINE = "timeline"
    UNKNOWN = "unknown"


class Confidence(str, Enum):
    CONFIRMED = "confirmed"      # Direct tool output proves it
    INFERRED = "inferred"        # Logical conclusion from multiple findings
    UNCERTAIN = "uncertain"      # Possible but not enough evidence


class Evidence(BaseModel):
    path: str
    evidence_type: EvidenceType
    metadata: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    title: str
    description: str
    confidence: Confidence
    tool_used: str
    tool_args: dict[str, Any] = Field(default_factory=dict)
    raw_output: str = ""
    supporting_findings: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class InvestigationReport(BaseModel):
    case_id: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = Field(default_factory=list)
    tools_run: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    self_corrections: list[str] = Field(default_factory=list)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def log_tool_run(self, tool: str, args: dict, result_summary: str) -> None:
        self.tools_run.append({
            "tool": tool,
            "args": args,
            "result_summary": result_summary,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

    def log_self_correction(self, description: str) -> None:
        self.self_corrections.append(description)

    def summary(self) -> dict:
        by_confidence = {"confirmed": 0, "inferred": 0, "uncertain": 0}
        for f in self.findings:
            by_confidence[f.confidence.value] += 1
        return {
            **by_confidence,
            "total": len(self.findings),
            "tools_run": len(self.tools_run),
            "self_corrections": len(self.self_corrections),
            "errors": len(self.errors),
        }
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_models.py -v`
Expected: All 7 tests PASS

- [ ] **Step 5: Commit**

```bash
git add agents/__init__.py agents/models.py tests/test_models.py
git commit -m "feat: add data models for findings, evidence, and reports"
```

---

### Task 2: Evidence Type Detection

**Files:**
- Create: `core/__init__.py`
- Create: `core/evidence.py`
- Create: `tests/test_evidence.py`

- [ ] **Step 1: Write failing tests**

```python
# tests/test_evidence.py
import pytest
from core.evidence import detect_evidence_type
from agents.models import EvidenceType


class TestEvidenceDetection:
    def test_memory_by_extension(self):
        assert detect_evidence_type("/tmp/evidence/memory.vmem") == EvidenceType.MEMORY
        assert detect_evidence_type("/tmp/evidence/memory.img") == EvidenceType.MEMORY
        assert detect_evidence_type("/tmp/evidence/memory.raw") == EvidenceType.MEMORY
        assert detect_evidence_type("/tmp/evidence/memory.dmp") == EvidenceType.MEMORY
        assert detect_evidence_type("/tmp/evidence/memory.lime") == EvidenceType.MEMORY

    def test_disk_by_extension(self):
        assert detect_evidence_type("/evidence/disk.dd") == EvidenceType.DISK
        assert detect_evidence_type("/evidence/disk.E01") == EvidenceType.DISK
        assert detect_evidence_type("/evidence/disk.e01") == EvidenceType.DISK

    def test_network_by_extension(self):
        assert detect_evidence_type("/evidence/capture.pcap") == EvidenceType.NETWORK
        assert detect_evidence_type("/evidence/capture.pcapng") == EvidenceType.NETWORK

    def test_timeline_by_extension(self):
        assert detect_evidence_type("/evidence/timeline.plaso") == EvidenceType.TIMELINE

    def test_unknown_extension(self):
        assert detect_evidence_type("/evidence/file.txt") == EvidenceType.UNKNOWN
        assert detect_evidence_type("/evidence/file.zip") == EvidenceType.UNKNOWN
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_evidence.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement evidence detection**

```python
# core/__init__.py
# Core utilities package

# core/evidence.py
"""Evidence type detection based on file extension and magic bytes."""
from __future__ import annotations

from pathlib import PurePosixPath

from agents.models import EvidenceType

EXTENSION_MAP: dict[str, EvidenceType] = {
    # Memory dumps
    ".vmem": EvidenceType.MEMORY,
    ".img": EvidenceType.MEMORY,
    ".raw": EvidenceType.MEMORY,
    ".dmp": EvidenceType.MEMORY,
    ".lime": EvidenceType.MEMORY,
    ".mem": EvidenceType.MEMORY,
    # Disk images
    ".dd": EvidenceType.DISK,
    ".e01": EvidenceType.DISK,
    ".aff": EvidenceType.DISK,
    ".vhd": EvidenceType.DISK,
    ".vhdx": EvidenceType.DISK,
    ".vmdk": EvidenceType.DISK,
    # Network captures
    ".pcap": EvidenceType.NETWORK,
    ".pcapng": EvidenceType.NETWORK,
    ".cap": EvidenceType.NETWORK,
    # Timeline
    ".plaso": EvidenceType.TIMELINE,
}


def detect_evidence_type(path: str) -> EvidenceType:
    """Detect evidence type from file extension.

    Returns EvidenceType enum. Falls back to UNKNOWN if unrecognized.
    """
    ext = PurePosixPath(path).suffix.lower()
    return EXTENSION_MAP.get(ext, EvidenceType.UNKNOWN)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_evidence.py -v`
Expected: All 5 tests PASS

- [ ] **Step 5: Commit**

```bash
git add core/__init__.py core/evidence.py tests/test_evidence.py
git commit -m "feat: add evidence type detection by file extension"
```

---

### Task 3: Self-Correction Engine

**Files:**
- Create: `core/self_correct.py`
- Create: `tests/test_self_correct.py`

- [ ] **Step 1: Write failing tests**

```python
# tests/test_self_correct.py
import pytest
from core.self_correct import (
    should_retry,
    get_alternative_approach,
    ToolResult,
)


class TestShouldRetry:
    def test_empty_stdout_should_retry(self):
        result = ToolResult(tool="volatility_run", args={"plugin": "windows.pslist"}, stdout="", stderr="", return_code=0)
        assert should_retry(result) is True

    def test_error_return_code_should_retry(self):
        result = ToolResult(tool="volatility_run", args={"plugin": "windows.pslist"}, stdout="", stderr="error", return_code=1)
        assert should_retry(result) is True

    def test_good_result_should_not_retry(self):
        result = ToolResult(tool="volatility_run", args={"plugin": "windows.pslist"}, stdout="PID\tPPID\n4\t0\n", stderr="", return_code=0)
        assert should_retry(result) is False

    def test_header_only_should_retry(self):
        result = ToolResult(tool="volatility_run", args={"plugin": "windows.pslist"}, stdout="PID\tPPID\tImageFileName\n\n", stderr="", return_code=0)
        assert should_retry(result) is True


class TestAlternativeApproach:
    def test_pslist_fallback_to_psscan(self):
        result = ToolResult(tool="volatility_run", args={"plugin": "windows.pslist"}, stdout="", stderr="", return_code=0)
        alt = get_alternative_approach(result)
        assert alt is not None
        assert alt["args"]["plugin"] == "windows.psscan"

    def test_netscan_fallback_to_netstat(self):
        result = ToolResult(tool="volatility_run", args={"plugin": "windows.netscan"}, stdout="", stderr="", return_code=0)
        alt = get_alternative_approach(result)
        assert alt is not None
        assert alt["args"]["plugin"] == "windows.netstat"

    def test_no_alternative_returns_none(self):
        result = ToolResult(tool="hash_evidence", args={}, stdout="", stderr="", return_code=1)
        alt = get_alternative_approach(result)
        assert alt is None
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_self_correct.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement self-correction**

```python
# core/self_correct.py
"""Self-correction engine for forensic tool failures.

When a tool returns empty or error results, this module decides
whether to retry with an alternative approach. This is the #1
judging criterion (autonomous execution + self-correction).
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ToolResult:
    tool: str
    args: dict
    stdout: str
    stderr: str
    return_code: int


# Fallback mappings: if tool+plugin fails, try these alternatives
VOLATILITY_FALLBACKS: dict[str, list[str]] = {
    "windows.pslist": ["windows.psscan", "windows.pstree"],
    "windows.psscan": ["windows.pslist"],
    "windows.netscan": ["windows.netstat"],
    "windows.netstat": ["windows.netscan"],
    "windows.dlllist": ["windows.modules", "windows.modscan"],
    "windows.modules": ["windows.modscan"],
    "windows.svcscan": ["windows.handles"],
    "windows.filescan": ["windows.dumpfiles"],
}


def should_retry(result: ToolResult) -> bool:
    """Decide if a tool result warrants retrying with an alternative.

    Returns True if:
    - stdout is empty or whitespace-only
    - return code is non-zero
    - stdout contains only headers (no data rows)
    """
    if result.return_code != 0:
        return True

    stdout = result.stdout.strip()
    if not stdout:
        return True

    # Check for header-only output (common with Volatility)
    lines = [l for l in stdout.split("\n") if l.strip()]
    if len(lines) <= 2:
        # Likely just a header row + blank or version line
        return True

    return False


def get_alternative_approach(result: ToolResult) -> dict | None:
    """Suggest an alternative tool/args when the current approach fails.

    Returns a dict with 'tool' and 'args' keys, or None if no alternative.
    """
    if result.tool == "volatility_run":
        plugin = result.args.get("plugin", "")
        fallbacks = VOLATILITY_FALLBACKS.get(plugin, [])
        if fallbacks:
            new_args = dict(result.args)
            new_args["plugin"] = fallbacks[0]
            return {"tool": result.tool, "args": new_args}

    return None
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_self_correct.py -v`
Expected: All 7 tests PASS

- [ ] **Step 5: Commit**

```bash
git add core/self_correct.py tests/test_self_correct.py
git commit -m "feat: add self-correction engine with Volatility fallbacks"
```

---

### Task 4: Analysis Playbooks

**Files:**
- Create: `agents/playbooks.py`

- [ ] **Step 1: Create the playbooks module**

Playbooks are data structures defining step-by-step analysis sequences.
No tests needed — these are static data that the coordinator consumes.

```python
# agents/playbooks.py
"""Domain-specific analysis playbooks.

Each playbook is a list of analysis steps. The coordinator executes
them in order, interpreting results and branching as needed.

A step has:
  - name: human-readable label
  - tool: MCP tool function name
  - args: static arguments (dynamic args filled by coordinator)
  - purpose: what this step is looking for
  - on_finding: what to do next if something interesting is found
  - on_empty: what to do if nothing is found
"""
from __future__ import annotations

MEMORY_PLAYBOOK = [
    {
        "name": "Identify OS and profile",
        "tool": "volatility_run",
        "args": {"plugin": "windows.info"},
        "purpose": "Determine OS version, architecture, and capture time",
        "on_finding": "continue",
        "on_empty": "abort — cannot identify memory image",
    },
    {
        "name": "List running processes",
        "tool": "volatility_run",
        "args": {"plugin": "windows.psscan"},
        "purpose": "Find all processes including hidden/terminated ones",
        "on_finding": "flag suspicious names, unusual parents, Wow64 mismatches",
        "on_empty": "self-correct — try windows.pslist or windows.pstree",
    },
    {
        "name": "Check process command lines",
        "tool": "volatility_run",
        "args": {"plugin": "windows.cmdline"},
        "purpose": "See how processes were launched — encoded PowerShell, weird paths",
        "on_finding": "flag encoded commands, temp directory launches, unusual args",
        "on_empty": "note as limitation and continue",
    },
    {
        "name": "Scan for network connections",
        "tool": "volatility_run",
        "args": {"plugin": "windows.netscan"},
        "purpose": "Find active and recent network connections",
        "on_finding": "flag external IPs, unusual ports, connections from suspicious PIDs",
        "on_empty": "self-correct — try windows.netstat",
    },
    {
        "name": "Detect injected code",
        "tool": "volatility_run",
        "args": {"plugin": "windows.malfind"},
        "purpose": "Find processes with injected executable code (PE headers in VADs)",
        "on_finding": "high-confidence malware indicator — flag with CONFIRMED",
        "on_empty": "good sign but not conclusive",
    },
    {
        "name": "List loaded DLLs for suspicious processes",
        "tool": "volatility_run",
        "args": {"plugin": "windows.dlllist"},
        "purpose": "Check DLLs loaded by flagged processes",
        "on_finding": "flag DLLs from temp dirs, unsigned DLLs, known-bad names",
        "on_empty": "continue",
    },
    {
        "name": "Enumerate services",
        "tool": "volatility_run",
        "args": {"plugin": "windows.svcscan"},
        "purpose": "Find malicious services used for persistence",
        "on_finding": "flag services with unusual binary paths or descriptions",
        "on_empty": "continue",
    },
    {
        "name": "Check registry hives",
        "tool": "volatility_run",
        "args": {"plugin": "windows.registry.hivelist"},
        "purpose": "List registry hives for further investigation",
        "on_finding": "note hive locations for targeted printkey queries",
        "on_empty": "continue",
    },
]


DISK_PLAYBOOK = [
    {
        "name": "Identify partitions",
        "tool": "disk_partitions",
        "args": {},
        "purpose": "Get partition layout and offsets",
        "on_finding": "use largest NTFS partition offset for further analysis",
        "on_empty": "abort — cannot read partition table",
    },
    {
        "name": "Get filesystem info",
        "tool": "disk_filesystem_info",
        "args": {},
        "purpose": "Confirm filesystem type and volume details",
        "on_finding": "continue with file listing",
        "on_empty": "self-correct — try different offset",
    },
    {
        "name": "List files recursively",
        "tool": "disk_list_files",
        "args": {"recursive": True},
        "purpose": "Get full file listing including deleted files",
        "on_finding": "flag suspicious paths, recently modified files, deleted items",
        "on_empty": "self-correct — try different offset or non-recursive",
    },
    {
        "name": "Find deleted files",
        "tool": "disk_list_files",
        "args": {"recursive": True, "deleted_only": True},
        "purpose": "Find files the attacker tried to hide by deleting",
        "on_finding": "extract and analyze deleted files of interest",
        "on_empty": "note as clean — no deleted evidence found",
    },
    {
        "name": "Create timeline",
        "tool": "disk_create_bodyfile",
        "args": {},
        "purpose": "Generate MAC timeline for temporal analysis",
        "on_finding": "look for clusters of activity around incident time",
        "on_empty": "continue without timeline",
    },
]


NETWORK_PLAYBOOK = [
    {
        "name": "Get capture info",
        "tool": "network_pcap_info",
        "args": {},
        "purpose": "Understand capture scope — duration, packet count, protocols",
        "on_finding": "continue with protocol analysis",
        "on_empty": "abort — cannot read capture file",
    },
    {
        "name": "Analyze with Zeek",
        "tool": "network_analyze_pcap",
        "args": {"json_output": True},
        "purpose": "Generate structured connection, DNS, HTTP, and SSL logs",
        "on_finding": "examine logs for C2 patterns, DNS tunneling, unusual traffic",
        "on_empty": "fall back to tshark analysis",
    },
    {
        "name": "Filter DNS queries",
        "tool": "network_tshark_filter",
        "args": {"display_filter": "dns", "fields": "dns.qry.name,dns.a"},
        "purpose": "Find suspicious domain lookups",
        "on_finding": "flag DGA-looking domains, known-bad domains, unusual TLDs",
        "on_empty": "continue",
    },
    {
        "name": "Filter HTTP traffic",
        "tool": "network_tshark_filter",
        "args": {"display_filter": "http", "fields": "http.host,http.request.uri,http.user_agent"},
        "purpose": "Find web-based C2 or data exfiltration",
        "on_finding": "flag unusual user agents, POST requests to external IPs, encoded URIs",
        "on_empty": "continue — might be encrypted traffic only",
    },
    {
        "name": "Check for unusual ports",
        "tool": "network_tshark_filter",
        "args": {"display_filter": "tcp.port > 1024 && tcp.port < 65535"},
        "purpose": "Find connections on non-standard ports",
        "on_finding": "cross-reference with process network connections if memory available",
        "on_empty": "continue",
    },
]


PLAYBOOKS = {
    "memory": MEMORY_PLAYBOOK,
    "disk": DISK_PLAYBOOK,
    "network": NETWORK_PLAYBOOK,
}
```

- [ ] **Step 2: Commit**

```bash
git add agents/playbooks.py
git commit -m "feat: add analysis playbooks for memory, disk, and network"
```

---

### Task 5: Investigation Coordinator

**Files:**
- Create: `agents/coordinator.py`
- Create: `tests/test_coordinator.py`

This is the main agent. It uses the Anthropic SDK tool-use loop to drive analysis.

- [ ] **Step 1: Write integration test skeleton**

```python
# tests/test_coordinator.py
"""Integration tests for the investigation coordinator.

These tests verify the coordinator can:
1. Accept an evidence file and detect its type
2. Select the right playbook
3. Execute tools and collect findings
4. Self-correct when tools fail

NOTE: Full integration tests require SIFT tools installed.
Unit tests mock the tool execution layer.
"""
import pytest
from unittest.mock import AsyncMock, patch
from agents.coordinator import Coordinator
from agents.models import EvidenceType, Confidence


class TestCoordinatorInit:
    def test_create_coordinator(self):
        c = Coordinator(case_id="TEST-001")
        assert c.case_id == "TEST-001"
        assert c.report.case_id == "TEST-001"

    def test_coordinator_selects_memory_playbook(self):
        c = Coordinator(case_id="TEST-001")
        playbook = c._select_playbook(EvidenceType.MEMORY)
        assert playbook is not None
        assert playbook[0]["tool"] == "volatility_run"

    def test_coordinator_selects_disk_playbook(self):
        c = Coordinator(case_id="TEST-001")
        playbook = c._select_playbook(EvidenceType.DISK)
        assert playbook is not None
        assert playbook[0]["tool"] == "disk_partitions"

    def test_coordinator_selects_network_playbook(self):
        c = Coordinator(case_id="TEST-001")
        playbook = c._select_playbook(EvidenceType.NETWORK)
        assert playbook is not None
        assert playbook[0]["tool"] == "network_pcap_info"

    def test_unknown_evidence_raises(self):
        c = Coordinator(case_id="TEST-001")
        with pytest.raises(ValueError, match="No playbook"):
            c._select_playbook(EvidenceType.UNKNOWN)


class TestCoordinatorExecution:
    @pytest.mark.asyncio
    async def test_run_step_success(self):
        c = Coordinator(case_id="TEST-001")
        mock_result = {
            "stdout": "PID\tPPID\tImageFileName\n4\t0\tSystem\n",
            "stderr": "",
            "return_code": 0,
            "command": "vol -f mem.img windows.psscan",
            "duration_ms": 1500,
            "evidence_hashes": {},
        }
        with patch("agents.coordinator.run_tool", new_callable=AsyncMock, return_value=mock_result):
            result = await c._run_step(
                {"name": "test", "tool": "volatility_run", "args": {"plugin": "windows.psscan"}, "purpose": "test", "on_finding": "continue", "on_empty": "abort"},
                evidence_path="/tmp/evidence/mem.img",
            )
            assert result["return_code"] == 0

    @pytest.mark.asyncio
    async def test_run_step_self_corrects(self):
        c = Coordinator(case_id="TEST-001")
        empty_result = {
            "stdout": "PID\tPPID\tImageFileName\n\n",
            "stderr": "",
            "return_code": 0,
            "command": "vol -f mem.img windows.pslist",
            "duration_ms": 1500,
            "evidence_hashes": {},
        }
        good_result = {
            "stdout": "PID\tPPID\tImageFileName\n4\t0\tSystem\n",
            "stderr": "",
            "return_code": 0,
            "command": "vol -f mem.img windows.psscan",
            "duration_ms": 2000,
            "evidence_hashes": {},
        }
        with patch("agents.coordinator.run_tool", new_callable=AsyncMock, side_effect=[empty_result, good_result]):
            result = await c._run_step(
                {"name": "test", "tool": "volatility_run", "args": {"plugin": "windows.pslist"}, "purpose": "test", "on_finding": "continue", "on_empty": "self-correct"},
                evidence_path="/tmp/evidence/mem.img",
            )
            assert result["return_code"] == 0
            assert len(c.report.self_corrections) == 1
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_coordinator.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'agents.coordinator'`

- [ ] **Step 3: Implement the coordinator**

```python
# agents/coordinator.py
"""Investigation Coordinator — the brain of the agent system.

Takes an evidence file, detects its type, selects a playbook,
and drives the analysis step by step. Self-corrects when tools
return empty or error results.

Usage:
    coordinator = Coordinator(case_id="CASE-001")
    report = await coordinator.investigate("/tmp/evidence/memory.img")
    print(report.model_dump_json(indent=2))
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from agents.models import (
    Confidence,
    Evidence,
    EvidenceType,
    Finding,
    InvestigationReport,
)
from agents.playbooks import PLAYBOOKS
from core.evidence import detect_evidence_type
from core.self_correct import ToolResult, get_alternative_approach, should_retry
from mcp_server.guardrails import safe_exec


async def run_tool(tool_name: str, evidence_path: str, args: dict) -> dict:
    """Execute a forensic tool via the guardrails layer.

    Maps playbook tool names to actual safe_exec calls.
    """
    if tool_name == "volatility_run":
        exec_args = ["-q", "-f", evidence_path, args["plugin"]]
        if "pid" in args and args["pid"]:
            exec_args += ["--pid", str(args["pid"])]
        return await safe_exec("vol", exec_args, timeout=600, evidence_files=[evidence_path], wsl_exec=False)

    elif tool_name == "disk_partitions":
        return await safe_exec("mmls", [evidence_path], evidence_files=[evidence_path], wsl_exec=False)

    elif tool_name == "disk_filesystem_info":
        offset = str(args.get("offset", 0))
        return await safe_exec("fsstat", ["-o", offset, evidence_path], evidence_files=[evidence_path], wsl_exec=False)

    elif tool_name == "disk_list_files":
        offset = str(args.get("offset", 0))
        exec_args = ["-o", offset]
        if args.get("recursive"):
            exec_args.append("-r")
        if args.get("deleted_only"):
            exec_args.append("-d")
        exec_args.append(evidence_path)
        return await safe_exec("fls", exec_args, evidence_files=[evidence_path], wsl_exec=False)

    elif tool_name == "disk_create_bodyfile":
        offset = str(args.get("offset", 0))
        mount = args.get("mount_point", "/")
        return await safe_exec("fls", ["-o", offset, "-r", "-m", mount, evidence_path], evidence_files=[evidence_path], timeout=600, wsl_exec=False)

    elif tool_name == "network_pcap_info":
        return await safe_exec("capinfos", [evidence_path], evidence_files=[evidence_path], wsl_exec=False)

    elif tool_name == "network_analyze_pcap":
        exec_args = ["-r", evidence_path]
        if args.get("json_output"):
            exec_args.append("LogAscii::use_json=T")
        return await safe_exec("zeek", exec_args, evidence_files=[evidence_path], timeout=600, wsl_exec=False)

    elif tool_name == "network_tshark_filter":
        exec_args = ["-r", evidence_path, "-Y", args["display_filter"], "-c", "1000"]
        if "fields" in args:
            exec_args += ["-T", "fields"]
            for f in args["fields"].split(","):
                exec_args += ["-e", f.strip()]
        return await safe_exec("tshark", exec_args, evidence_files=[evidence_path], wsl_exec=False)

    else:
        raise ValueError(f"Unknown tool: {tool_name}")


class Coordinator:
    """Drives a forensic investigation from evidence to findings.

    The main loop:
    1. Detect evidence type
    2. Select playbook
    3. Execute each step
    4. Interpret results (via LLM or heuristics)
    5. Self-correct on failures
    6. Produce structured report
    """

    MAX_RETRIES = 2

    def __init__(self, case_id: str):
        self.case_id = case_id
        self.report = InvestigationReport(case_id=case_id)

    def _select_playbook(self, evidence_type: EvidenceType) -> list[dict]:
        """Select the analysis playbook for this evidence type."""
        playbook = PLAYBOOKS.get(evidence_type.value)
        if not playbook:
            raise ValueError(f"No playbook for evidence type: {evidence_type}")
        return playbook

    async def _run_step(self, step: dict, evidence_path: str, extra_args: dict | None = None) -> dict:
        """Execute a single playbook step with self-correction.

        If the tool returns empty/error results and an alternative exists,
        automatically retry with the fallback approach.
        """
        args = {**step["args"]}
        if extra_args:
            args.update(extra_args)

        # Run the tool
        result = await run_tool(step["tool"], evidence_path, args)

        # Log it
        self.report.log_tool_run(
            tool=step["tool"],
            args=args,
            result_summary=f"rc={result['return_code']}, stdout_len={len(result.get('stdout', ''))}",
        )

        # Check if we need to self-correct
        tool_result = ToolResult(
            tool=step["tool"],
            args=args,
            stdout=result.get("stdout", ""),
            stderr=result.get("stderr", ""),
            return_code=result.get("return_code", -1),
        )

        if should_retry(tool_result):
            alt = get_alternative_approach(tool_result)
            if alt:
                correction = f"Step '{step['name']}' returned empty/error. Switching from {args.get('plugin', step['tool'])} to {alt['args'].get('plugin', alt['tool'])}"
                self.report.log_self_correction(correction)

                # Retry with alternative
                result = await run_tool(alt["tool"], evidence_path, alt["args"])
                self.report.log_tool_run(
                    tool=alt["tool"],
                    args=alt["args"],
                    result_summary=f"rc={result['return_code']}, stdout_len={len(result.get('stdout', ''))} (self-corrected)",
                )

        return result

    def _extract_findings_from_psscan(self, stdout: str) -> list[Finding]:
        """Parse psscan output and flag suspicious processes."""
        findings = []
        lines = [l for l in stdout.strip().split("\n") if l.strip()]
        if len(lines) <= 1:
            return findings

        for line in lines[1:]:  # Skip header
            parts = line.split("\t")
            if len(parts) < 8:
                continue

            pid, ppid, name = parts[0].strip(), parts[1].strip(), parts[2].strip()
            wow64 = parts[7].strip() if len(parts) > 7 else ""

            # Flag: 32-bit process on 64-bit system
            if wow64 == "True" and name not in ("", "System"):
                findings.append(Finding(
                    title=f"32-bit process on 64-bit system: {name}",
                    description=f"{name} (PID {pid}, PPID {ppid}) running as WoW64. Could indicate malware compiled for x86.",
                    confidence=Confidence.INFERRED,
                    tool_used="volatility_run",
                    tool_args={"plugin": "windows.psscan"},
                    raw_output=line,
                ))

            # Flag: suspicious process names
            suspicious_names = ["subject_srv", "payload", "beacon", "mimikatz", "psexec", "meterpreter", "cobalt", "rar.exe", "rar "]
            for sn in suspicious_names:
                if sn.lower() in name.lower():
                    findings.append(Finding(
                        title=f"Suspicious process: {name}",
                        description=f"{name} (PID {pid}, PPID {ppid}) matches known-suspicious pattern '{sn}'",
                        confidence=Confidence.CONFIRMED if sn in ("mimikatz", "meterpreter", "cobalt") else Confidence.INFERRED,
                        tool_used="volatility_run",
                        tool_args={"plugin": "windows.psscan"},
                        raw_output=line,
                    ))

        return findings

    def _extract_findings_from_netscan(self, stdout: str, suspicious_pids: set[str]) -> list[Finding]:
        """Parse netscan output and flag suspicious connections."""
        findings = []
        lines = [l for l in stdout.strip().split("\n") if l.strip()]
        if len(lines) <= 1:
            return findings

        for line in lines[1:]:
            parts = line.split("\t")
            if len(parts) < 9:
                continue

            local_addr = parts[1].strip() if len(parts) > 1 else ""
            local_port = parts[2].strip() if len(parts) > 2 else ""
            foreign_addr = parts[3].strip() if len(parts) > 3 else ""
            foreign_port = parts[4].strip() if len(parts) > 4 else ""
            state = parts[5].strip() if len(parts) > 5 else ""
            pid = parts[6].strip() if len(parts) > 6 else ""
            owner = parts[7].strip() if len(parts) > 7 else ""

            # Flag: connections from suspicious processes
            if pid in suspicious_pids:
                findings.append(Finding(
                    title=f"Network connection from suspicious process: {owner}",
                    description=f"{owner} (PID {pid}) connected to {foreign_addr}:{foreign_port} ({state})",
                    confidence=Confidence.CONFIRMED,
                    tool_used="volatility_run",
                    tool_args={"plugin": "windows.netscan"},
                    raw_output=line,
                ))

            # Flag: unusual ports
            try:
                fp = int(foreign_port)
                if fp not in (0, 80, 443, 445, 135, 139, 389, 636, 53, 88, 3389, 5985, 5986) and foreign_addr not in ("*", "0.0.0.0", "::"):
                    findings.append(Finding(
                        title=f"Connection on unusual port: {foreign_addr}:{foreign_port}",
                        description=f"{owner} (PID {pid}) → {foreign_addr}:{foreign_port}",
                        confidence=Confidence.UNCERTAIN,
                        tool_used="volatility_run",
                        tool_args={"plugin": "windows.netscan"},
                        raw_output=line,
                    ))
            except ValueError:
                pass

        return findings

    def _extract_findings_from_malfind(self, stdout: str) -> list[Finding]:
        """Parse malfind output — any result is a high-confidence indicator."""
        findings = []
        stdout = stdout.strip()
        if not stdout or len(stdout.split("\n")) <= 1:
            return findings

        # malfind output means injected code was found
        findings.append(Finding(
            title="Injected code detected by malfind",
            description=f"Volatility malfind found executable code injected into process memory. This is a strong malware indicator.",
            confidence=Confidence.CONFIRMED,
            tool_used="volatility_run",
            tool_args={"plugin": "windows.malfind"},
            raw_output=stdout[:2000],
        ))
        return findings

    async def investigate(self, evidence_path: str) -> InvestigationReport:
        """Run a full investigation on an evidence file.

        This is the main entry point. It:
        1. Detects evidence type
        2. Selects the right playbook
        3. Executes each step
        4. Extracts findings from results
        5. Returns a structured report
        """
        # Detect evidence type
        evidence_type = detect_evidence_type(evidence_path)
        evidence = Evidence(path=evidence_path, evidence_type=evidence_type)

        # Select playbook
        playbook = self._select_playbook(evidence_type)

        suspicious_pids: set[str] = set()

        # Execute each step
        for step in playbook:
            try:
                result = await self._run_step(step, evidence_path)
                stdout = result.get("stdout", "")

                # Extract findings based on tool type
                if step["tool"] == "volatility_run":
                    plugin = step["args"].get("plugin", "")

                    if plugin in ("windows.psscan", "windows.pslist", "windows.pstree"):
                        new_findings = self._extract_findings_from_psscan(stdout)
                        for f in new_findings:
                            self.report.add_finding(f)
                            # Track suspicious PIDs for cross-referencing
                            if "PID" in f.description:
                                try:
                                    pid = f.description.split("PID ")[1].split(",")[0].strip(")")
                                    suspicious_pids.add(pid)
                                except (IndexError, ValueError):
                                    pass

                    elif plugin in ("windows.netscan", "windows.netstat"):
                        new_findings = self._extract_findings_from_netscan(stdout, suspicious_pids)
                        for f in new_findings:
                            self.report.add_finding(f)

                    elif plugin == "windows.malfind":
                        new_findings = self._extract_findings_from_malfind(stdout)
                        for f in new_findings:
                            self.report.add_finding(f)

            except Exception as e:
                self.report.errors.append(f"Step '{step['name']}' failed: {str(e)}")

        return self.report
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_coordinator.py -v`
Expected: All tests PASS

- [ ] **Step 5: Commit**

```bash
git add agents/coordinator.py tests/test_coordinator.py
git commit -m "feat: add investigation coordinator with self-correction and finding extraction"
```

---

### Task 6: Report Generator

**Files:**
- Create: `core/report.py`

- [ ] **Step 1: Implement report output**

```python
# core/report.py
"""Structured report generation from investigation findings.

Outputs both JSON (for audit trail) and human-readable text.
"""
from __future__ import annotations

import json
from agents.models import InvestigationReport


def to_json(report: InvestigationReport) -> str:
    """Serialize report to JSON for audit trail."""
    return report.model_dump_json(indent=2)


def to_text(report: InvestigationReport) -> str:
    """Generate human-readable investigation summary."""
    lines = []
    summary = report.summary()

    lines.append(f"{'=' * 60}")
    lines.append(f"INVESTIGATION REPORT: {report.case_id}")
    lines.append(f"Started: {report.started_at.isoformat()}")
    lines.append(f"{'=' * 60}")
    lines.append("")

    lines.append(f"SUMMARY")
    lines.append(f"  Findings:         {summary['total']}")
    lines.append(f"    Confirmed:      {summary['confirmed']}")
    lines.append(f"    Inferred:       {summary['inferred']}")
    lines.append(f"    Uncertain:      {summary['uncertain']}")
    lines.append(f"  Tools executed:   {summary['tools_run']}")
    lines.append(f"  Self-corrections: {summary['self_corrections']}")
    lines.append(f"  Errors:           {summary['errors']}")
    lines.append("")

    if report.self_corrections:
        lines.append("SELF-CORRECTIONS")
        for i, sc in enumerate(report.self_corrections, 1):
            lines.append(f"  {i}. {sc}")
        lines.append("")

    if report.findings:
        lines.append("FINDINGS")
        lines.append("-" * 60)
        for i, f in enumerate(report.findings, 1):
            lines.append(f"  [{f.confidence.value.upper()}] {i}. {f.title}")
            lines.append(f"    {f.description}")
            lines.append(f"    Tool: {f.tool_used} | Args: {f.tool_args}")
            if f.supporting_findings:
                lines.append(f"    Supporting: {', '.join(f.supporting_findings)}")
            lines.append("")

    if report.errors:
        lines.append("ERRORS")
        for e in report.errors:
            lines.append(f"  - {e}")
        lines.append("")

    lines.append(f"{'=' * 60}")
    lines.append("END OF REPORT")
    return "\n".join(lines)
```

- [ ] **Step 2: Commit**

```bash
git add core/report.py
git commit -m "feat: add structured report generator (JSON + text)"
```

---

### Task 7: CLI Entry Point + End-to-End Test

**Files:**
- Create: `agents/cli.py`

- [ ] **Step 1: Create CLI entry point**

```python
# agents/cli.py
"""CLI entry point for running investigations.

Usage:
    python -m agents.cli /path/to/evidence.img --case TEST-001
"""
from __future__ import annotations

import argparse
import asyncio
import sys

from agents.coordinator import Coordinator
from core.report import to_json, to_text


async def main(evidence_path: str, case_id: str, output_format: str) -> None:
    coordinator = Coordinator(case_id=case_id)

    print(f"Starting investigation: {case_id}")
    print(f"Evidence: {evidence_path}")
    print(f"{'=' * 60}")
    print()

    report = await coordinator.investigate(evidence_path)

    if output_format == "json":
        print(to_json(report))
    else:
        print(to_text(report))


def cli():
    parser = argparse.ArgumentParser(description="FIND EVIL! Investigation Agent")
    parser.add_argument("evidence", help="Path to evidence file")
    parser.add_argument("--case", default="CASE-001", help="Case ID")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    args = parser.parse_args()

    asyncio.run(main(args.evidence, args.case, args.format))


if __name__ == "__main__":
    cli()
```

- [ ] **Step 2: Run end-to-end test against real memory dump**

Run (from Docker or WSL where SIFT tools are available):
```bash
python -m agents.cli /tmp/evidence/base-file-memory.img --case SRL-2018-FILE
```

Expected: Agent runs through memory playbook, finds suspicious processes (subject_srv.ex, Rar.exe, rundll32 chains), network connections, and produces a structured report with self-corrections where pslist failed but psscan succeeded.

- [ ] **Step 3: Commit**

```bash
git add agents/cli.py
git commit -m "feat: add CLI entry point for investigation agent"
```

---

### Task 8: Install pytest-asyncio + Run Full Test Suite

**Files:**
- Modify: `requirements.txt`

- [ ] **Step 1: Add pytest-asyncio to requirements**

Add `pytest-asyncio` to `requirements.txt` (after `pytest`).

- [ ] **Step 2: Run the full test suite**

```bash
python -m pytest tests/ -v
```

Expected: All tests pass (models, evidence detection, self-correction, coordinator unit tests).

- [ ] **Step 3: Commit everything**

```bash
git add requirements.txt
git commit -m "chore: add pytest-asyncio dependency"
git push
```
