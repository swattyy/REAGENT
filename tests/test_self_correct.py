import asyncio
from unittest.mock import AsyncMock, patch

import pytest
from core.self_correct import (
    ALTERNATIVE_APPROACHES,
    ToolResult,
    get_alternative_approach,
    should_retry,
)
from core.tool_dispatch import run_tool
from mcp_server import guardrails


class TestShouldRetry:
    def test_empty_stdout_should_retry(self):
        result = ToolResult(tool="volatility_run", args={"plugin": "windows.pslist"}, stdout="", stderr="", return_code=0)
        retry, reason = should_retry(result)
        assert retry is True
        assert "Empty output" in reason

    def test_error_return_code_should_retry(self):
        result = ToolResult(tool="volatility_run", args={"plugin": "windows.pslist"}, stdout="", stderr="error", return_code=1)
        retry, reason = should_retry(result)
        assert retry is True
        assert "return code" in reason

    def test_good_result_should_not_retry(self):
        result = ToolResult(
            tool="volatility_run", args={"plugin": "windows.pslist"},
            stdout="PID\tPPID\n--\t--\n4\t0\n388\t4\n500\t4\n600\t4\n700\t4\n800\t4\n", stderr="", return_code=0,
        )
        retry, _ = should_retry(result)
        assert retry is False

    def test_header_only_should_retry(self):
        result = ToolResult(tool="volatility_run", args={"plugin": "windows.pslist"}, stdout="PID\tPPID\tImageFileName\n\n", stderr="", return_code=0)
        retry, reason = should_retry(result)
        assert retry is True

    def test_symbol_error_detected(self):
        result = ToolResult(
            tool="volatility_run", args={"plugin": "windows.pslist"},
            stdout="", stderr="Unsatisfied requirement: symbol table", return_code=1,
        )
        retry, reason = should_retry(result)
        assert retry is True
        assert "Symbol table" in reason

    def test_suspiciously_few_results(self):
        # pslist with only 2 data rows should be suspicious
        result = ToolResult(
            tool="volatility_run", args={"plugin": "windows.pslist"},
            stdout="PID\tPPID\n--\t--\n4\t0\n388\t4\n", stderr="", return_code=0,
        )
        retry, reason = should_retry(result)
        assert retry is True
        assert "few results" in reason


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

    def test_tier_escalation(self):
        """After tier 2 fails, should escalate to tier 3 (string search)."""
        result = ToolResult(
            tool="volatility_run", args={"plugin": "windows.pslist"},
            stdout="", stderr="", return_code=1, retry_tier=2,
        )
        alt = get_alternative_approach(result)
        assert alt is not None
        assert alt["tier"] == 3
        assert alt["tool"] == "search_evidence_strings"

    def test_tier3_exhausted_returns_none(self):
        """After tier 3 fails, no more retries."""
        result = ToolResult(
            tool="volatility_run", args={"plugin": "windows.pslist"},
            stdout="", stderr="", return_code=1, retry_tier=3,
        )
        alt = get_alternative_approach(result)
        assert alt is None


class _FakeProc:
    returncode = 0

    def __init__(self, stdout: bytes):
        self._stdout = stdout

    async def communicate(self):
        return self._stdout, b""

    def kill(self):
        pass


class TestTier3StringSearch:
    """Tier-3 patterns use regex alternation, which the argument checks
    reject for grep. The dispatcher must fall back to strings + Python
    filtering instead of failing the step."""

    def test_alternation_pattern_falls_back_to_strings(self, tmp_path, monkeypatch):
        monkeypatch.setattr(guardrails, "_audit_logger", guardrails.AuditLogger(str(tmp_path)))
        spawn = AsyncMock(return_value=_FakeProc(b"noise\nC:\\Windows\\svchost.exe\nmore\nLSASS.EXE\n"))
        alt = ALTERNATIVE_APPROACHES["windows.pslist"]
        with patch("asyncio.create_subprocess_exec", spawn):
            result = asyncio.run(run_tool(alt["tool"], "/evidence/mem.img", alt["args"]))
        assert spawn.call_count == 1
        assert spawn.call_args.args[0] == "strings"
        assert result["stdout"].splitlines() == ["C:\\Windows\\svchost.exe", "LSASS.EXE"]

    def test_plain_pattern_uses_grep(self, tmp_path, monkeypatch):
        monkeypatch.setattr(guardrails, "_audit_logger", guardrails.AuditLogger(str(tmp_path)))
        spawn = AsyncMock(return_value=_FakeProc(b"foo.dll\n"))
        with patch("asyncio.create_subprocess_exec", spawn):
            asyncio.run(run_tool("search_evidence_strings", "/evidence/mem.img",
                                 {"pattern": "kernel32", "regex": False}))
        assert spawn.call_args.args[0] == "grep"

    def test_bad_evidence_path_still_rejected(self):
        with patch("asyncio.create_subprocess_exec") as spawn:
            with pytest.raises(ValueError, match="outside allowed"):
                asyncio.run(run_tool("search_evidence_strings", "/etc/shadow",
                                     {"pattern": "root|admin", "regex": True}))
            spawn.assert_not_called()
