import pytest
from core.self_correct import should_retry, get_alternative_approach, ToolResult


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
