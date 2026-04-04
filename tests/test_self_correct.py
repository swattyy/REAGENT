import pytest
from core.self_correct import should_retry, get_alternative_approach, ToolResult


class TestShouldRetry:
    def test_empty_stdout_should_retry(self):
        result = ToolResult(tool="volatility_run", args={"plugin": "windows.pslist"}, stdout="", stderr="", return_code=0)
        assert should_retry(result) is True

    def test_error_return_code_should_retry(self):
        result = ToolResult(tool="volatility_run", args={"plugin": "windows.pslist"}, stdout="", stderr="error", return_code=1)
        assert should_retry(result) is True

    def test_good_result_should_not_retry(self):
        result = ToolResult(tool="volatility_run", args={"plugin": "windows.pslist"}, stdout="PID\tPPID\n4\t0\n388\t4\n", stderr="", return_code=0)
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
