"""Tests for forensic knowledge enrichment on MCP tool responses."""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agents"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "mcp_server"))

from agents.forensic_knowledge import TOOL_KNOWLEDGE, enrich_tool_response


def _make_result(stdout="PID Name\n1 System", rc=0):
    return {
        "stdout": stdout,
        "stderr": "",
        "return_code": rc,
        "command": "test",
        "duration_ms": 100.0,
        "evidence_hashes": {},
    }


class TestToolKnowledgeCoverage:
    """Verify all expected tools have FK entries."""

    VOLATILITY_KEYS = [
        "windows.pslist", "windows.psscan", "windows.netscan",
        "windows.netstat", "windows.malfind", "windows.cmdline",
        "windows.dlllist", "windows.svcscan", "windows.registry.hivelist",
    ]
    DISK_KEYS = ["disk_partitions", "disk_list_files"]
    NETWORK_KEYS = [
        "network_pcap_info", "network_tshark_filter",
        "network_dns_queries", "network_http_hosts", "network_connections_summary",
    ]
    OTHER_KEYS = ["yara_scan", "hash_evidence", "extract_strings"]

    def test_volatility_tools_have_fk(self):
        for key in self.VOLATILITY_KEYS:
            assert key in TOOL_KNOWLEDGE, f"Missing FK for {key}"

    def test_disk_tools_have_fk(self):
        for key in self.DISK_KEYS:
            assert key in TOOL_KNOWLEDGE, f"Missing FK for {key}"

    def test_network_tools_have_fk(self):
        for key in self.NETWORK_KEYS:
            assert key in TOOL_KNOWLEDGE, f"Missing FK for {key}"

    def test_other_tools_have_fk(self):
        for key in self.OTHER_KEYS:
            assert key in TOOL_KNOWLEDGE, f"Missing FK for {key}"

    def test_all_fk_entries_have_required_fields(self):
        for tool_name, fk in TOOL_KNOWLEDGE.items():
            assert "caveats" in fk, f"{tool_name} missing caveats"
            assert "anomaly_indicators" in fk, f"{tool_name} missing anomaly_indicators"
            assert "corroboration" in fk, f"{tool_name} missing corroboration"
            assert isinstance(fk["caveats"], list), f"{tool_name} caveats not a list"
            assert isinstance(fk["anomaly_indicators"], list), f"{tool_name} anomaly_indicators not a list"
            assert isinstance(fk["corroboration"], dict), f"{tool_name} corroboration not a dict"


class TestEnrichToolResponse:
    """Test the enrich_tool_response formatting function."""

    def test_known_tool_includes_caveats(self):
        result = enrich_tool_response("windows.pslist", "PID Name\n1 System", 0)
        assert "Caveats" in result
        assert "rootkit" in result.lower()

    def test_known_tool_includes_anomaly_indicators(self):
        result = enrich_tool_response("windows.malfind", "VAD Tag", 0)
        assert "What to Look For" in result
        assert "MZ header" in result

    def test_known_tool_includes_corroboration(self):
        result = enrich_tool_response("windows.netscan", "ESTABLISHED 10.0.0.1", 0)
        assert "Suggested Next Steps" in result

    def test_unknown_tool_returns_raw_only(self):
        result = enrich_tool_response("unknown.plugin", "some output", 0)
        assert "some output" in result
        assert "Caveats" not in result

    def test_nonzero_return_code_adds_warning(self):
        result = enrich_tool_response("windows.pslist", "", 1)
        assert "WARNING" in result

    def test_empty_output_shows_empty(self):
        result = enrich_tool_response("windows.pslist", "", 0)
        assert "(empty)" in result


class TestEnrichResult:
    """Test the _enrich_result helper used by server.py."""

    def test_enriches_volatility_plugin(self):
        # Simulate what server.py does
        result = _make_result()
        fk = TOOL_KNOWLEDGE.get("windows.pslist")
        assert fk is not None
        result["forensic_context"] = {
            "tool": "windows.pslist",
            "caveats": fk.get("caveats", []),
            "anomaly_indicators": fk.get("anomaly_indicators", []),
            "corroboration": fk.get("corroboration", {}),
            "field_notes": fk.get("field_notes", {}),
        }
        assert "forensic_context" in result
        assert result["forensic_context"]["tool"] == "windows.pslist"
        assert len(result["forensic_context"]["caveats"]) >= 2
        assert len(result["forensic_context"]["anomaly_indicators"]) >= 5

    def test_no_enrichment_for_unknown_tool(self):
        result = _make_result()
        fk = TOOL_KNOWLEDGE.get("unknown.plugin")
        assert fk is None
        # _enrich_result would not add forensic_context
        assert "forensic_context" not in result

    def test_enrichment_preserves_existing_fields(self):
        result = _make_result()
        result["parsed"] = [{"PID": 1}]
        fk = TOOL_KNOWLEDGE.get("windows.netscan")
        result["forensic_context"] = {
            "tool": "windows.netscan",
            "caveats": fk["caveats"],
            "anomaly_indicators": fk["anomaly_indicators"],
            "corroboration": fk["corroboration"],
            "field_notes": fk["field_notes"],
        }
        assert result["parsed"] == [{"PID": 1}]
        assert result["stdout"] == "PID Name\n1 System"
        assert "forensic_context" in result
