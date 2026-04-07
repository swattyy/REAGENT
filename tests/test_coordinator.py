"""Tests for the investigation coordinator."""
import pytest
from unittest.mock import AsyncMock, patch
from agents.coordinator import Coordinator
from agents.models import EvidenceType, Confidence


class TestCoordinatorInit:
    def test_create_coordinator(self):
        c = Coordinator(case_id="TEST-001")
        assert c.case_id == "TEST-001"
        assert c.report.case_id == "TEST-001"

    def test_coordinator_has_investigation_id(self):
        c = Coordinator(case_id="TEST-001")
        assert c.report.investigation_id is not None
        assert len(c.report.investigation_id) == 36  # UUID format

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
            "stdout": "PID\tPPID\tImageFileName\n4\t0\tSystem\n388\t4\tsvchost\n",
            "stderr": "",
            "return_code": 0,
            "command": "vol -f mem.img windows.psscan",
            "duration_ms": 1500,
            "evidence_hashes": {},
        }
        with patch("agents.coordinator.run_tool", new_callable=AsyncMock, return_value=mock_result):
            result, tool_run_id = await c._run_step_with_retries(
                {
                    "name": "test",
                    "tool": "volatility_run",
                    "args": {"plugin": "windows.psscan"},
                    "purpose": "test",
                    "on_finding": "continue",
                    "on_empty": "abort",
                },
                step_index=0,
                evidence_path="/tmp/evidence/mem.img",
            )
            assert result["return_code"] == 0
            assert tool_run_id is not None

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
            "stdout": "PID\tPPID\tImageFileName\n4\t0\tSystem\n388\t4\tsvchost\n500\t4\texplorer\n",
            "stderr": "",
            "return_code": 0,
            "command": "vol -f mem.img windows.psscan",
            "duration_ms": 2000,
            "evidence_hashes": {},
        }
        # Three-tier retry may try: tier 2 (psscan) then tier 3 (strings search)
        # Provide enough mock results for the retry chain
        with patch("agents.coordinator.run_tool", new_callable=AsyncMock, side_effect=[empty_result, good_result, good_result]):
            result, tool_run_id = await c._run_step_with_retries(
                {
                    "name": "test",
                    "tool": "volatility_run",
                    "args": {"plugin": "windows.pslist"},
                    "purpose": "test",
                    "on_finding": "continue",
                    "on_empty": "self-correct",
                },
                step_index=0,
                evidence_path="/tmp/evidence/mem.img",
            )
            assert result["return_code"] == 0
            assert len(c.report.self_corrections) >= 1
            # Verify self-correction is structured
            sc = c.report.self_corrections[0]
            assert sc.original_tool == "volatility_run"
            assert sc.tier >= 1

    @pytest.mark.asyncio
    async def test_tool_run_has_step_index(self):
        c = Coordinator(case_id="TEST-001")
        mock_result = {
            "stdout": "PID\tPPID\tImageFileName\n4\t0\tSystem\n388\t4\tsvchost\n500\t4\texplorer\n",
            "stderr": "",
            "return_code": 0,
            "command": "test",
            "duration_ms": 100,
            "evidence_hashes": {},
        }
        with patch("agents.coordinator.run_tool", new_callable=AsyncMock, return_value=mock_result):
            await c._run_step_with_retries(
                {"name": "test", "tool": "volatility_run", "args": {"plugin": "windows.psscan"},
                 "purpose": "test", "on_finding": "continue", "on_empty": "abort"},
                step_index=3,
                evidence_path="/tmp/evidence/mem.img",
            )
            assert c.report.tools_run[0].step_index == 3


class TestFindingExtraction:
    def test_extract_suspicious_process(self):
        c = Coordinator(case_id="TEST-001")
        stdout = "PID\tPPID\tImageFileName\tOffset\tThreads\tHandles\tSessionId\tWow64\n6160\t536\tsubject_srv.ex\t0x3adf6080\t12\t-\t0\tTrue\n"
        findings = c._extract_findings_from_psscan(stdout, tool_run_id="test-run-id")
        assert len(findings) >= 1
        titles = [f.title for f in findings]
        assert any("subject_srv" in t for t in titles)
        # Findings should have UUIDs
        assert all(len(f.id) == 36 for f in findings)

    def test_extract_malfind(self):
        c = Coordinator(case_id="TEST-001")
        stdout = "PID\tProcess\tAddress\n1234\tsvchost.exe\t0x400000\nMZ header found\n"
        findings = c._extract_findings_from_malfind(stdout, tool_run_id="test-run-id")
        assert len(findings) == 1
        assert findings[0].confidence == Confidence.CONFIRMED
        assert "T1055" in findings[0].mitre_attack

    def test_finding_has_mitre_mapping(self):
        c = Coordinator(case_id="TEST-001")
        stdout = "PID\tPPID\tImageFileName\tOffset\tThreads\tHandles\tSessionId\tWow64\n100\t1\tmimikatz.exe\t0x1000\t5\t-\t0\tFalse\n"
        findings = c._extract_findings_from_psscan(stdout, tool_run_id="test-run-id")
        mimikatz_findings = [f for f in findings if "mimikatz" in f.title.lower()]
        assert len(mimikatz_findings) >= 1
        assert "T1003" in mimikatz_findings[0].mitre_attack
