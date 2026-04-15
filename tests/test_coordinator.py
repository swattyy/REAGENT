"""Tests for the investigation coordinator."""
import pytest
from datetime import datetime, timezone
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


class TestDiskFindingExtraction:
    def test_exe_in_temp_flagged(self):
        c = Coordinator(case_id="TEST-001")
        stdout = "r/r 1234:\tUsers/admin/AppData/Local/Temp/payload.exe\n"
        findings = c._extract_findings_from_disk_files(stdout, "run-1")
        assert len(findings) >= 1
        assert any("Executable in suspicious path" in f.title for f in findings)

    def test_double_extension_flagged(self):
        c = Coordinator(case_id="TEST-001")
        stdout = "r/r 5678:\tUsers/admin/Documents/invoice.pdf.exe\n"
        findings = c._extract_findings_from_disk_files(stdout, "run-1")
        assert any("Double extension" in f.title for f in findings)

    def test_archive_in_user_dir_flagged(self):
        c = Coordinator(case_id="TEST-001")
        stdout = "r/r 9999:\tUsers/admin/Desktop/data.rar\n"
        findings = c._extract_findings_from_disk_files(stdout, "run-1")
        assert any("Archive in user directory" in f.title for f in findings)

    def test_clean_file_not_flagged(self):
        c = Coordinator(case_id="TEST-001")
        stdout = "r/r 100:\tWindows/System32/notepad.exe\n"
        findings = c._extract_findings_from_disk_files(stdout, "run-1")
        assert len(findings) == 0

    def test_deleted_exe_flagged(self):
        c = Coordinator(case_id="TEST-001")
        stdout = "* r/r 1234:\tUsers/admin/AppData/Local/Temp/malware.exe\n"
        findings = c._extract_findings_from_deleted_files(stdout, "run-1")
        assert len(findings) >= 1
        assert "T1070.004" in findings[0].mitre_attack


class TestNetworkFindingExtraction:
    def test_dga_domain_flagged(self):
        c = Coordinator(case_id="TEST-001")
        stdout = "ip.src\tdns.qry.name\tdns.qry.type\n10.0.0.5\tabc123def456ghi789jkl.com\t1\n"
        findings = c._extract_findings_from_dns(stdout, "run-1")
        assert any("DGA" in f.title for f in findings)
        assert "T1568.002" in findings[0].mitre_attack

    def test_dns_txt_query_flagged(self):
        c = Coordinator(case_id="TEST-001")
        stdout = "ip.src\tdns.qry.name\tdns.qry.type\n10.0.0.5\tevil.com\t16\n"
        findings = c._extract_findings_from_dns(stdout, "run-1")
        assert any("TXT" in f.title for f in findings)

    def test_suspicious_tld_flagged(self):
        c = Coordinator(case_id="TEST-001")
        stdout = "ip.src\tdns.qry.name\tdns.qry.type\n10.0.0.5\tmalware.tk\t1\n"
        findings = c._extract_findings_from_dns(stdout, "run-1")
        assert any("suspicious TLD" in f.title for f in findings)

    def test_normal_domain_not_flagged(self):
        c = Coordinator(case_id="TEST-001")
        stdout = "ip.src\tdns.qry.name\tdns.qry.type\n10.0.0.5\tgoogle.com\t1\n"
        findings = c._extract_findings_from_dns(stdout, "run-1")
        assert len(findings) == 0

    def test_suspicious_ua_flagged(self):
        c = Coordinator(case_id="TEST-001")
        stdout = "10.0.0.5\t45.33.32.1\tGET\tevil.com\t/beacon\tMozilla/4.0 \n"
        findings = c._extract_findings_from_http(stdout, "run-1")
        assert any("User-Agent" in f.title for f in findings)

    def test_post_to_ip_flagged(self):
        c = Coordinator(case_id="TEST-001")
        stdout = "10.0.0.5\t45.33.32.1\tPOST\t45.33.32.1\t/upload\tMozilla/5.0\n"
        findings = c._extract_findings_from_http(stdout, "run-1")
        assert any("POST to raw IP" in f.title for f in findings)


class TestCompletionPromise:
    def test_complete_investigation_gives_promise(self):
        from agents.coordinator import COMPLETION_PROMISE
        c = Coordinator(case_id="TEST-001")
        c.report.completed_at = datetime.now(timezone.utc)
        # Simulate some tool runs
        c.report.log_tool_run(tool="vol", args={}, result_summary="ok", step_index=0)
        assert c.completion_promise == COMPLETION_PROMISE

    def test_incomplete_investigation_no_promise(self):
        c = Coordinator(case_id="TEST-001")
        # Not completed
        assert c.completion_promise is None

    def test_critical_error_no_promise(self):
        c = Coordinator(case_id="TEST-001")
        c.report.completed_at = datetime.now(timezone.utc)
        c.report.errors.append("Step 'test' was never attempted")
        assert c.completion_promise is None

    def test_verify_completion_all_steps_run(self):
        c = Coordinator(case_id="TEST-001")
        playbook = [
            {"name": "step1", "tool": "t1", "args": {}, "on_empty": "continue"},
            {"name": "step2", "tool": "t2", "args": {}, "on_empty": "continue"},
        ]
        c.report.log_tool_run(tool="t1", args={}, result_summary="ok", step_index=0)
        c.report.log_tool_run(tool="t2", args={}, result_summary="ok", step_index=1)
        is_complete, issues = c._verify_completion(playbook)
        assert is_complete
        assert len(issues) == 0

    def test_verify_completion_missing_step(self):
        c = Coordinator(case_id="TEST-001")
        playbook = [
            {"name": "step1", "tool": "t1", "args": {}, "on_empty": "continue"},
            {"name": "step2", "tool": "t2", "args": {}, "on_empty": "continue"},
        ]
        c.report.log_tool_run(tool="t1", args={}, result_summary="ok", step_index=0)
        # step_index=1 never attempted
        is_complete, issues = c._verify_completion(playbook)
        assert not is_complete
        assert any("step2" in i for i in issues)

    def test_verify_completion_zero_findings_with_useful_output_is_complete(self):
        c = Coordinator(case_id="TEST-001")
        playbook = [
            {"name": "step1", "tool": "t1", "args": {}, "on_empty": "continue"},
            {"name": "step2", "tool": "t2", "args": {}, "on_empty": "continue"},
            {"name": "step3", "tool": "t3", "args": {}, "on_empty": "continue"},
        ]
        for i in range(3):
            c.report.log_tool_run(tool=f"t{i + 1}", args={}, result_summary="rc=0, stdout_len=128", step_index=i)

        is_complete, issues = c._verify_completion(playbook)
        assert is_complete
        assert issues == []

    def test_verify_completion_zero_findings_with_no_output_is_incomplete(self):
        c = Coordinator(case_id="TEST-001")
        playbook = [
            {"name": "step1", "tool": "t1", "args": {}, "on_empty": "continue"},
            {"name": "step2", "tool": "t2", "args": {}, "on_empty": "continue"},
            {"name": "step3", "tool": "t3", "args": {}, "on_empty": "continue"},
        ]
        for i in range(3):
            c.report.log_tool_run(tool=f"t{i + 1}", args={}, result_summary="rc=0, stdout_len=0", step_index=i)

        is_complete, issues = c._verify_completion(playbook)
        assert not is_complete
        assert any("No analyzable tool output" in issue for issue in issues)
