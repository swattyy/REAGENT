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
