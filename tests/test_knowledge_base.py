"""Tests for the cross-case SQLite knowledge base."""

import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.knowledge_base import (
    init_db,
    save_case,
    save_finding,
    save_ioc,
    save_yara_hit,
    save_ttp,
    lookup_ioc,
    search_iocs,
    lookup_ttp,
    get_case_findings,
    get_all_cases,
    get_case_iocs,
)


class TestKnowledgeBase:
    def setup_method(self):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        init_db(self.db_path)

    def teardown_method(self):
        os.unlink(self.db_path)

    def test_init_creates_tables(self):
        import sqlite3
        conn = sqlite3.connect(self.db_path)
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()]
        conn.close()
        assert "cases" in tables
        assert "findings" in tables
        assert "iocs" in tables
        assert "yara_hits" in tables
        assert "ttps" in tables

    def test_save_and_list_cases(self):
        save_case("case-001", evidence_path="/evidence/mem.raw",
                   evidence_type="memory", summary="Test case", db_path=self.db_path)
        cases = get_all_cases(self.db_path)
        assert len(cases) == 1
        assert cases[0]["case_id"] == "case-001"
        assert cases[0]["evidence_type"] == "memory"

    def test_save_and_get_findings(self):
        save_case("case-001", db_path=self.db_path)
        save_finding("f-001", "case-001", "Suspicious svchost",
                      description="svchost from wrong path",
                      confidence="high", tool_used="windows.pslist",
                      mitre_attack=["T1055"], db_path=self.db_path)
        findings = get_case_findings("case-001", self.db_path)
        assert len(findings) == 1
        assert findings[0]["title"] == "Suspicious svchost"
        assert "T1055" in findings[0]["mitre_attack"]

    def test_save_and_lookup_ioc(self):
        save_case("case-001", db_path=self.db_path)
        save_case("case-002", summary="Second case", db_path=self.db_path)
        save_ioc("case-001", "ip", "10.0.0.50", context="C2 callback", db_path=self.db_path)
        save_ioc("case-002", "ip", "10.0.0.50", context="Lateral movement", db_path=self.db_path)

        hits = lookup_ioc("10.0.0.50", self.db_path)
        assert len(hits) == 2
        contexts = {h["context"] for h in hits}
        assert "C2 callback" in contexts
        assert "Lateral movement" in contexts

    def test_search_iocs_by_pattern(self):
        save_case("case-001", db_path=self.db_path)
        save_ioc("case-001", "domain", "evil.example.com", db_path=self.db_path)
        save_ioc("case-001", "domain", "good.example.com", db_path=self.db_path)
        save_ioc("case-001", "ip", "192.168.1.1", db_path=self.db_path)

        # Search all IOCs with "example"
        hits = search_iocs("example", db_path=self.db_path)
        assert len(hits) == 2

        # Search only domains
        hits = search_iocs("evil", ioc_type="domain", db_path=self.db_path)
        assert len(hits) == 1
        assert hits[0]["value"] == "evil.example.com"

    def test_save_and_lookup_ttp(self):
        save_case("case-001", db_path=self.db_path)
        save_ttp("case-001", "T1055", technique_name="Process Injection",
                  evidence_summary="malfind hit on svchost.exe", db_path=self.db_path)
        save_ttp("case-001", "T1059.001", technique_name="PowerShell",
                  evidence_summary="encoded cmdline", db_path=self.db_path)

        hits = lookup_ttp("T1055", self.db_path)
        assert len(hits) == 1
        assert hits[0]["technique_name"] == "Process Injection"

    def test_save_yara_hit(self):
        save_case("case-001", db_path=self.db_path)
        save_yara_hit("case-001", "Meterpreter_Reverse_TCP",
                       target_file="/evidence/malware.exe",
                       matched_strings="$s1, $s2", db_path=self.db_path)
        # Verify via direct query
        import sqlite3
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM yara_hits").fetchall()
        conn.close()
        assert len(rows) == 1
        assert rows[0]["rule_name"] == "Meterpreter_Reverse_TCP"

    def test_case_upsert(self):
        save_case("case-001", summary="Initial", db_path=self.db_path)
        save_case("case-001", summary="Updated", completed=True, db_path=self.db_path)
        cases = get_all_cases(self.db_path)
        assert len(cases) == 1
        assert cases[0]["summary"] == "Updated"
        assert cases[0]["completed_at"] is not None

    def test_cross_case_ioc_correlation(self):
        """The demo moment: 'this IP was also seen in Case A'."""
        save_case("case-A", summary="Ransomware incident", db_path=self.db_path)
        save_case("case-B", summary="Phishing investigation", db_path=self.db_path)
        save_ioc("case-A", "ip", "45.33.32.156", context="C2 server", db_path=self.db_path)
        save_ioc("case-B", "ip", "45.33.32.156", context="Payload download", db_path=self.db_path)

        hits = lookup_ioc("45.33.32.156", self.db_path)
        assert len(hits) == 2
        case_summaries = {h["case_summary"] for h in hits}
        assert "Ransomware incident" in case_summaries
        assert "Phishing investigation" in case_summaries

    def test_get_case_iocs(self):
        save_case("case-001", db_path=self.db_path)
        save_ioc("case-001", "ip", "10.0.0.1", db_path=self.db_path)
        save_ioc("case-001", "domain", "evil.com", db_path=self.db_path)
        iocs = get_case_iocs("case-001", self.db_path)
        assert len(iocs) == 2
