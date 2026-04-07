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
    extract_iocs_from_text,
    check_known_iocs,
    ingest_report,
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


class TestIOCExtraction:
    """Test automatic IOC extraction from free text."""

    def test_extract_ipv4(self):
        iocs = extract_iocs_from_text("Connected to 192.168.1.50 on port 443")
        types = {t for t, _ in iocs}
        values = {v for _, v in iocs}
        assert "ip" in types
        assert "192.168.1.50" in values

    def test_skip_loopback(self):
        iocs = extract_iocs_from_text("Listening on 127.0.0.1:8080")
        values = {v for _, v in iocs}
        assert "127.0.0.1" not in values

    def test_extract_domain(self):
        iocs = extract_iocs_from_text("DNS query for squirreldirectory.com from 10.0.0.5")
        types_vals = {(t, v) for t, v in iocs}
        assert ("domain", "squirreldirectory.com") in types_vals

    def test_extract_sha256(self):
        h = "a" * 64
        iocs = extract_iocs_from_text(f"Hash: {h}")
        assert ("sha256", h) in iocs

    def test_extract_md5(self):
        h = "d41d8cd98f00b204e9800998ecf8427e"
        iocs = extract_iocs_from_text(f"MD5: {h}")
        assert ("md5", h) in iocs

    def test_extract_email(self):
        iocs = extract_iocs_from_text("From: attacker@evil.com")
        values = {v for _, v in iocs}
        assert "attacker@evil.com" in values

    def test_extract_multiple_mixed(self):
        text = "C2 at 45.33.32.156, domain evil.xyz, hash " + "b" * 64
        iocs = extract_iocs_from_text(text)
        types = {t for t, _ in iocs}
        assert "ip" in types
        assert "domain" in types
        assert "sha256" in types

    def test_deduplication(self):
        text = "10.0.0.1 connected to 10.0.0.1 again at 10.0.0.1"
        iocs = extract_iocs_from_text(text)
        ip_iocs = [(t, v) for t, v in iocs if v == "10.0.0.1"]
        assert len(ip_iocs) == 1


class TestCheckKnownIOCs:
    """Test cross-case IOC correlation."""

    def setup_method(self):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        init_db(self.db_path)

    def teardown_method(self):
        os.unlink(self.db_path)

    def test_finds_prior_case_ioc(self):
        save_case("case-A", summary="Ransomware", db_path=self.db_path)
        save_ioc("case-A", "ip", "45.33.32.156", context="C2 server", db_path=self.db_path)

        hits = check_known_iocs(
            "Connection to 45.33.32.156 detected",
            exclude_case="case-B",
            db_path=self.db_path,
        )
        assert len(hits) >= 1
        assert hits[0]["prior_case"] == "case-A"
        assert hits[0]["value"] == "45.33.32.156"

    def test_excludes_current_case(self):
        save_case("case-A", db_path=self.db_path)
        save_ioc("case-A", "ip", "10.0.0.1", db_path=self.db_path)

        hits = check_known_iocs(
            "Found 10.0.0.1",
            exclude_case="case-A",
            db_path=self.db_path,
        )
        assert len(hits) == 0


class TestIngestReport:
    """Test bulk ingestion of investigation reports."""

    def setup_method(self):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        init_db(self.db_path)

    def teardown_method(self):
        os.unlink(self.db_path)

    def test_ingest_extracts_iocs_and_ttps(self):
        from agents.models import InvestigationReport, Finding, Confidence
        from datetime import datetime, timezone

        report = InvestigationReport(case_id="case-test")
        report.evidence_path = "/evidence/mem.raw"
        report.evidence_type = "memory"
        report.completed_at = datetime.now(timezone.utc)
        report.add_finding(Finding(
            title="C2 connection to 199.73.28.114",
            description="svchost.exe connected to 199.73.28.114:443",
            confidence=Confidence.CONFIRMED,
            tool_used="volatility_run",
            raw_output="199.73.28.114:443 ESTABLISHED",
            mitre_attack=["T1071", "T1055"],
        ))

        summary = ingest_report(report, self.db_path)
        assert summary["findings_saved"] == 1
        assert summary["iocs_extracted"] >= 1
        assert summary["ttps_saved"] == 2

        # Verify IOC was stored
        iocs = get_case_iocs("case-test", self.db_path)
        ip_iocs = [i for i in iocs if i["value"] == "199.73.28.114"]
        assert len(ip_iocs) >= 1

        # Verify TTPs were stored
        from core.knowledge_base import lookup_ttp
        t1071 = lookup_ttp("T1071", self.db_path)
        assert len(t1071) == 1
