"""Tests for CLI output persistence."""
from __future__ import annotations

import pytest

from agents.models import InvestigationReport
from agents.cli import main


class FakeCoordinator:
    def __init__(self, case_id: str):
        self.case_id = case_id
        self.cross_case_hits = []
        self.kb_summary = None

    async def investigate(self, evidence_path: str) -> InvestigationReport:
        report = InvestigationReport(case_id=self.case_id)
        report.evidence_path = evidence_path
        report.evidence_type = "network"
        return report


@pytest.mark.asyncio
async def test_main_writes_case_artifacts(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("agents.cli.Coordinator", FakeCoordinator)

    await main("/evidence/http.cap", "SMOKE-001", "text")

    case_dir = tmp_path / "cases" / "SMOKE-001"
    report_json = case_dir / "report.json"
    report_text = case_dir / "report.txt"

    assert report_json.exists()
    assert report_text.exists()
    assert '"case_id": "SMOKE-001"' in report_json.read_text(encoding="utf-8")
    assert "INVESTIGATION REPORT: SMOKE-001" in report_text.read_text(encoding="utf-8")
