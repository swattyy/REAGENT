"""Pydantic models for investigation findings and reports."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class EvidenceType(str, Enum):
    MEMORY = "memory"
    DISK = "disk"
    NETWORK = "network"
    TIMELINE = "timeline"
    UNKNOWN = "unknown"


class Confidence(str, Enum):
    CONFIRMED = "confirmed"
    INFERRED = "inferred"
    UNCERTAIN = "uncertain"


class Evidence(BaseModel):
    path: str
    evidence_type: EvidenceType
    metadata: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    title: str
    description: str
    confidence: Confidence
    tool_used: str
    tool_args: dict[str, Any] = Field(default_factory=dict)
    raw_output: str = ""
    supporting_findings: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class InvestigationReport(BaseModel):
    case_id: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = Field(default_factory=list)
    tools_run: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    self_corrections: list[str] = Field(default_factory=list)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def log_tool_run(self, tool: str, args: dict, result_summary: str) -> None:
        self.tools_run.append({
            "tool": tool,
            "args": args,
            "result_summary": result_summary,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

    def log_self_correction(self, description: str) -> None:
        self.self_corrections.append(description)

    def summary(self) -> dict:
        by_confidence = {"confirmed": 0, "inferred": 0, "uncertain": 0}
        for f in self.findings:
            by_confidence[f.confidence.value] += 1
        return {
            **by_confidence,
            "total": len(self.findings),
            "tools_run": len(self.tools_run),
            "self_corrections": len(self.self_corrections),
            "errors": len(self.errors),
        }
