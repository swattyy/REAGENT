"""Pydantic models for investigation findings and reports."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class EvidenceType(str, Enum):
    MEMORY = "memory"
    DISK = "disk"
    NETWORK = "network"
    TIMELINE = "timeline"
    LOG = "log"
    REGISTRY = "registry"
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
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    title: str
    description: str
    confidence: Confidence
    tool_used: str
    tool_args: dict[str, Any] = Field(default_factory=dict)
    raw_output: str = ""
    supporting_findings: list[str] = Field(default_factory=list)
    mitre_attack: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ToolRun(BaseModel):
    """Structured record of a single tool execution."""
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    step_index: int = 0
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    result_summary: str = ""
    enriched_output: str = ""
    finding_ids: list[str] = Field(default_factory=list)
    retry_of: str | None = None
    retry_reason: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class SelfCorrection(BaseModel):
    """Structured record of a self-correction event."""
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    step_name: str
    original_tool: str
    original_args: dict[str, Any] = Field(default_factory=dict)
    corrected_tool: str
    corrected_args: dict[str, Any] = Field(default_factory=dict)
    reason: str
    tier: int = 1  # 1=format change, 2=fallback plugin, 3=alternative approach
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class InvestigationReport(BaseModel):
    investigation_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    case_id: str
    evidence_path: str = ""
    evidence_type: str = ""
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = None
    findings: list[Finding] = Field(default_factory=list)
    tools_run: list[ToolRun] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    self_corrections: list[SelfCorrection] = Field(default_factory=list)

    def add_finding(self, finding: Finding, tool_run_id: str | None = None) -> str:
        """Add a finding and optionally link it to the tool run that produced it."""
        self.findings.append(finding)
        if tool_run_id:
            for tr in self.tools_run:
                if tr.id == tool_run_id:
                    tr.finding_ids.append(finding.id)
                    break
        return finding.id

    def log_tool_run(
        self,
        tool: str,
        args: dict,
        result_summary: str,
        step_index: int = 0,
        retry_of: str | None = None,
        retry_reason: str | None = None,
    ) -> str:
        """Log a tool execution and return its ID for finding linkage."""
        run = ToolRun(
            step_index=step_index,
            tool=tool,
            args=args,
            result_summary=result_summary,
            retry_of=retry_of,
            retry_reason=retry_reason,
        )
        self.tools_run.append(run)
        return run.id

    def log_self_correction(
        self,
        step_name: str,
        original_tool: str,
        original_args: dict,
        corrected_tool: str,
        corrected_args: dict,
        reason: str,
        tier: int = 1,
    ) -> str:
        """Log a self-correction event and return its ID."""
        sc = SelfCorrection(
            step_name=step_name,
            original_tool=original_tool,
            original_args=original_args,
            corrected_tool=corrected_tool,
            corrected_args=corrected_args,
            reason=reason,
            tier=tier,
        )
        self.self_corrections.append(sc)
        return sc.id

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
