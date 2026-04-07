"""Investigation Coordinator — the brain of the agent system.

Takes an evidence file, detects its type, selects a playbook,
and drives the analysis step by step. Self-corrects when tools
return empty or error results using a three-tier retry strategy.

Writes progress to cases/{case_id}/progress.json after each step
for crash recovery and persistent learning loop (Starter Idea #7).

Usage:
    coordinator = Coordinator(case_id="CASE-001")
    report = await coordinator.investigate("/tmp/evidence/memory.img")
    print(report.model_dump_json(indent=2))
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from agents.models import (
    Confidence,
    Evidence,
    EvidenceType,
    Finding,
    InvestigationReport,
)
from agents.playbooks import PLAYBOOKS
from core.evidence import detect_evidence_type
from core.self_correct import ToolResult, get_alternative_approach, should_retry
from mcp_server.guardrails import safe_exec


MAX_RETRIES_PER_STEP = 3


async def run_tool(tool_name: str, evidence_path: str, args: dict) -> dict:
    """Execute a forensic tool via the guardrails layer.

    Maps playbook tool names to actual safe_exec calls.
    """
    if tool_name == "volatility_run":
        exec_args = ["-q", "-f", evidence_path]
        fmt = args.get("output_format", "json")
        if fmt in ("json", "csv"):
            exec_args += ["-r", fmt]
        exec_args.append(args["plugin"])
        if args.get("pid"):
            exec_args += ["--pid", str(args["pid"])]
        return await safe_exec("vol", exec_args, timeout=600, evidence_files=[evidence_path], wsl_exec=False)

    elif tool_name == "disk_partitions":
        return await safe_exec("mmls", [evidence_path], evidence_files=[evidence_path], wsl_exec=False)

    elif tool_name == "disk_filesystem_info":
        offset = str(args.get("offset", 0))
        return await safe_exec("fsstat", ["-o", offset, evidence_path], evidence_files=[evidence_path], wsl_exec=False)

    elif tool_name == "disk_list_files":
        offset = str(args.get("offset", 0))
        exec_args = ["-o", offset]
        if args.get("recursive"):
            exec_args.append("-r")
        if args.get("deleted_only"):
            exec_args.append("-d")
        exec_args.append(evidence_path)
        return await safe_exec("fls", exec_args, evidence_files=[evidence_path], wsl_exec=False)

    elif tool_name == "disk_create_bodyfile":
        offset = str(args.get("offset", 0))
        mount = args.get("mount_point", "/")
        return await safe_exec("fls", ["-o", offset, "-r", "-m", mount, evidence_path], evidence_files=[evidence_path], timeout=600, wsl_exec=False)

    elif tool_name == "network_pcap_info":
        return await safe_exec("capinfos", [evidence_path], evidence_files=[evidence_path], wsl_exec=False)

    elif tool_name == "network_analyze_pcap":
        exec_args = ["-r", evidence_path]
        if args.get("json_output"):
            exec_args.append("LogAscii::use_json=T")
        return await safe_exec("zeek", exec_args, evidence_files=[evidence_path], timeout=600, wsl_exec=False)

    elif tool_name == "network_tshark_filter":
        exec_args = ["-r", evidence_path, "-Y", args["display_filter"], "-c", "1000"]
        if "fields" in args:
            exec_args += ["-T", "fields"]
            for f in args["fields"].split(","):
                exec_args += ["-e", f.strip()]
        return await safe_exec("tshark", exec_args, evidence_files=[evidence_path], wsl_exec=False)

    elif tool_name == "search_evidence_strings":
        # Tier 3 fallback — run strings search via safe_exec
        pattern = args.get("pattern", "")
        encoding = args.get("encoding", "both")
        grep_args = ["-a", "-i"]
        if args.get("regex"):
            grep_args.append("-P")
        else:
            grep_args.append("-F")
        grep_args += ["-m", "100", pattern, evidence_path]
        return await safe_exec("grep", grep_args, timeout=300, evidence_files=[evidence_path], wsl_exec=False)

    else:
        raise ValueError(f"Unknown tool: {tool_name}")


class Coordinator:
    """Drives a forensic investigation from evidence to findings."""

    def __init__(self, case_id: str, progress_dir: str | None = None):
        self.case_id = case_id
        self.report = InvestigationReport(case_id=case_id)
        self.progress_dir = progress_dir or os.path.join("cases", case_id)

    def _progress_path(self) -> str:
        return os.path.join(self.progress_dir, "progress.json")

    def _write_progress(self, step_index: int, step_name: str, status: str) -> None:
        """Write progress snapshot after each step for crash recovery."""
        os.makedirs(self.progress_dir, exist_ok=True)
        progress = {
            "investigation_id": self.report.investigation_id,
            "case_id": self.case_id,
            "evidence_path": self.report.evidence_path,
            "evidence_type": self.report.evidence_type,
            "current_step": step_index,
            "current_step_name": step_name,
            "status": status,
            "findings_count": len(self.report.findings),
            "tools_run_count": len(self.report.tools_run),
            "self_corrections_count": len(self.report.self_corrections),
            "errors_count": len(self.report.errors),
            "findings_summary": [
                {"id": f.id, "title": f.title, "confidence": f.confidence.value}
                for f in self.report.findings
            ],
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        with open(self._progress_path(), "w") as f:
            json.dump(progress, f, indent=2)

    def _select_playbook(self, evidence_type: EvidenceType) -> list[dict]:
        """Select the analysis playbook for this evidence type."""
        playbook = PLAYBOOKS.get(evidence_type.value)
        if not playbook:
            raise ValueError(f"No playbook for evidence type: {evidence_type}")
        return playbook

    async def _run_step_with_retries(
        self, step: dict, step_index: int, evidence_path: str, extra_args: dict | None = None,
    ) -> tuple[dict, str]:
        """Execute a playbook step with three-tier self-correction.

        Returns (result, tool_run_id) tuple.
        """
        args = {**step["args"]}
        if extra_args:
            args.update(extra_args)

        # First attempt
        result = await run_tool(step["tool"], evidence_path, args)
        tool_run_id = self.report.log_tool_run(
            tool=step["tool"],
            args=args,
            result_summary=f"rc={result['return_code']}, stdout_len={len(result.get('stdout', ''))}",
            step_index=step_index,
        )

        tool_result = ToolResult(
            tool=step["tool"],
            args=args,
            stdout=result.get("stdout", ""),
            stderr=result.get("stderr", ""),
            return_code=result.get("return_code", -1),
            retry_tier=0,
        )

        # Retry loop — up to MAX_RETRIES_PER_STEP tiers
        retry_count = 0
        while retry_count < MAX_RETRIES_PER_STEP:
            needs_retry, reason = should_retry(tool_result)
            if not needs_retry:
                break

            alt = get_alternative_approach(tool_result)
            if not alt:
                break

            retry_count += 1
            tier = alt.get("tier", retry_count)

            self.report.log_self_correction(
                step_name=step["name"],
                original_tool=tool_result.tool,
                original_args=tool_result.args,
                corrected_tool=alt["tool"],
                corrected_args=alt["args"],
                reason=f"{reason} — {alt['reason']}",
                tier=tier,
            )

            result = await run_tool(alt["tool"], evidence_path, alt["args"])
            prev_run_id = tool_run_id
            tool_run_id = self.report.log_tool_run(
                tool=alt["tool"],
                args=alt["args"],
                result_summary=f"rc={result['return_code']}, stdout_len={len(result.get('stdout', ''))} (tier {tier} retry)",
                step_index=step_index,
                retry_of=prev_run_id,
                retry_reason=alt["reason"],
            )

            tool_result = ToolResult(
                tool=alt["tool"],
                args=alt["args"],
                stdout=result.get("stdout", ""),
                stderr=result.get("stderr", ""),
                return_code=result.get("return_code", -1),
                retry_tier=tier,
            )

        return result, tool_run_id

    def _extract_findings_from_psscan(self, stdout: str, tool_run_id: str) -> list[Finding]:
        """Parse psscan output and flag suspicious processes."""
        findings = []
        lines = [l for l in stdout.strip().split("\n") if l.strip()]
        if len(lines) <= 1:
            return findings

        for line in lines[1:]:
            parts = line.split("\t")
            if len(parts) < 8:
                continue

            pid, ppid, name = parts[0].strip(), parts[1].strip(), parts[2].strip()
            wow64 = parts[7].strip() if len(parts) > 7 else ""

            if wow64 == "True" and name not in ("", "System"):
                findings.append(Finding(
                    title=f"32-bit process on 64-bit system: {name}",
                    description=f"{name} (PID {pid}, PPID {ppid}) running as WoW64. Could indicate malware compiled for x86.",
                    confidence=Confidence.INFERRED,
                    tool_used="volatility_run",
                    tool_args={"plugin": "windows.psscan"},
                    raw_output=line,
                    mitre_attack=["T1055"],
                ))

            suspicious_names = [
                "subject_srv", "payload", "beacon", "mimikatz",
                "psexec", "meterpreter", "cobalt", "rar.exe", "rar ",
            ]
            for sn in suspicious_names:
                if sn.lower() in name.lower():
                    mitre = []
                    if sn in ("mimikatz",):
                        mitre = ["T1003"]
                    elif sn in ("meterpreter", "cobalt", "beacon"):
                        mitre = ["T1059", "T1071"]
                    elif sn in ("psexec",):
                        mitre = ["T1569.002", "T1021.002"]
                    findings.append(Finding(
                        title=f"Suspicious process: {name}",
                        description=f"{name} (PID {pid}, PPID {ppid}) matches known-suspicious pattern '{sn}'",
                        confidence=Confidence.CONFIRMED if sn in ("mimikatz", "meterpreter", "cobalt") else Confidence.INFERRED,
                        tool_used="volatility_run",
                        tool_args={"plugin": "windows.psscan"},
                        raw_output=line,
                        mitre_attack=mitre,
                    ))

        return findings

    def _extract_findings_from_netscan(self, stdout: str, suspicious_pids: set[str], tool_run_id: str) -> list[Finding]:
        """Parse netscan output and flag suspicious connections."""
        findings = []
        lines = [l for l in stdout.strip().split("\n") if l.strip()]
        if len(lines) <= 1:
            return findings

        for line in lines[1:]:
            parts = line.split("\t")
            if len(parts) < 9:
                continue

            foreign_addr = parts[3].strip() if len(parts) > 3 else ""
            foreign_port = parts[4].strip() if len(parts) > 4 else ""
            state = parts[5].strip() if len(parts) > 5 else ""
            pid = parts[6].strip() if len(parts) > 6 else ""
            owner = parts[7].strip() if len(parts) > 7 else ""

            if pid in suspicious_pids:
                findings.append(Finding(
                    title=f"Network connection from suspicious process: {owner}",
                    description=f"{owner} (PID {pid}) connected to {foreign_addr}:{foreign_port} ({state})",
                    confidence=Confidence.CONFIRMED,
                    tool_used="volatility_run",
                    tool_args={"plugin": "windows.netscan"},
                    raw_output=line,
                    mitre_attack=["T1071"],
                ))

            try:
                fp = int(foreign_port)
                well_known = {0, 80, 443, 445, 135, 139, 389, 636, 53, 88, 3389, 5985, 5986}
                if fp not in well_known and foreign_addr not in ("*", "0.0.0.0", "::"):
                    findings.append(Finding(
                        title=f"Connection on unusual port: {foreign_addr}:{foreign_port}",
                        description=f"{owner} (PID {pid}) connected to {foreign_addr}:{foreign_port}",
                        confidence=Confidence.UNCERTAIN,
                        tool_used="volatility_run",
                        tool_args={"plugin": "windows.netscan"},
                        raw_output=line,
                        mitre_attack=["T1571"],
                    ))
            except ValueError:
                pass

        return findings

    def _extract_findings_from_malfind(self, stdout: str, tool_run_id: str) -> list[Finding]:
        """Parse malfind output. Any result is a high-confidence indicator."""
        findings = []
        stdout = stdout.strip()
        if not stdout or len(stdout.split("\n")) <= 1:
            return findings

        findings.append(Finding(
            title="Injected code detected by malfind",
            description="Volatility malfind found executable code injected into process memory. This is a strong malware indicator.",
            confidence=Confidence.CONFIRMED,
            tool_used="volatility_run",
            tool_args={"plugin": "windows.malfind"},
            raw_output=stdout[:2000],
            mitre_attack=["T1055"],
        ))
        return findings

    async def investigate(self, evidence_path: str) -> InvestigationReport:
        """Run a full investigation on an evidence file.

        Detects evidence type, selects playbook, executes steps,
        extracts findings, and returns a structured report.
        """
        evidence_type = detect_evidence_type(evidence_path)
        Evidence(path=evidence_path, evidence_type=evidence_type)

        self.report.evidence_path = evidence_path
        self.report.evidence_type = evidence_type.value

        playbook = self._select_playbook(evidence_type)
        suspicious_pids: set[str] = set()

        self._write_progress(0, "starting", "in_progress")

        for step_index, step in enumerate(playbook):
            try:
                self._write_progress(step_index, step["name"], "in_progress")

                result, tool_run_id = await self._run_step_with_retries(
                    step, step_index, evidence_path,
                )
                stdout = result.get("stdout", "")

                if step["tool"] == "volatility_run":
                    plugin = step["args"].get("plugin", "")

                    if plugin in ("windows.psscan", "windows.pslist", "windows.pstree"):
                        new_findings = self._extract_findings_from_psscan(stdout, tool_run_id)
                        for f in new_findings:
                            self.report.add_finding(f, tool_run_id=tool_run_id)
                            if "PID" in f.description:
                                try:
                                    pid = f.description.split("PID ")[1].split(",")[0].strip(")")
                                    suspicious_pids.add(pid)
                                except (IndexError, ValueError):
                                    pass

                    elif plugin in ("windows.netscan", "windows.netstat"):
                        new_findings = self._extract_findings_from_netscan(stdout, suspicious_pids, tool_run_id)
                        for f in new_findings:
                            self.report.add_finding(f, tool_run_id=tool_run_id)

                    elif plugin == "windows.malfind":
                        new_findings = self._extract_findings_from_malfind(stdout, tool_run_id)
                        for f in new_findings:
                            self.report.add_finding(f, tool_run_id=tool_run_id)

                self._write_progress(step_index, step["name"], "completed")

            except Exception as e:
                self.report.errors.append(f"Step '{step['name']}' failed: {str(e)}")
                self._write_progress(step_index, step["name"], "error")

        self.report.completed_at = datetime.now(timezone.utc)
        self._write_progress(len(playbook), "complete", "completed")

        return self.report
