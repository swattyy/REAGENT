"""Investigation Coordinator — the brain of the agent system.

Takes an evidence file, detects its type, selects a playbook,
and drives the analysis step by step. Self-corrects when tools
return empty or error results.

Usage:
    coordinator = Coordinator(case_id="CASE-001")
    report = await coordinator.investigate("/tmp/evidence/memory.img")
    print(report.model_dump_json(indent=2))
"""
from __future__ import annotations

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


async def run_tool(tool_name: str, evidence_path: str, args: dict) -> dict:
    """Execute a forensic tool via the guardrails layer.

    Maps playbook tool names to actual safe_exec calls.
    """
    if tool_name == "volatility_run":
        exec_args = ["-q", "-f", evidence_path, args["plugin"]]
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

    else:
        raise ValueError(f"Unknown tool: {tool_name}")


class Coordinator:
    """Drives a forensic investigation from evidence to findings."""

    def __init__(self, case_id: str):
        self.case_id = case_id
        self.report = InvestigationReport(case_id=case_id)

    def _select_playbook(self, evidence_type: EvidenceType) -> list[dict]:
        """Select the analysis playbook for this evidence type."""
        playbook = PLAYBOOKS.get(evidence_type.value)
        if not playbook:
            raise ValueError(f"No playbook for evidence type: {evidence_type}")
        return playbook

    async def _run_step(self, step: dict, evidence_path: str, extra_args: dict | None = None) -> dict:
        """Execute a single playbook step with self-correction."""
        args = {**step["args"]}
        if extra_args:
            args.update(extra_args)

        result = await run_tool(step["tool"], evidence_path, args)

        self.report.log_tool_run(
            tool=step["tool"],
            args=args,
            result_summary=f"rc={result['return_code']}, stdout_len={len(result.get('stdout', ''))}",
        )

        tool_result = ToolResult(
            tool=step["tool"],
            args=args,
            stdout=result.get("stdout", ""),
            stderr=result.get("stderr", ""),
            return_code=result.get("return_code", -1),
        )

        if should_retry(tool_result):
            alt = get_alternative_approach(tool_result)
            if alt:
                correction = (
                    f"Step '{step['name']}' returned empty/error. "
                    f"Switching from {args.get('plugin', step['tool'])} "
                    f"to {alt['args'].get('plugin', alt['tool'])}"
                )
                self.report.log_self_correction(correction)

                result = await run_tool(alt["tool"], evidence_path, alt["args"])
                self.report.log_tool_run(
                    tool=alt["tool"],
                    args=alt["args"],
                    result_summary=f"rc={result['return_code']}, stdout_len={len(result.get('stdout', ''))} (self-corrected)",
                )

        return result

    def _extract_findings_from_psscan(self, stdout: str) -> list[Finding]:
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
                ))

            suspicious_names = [
                "subject_srv", "payload", "beacon", "mimikatz",
                "psexec", "meterpreter", "cobalt", "rar.exe", "rar ",
            ]
            for sn in suspicious_names:
                if sn.lower() in name.lower():
                    findings.append(Finding(
                        title=f"Suspicious process: {name}",
                        description=f"{name} (PID {pid}, PPID {ppid}) matches known-suspicious pattern '{sn}'",
                        confidence=Confidence.CONFIRMED if sn in ("mimikatz", "meterpreter", "cobalt") else Confidence.INFERRED,
                        tool_used="volatility_run",
                        tool_args={"plugin": "windows.psscan"},
                        raw_output=line,
                    ))

        return findings

    def _extract_findings_from_netscan(self, stdout: str, suspicious_pids: set[str]) -> list[Finding]:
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
                    ))
            except ValueError:
                pass

        return findings

    def _extract_findings_from_malfind(self, stdout: str) -> list[Finding]:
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
        ))
        return findings

    async def investigate(self, evidence_path: str) -> InvestigationReport:
        """Run a full investigation on an evidence file.

        Detects evidence type, selects playbook, executes steps,
        extracts findings, and returns a structured report.
        """
        evidence_type = detect_evidence_type(evidence_path)
        Evidence(path=evidence_path, evidence_type=evidence_type)

        playbook = self._select_playbook(evidence_type)
        suspicious_pids: set[str] = set()

        for step in playbook:
            try:
                result = await self._run_step(step, evidence_path)
                stdout = result.get("stdout", "")

                if step["tool"] == "volatility_run":
                    plugin = step["args"].get("plugin", "")

                    if plugin in ("windows.psscan", "windows.pslist", "windows.pstree"):
                        new_findings = self._extract_findings_from_psscan(stdout)
                        for f in new_findings:
                            self.report.add_finding(f)
                            if "PID" in f.description:
                                try:
                                    pid = f.description.split("PID ")[1].split(",")[0].strip(")")
                                    suspicious_pids.add(pid)
                                except (IndexError, ValueError):
                                    pass

                    elif plugin in ("windows.netscan", "windows.netstat"):
                        new_findings = self._extract_findings_from_netscan(stdout, suspicious_pids)
                        for f in new_findings:
                            self.report.add_finding(f)

                    elif plugin == "windows.malfind":
                        new_findings = self._extract_findings_from_malfind(stdout)
                        for f in new_findings:
                            self.report.add_finding(f)

            except Exception as e:
                self.report.errors.append(f"Step '{step['name']}' failed: {str(e)}")

        return self.report
