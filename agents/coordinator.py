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
import re
import time
from datetime import datetime, timezone

from agents.models import (
    Confidence,
    Evidence,
    EvidenceType,
    Finding,
    InvestigationReport,
)
from agents.forensic_knowledge import enrich_tool_response
from agents.playbooks import PLAYBOOKS
from core.evidence import detect_evidence_type
from core.ewf import ensure_raw, is_ewf
from core.knowledge_base import check_known_iocs, ingest_report, init_db
from core.live_emitter import record_finding as live_record_finding, reset_live_findings
from core.self_correct import ToolResult, get_alternative_approach, should_retry
from core.tool_dispatch import run_tool
from mcp_server.guardrails import get_audit_logger

COMPLETION_PROMISE = "<promise>TASK_COMPLETE</promise>"


MAX_RETRIES_PER_STEP = 3


class Coordinator:
    """Drives a forensic investigation from evidence to findings."""

    # Tools to skip when ewfmount has failed on an .E01 evidence file. These
    # are all TSK binaries that would otherwise crawl through a broken FUSE
    # view and emit cryptic libewf errors for every step.
    _DISK_TOOLS = {
        "disk_partitions",
        "disk_filesystem_info",
        "disk_list_files",
        "disk_create_bodyfile",
    }

    def __init__(self, case_id: str, progress_dir: str | None = None):
        self.case_id = case_id
        self.report = InvestigationReport(case_id=case_id)
        self.progress_dir = progress_dir or os.path.join("cases", case_id)
        self.cross_case_hits: list[dict] = []
        self.kb_summary: dict | None = None
        # Set by `investigate()` when ewfmount fails on an .E01 — tells the
        # main playbook loop to skip TSK steps rather than silently running
        # them against a broken FUSE view.
        self._disk_tools_unavailable = False

    def _kb_check_logged(self, text: str) -> list[dict]:
        """Call `check_known_iocs` and log the call to the audit trail.

        The coordinator calls `check_known_iocs` directly (rather than
        through the MCP `kb_lookup_ioc` tool), so without this the audit
        log has no record of KB lookups. Emitting a synthetic entry keeps
        the finding→tool traceability story honest.
        """
        try:
            hits = check_known_iocs(text, exclude_case=self.case_id)
        except Exception:
            return []
        try:
            get_audit_logger().log({
                "event": "kb_lookup",
                "case_id": self.case_id,
                "query_preview": text[:200],
                "hits": len(hits),
            })
        except Exception:
            pass
        return hits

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
        self,
        step: dict,
        step_index: int,
        evidence_path: str,
        extra_args: dict | None = None,
        hash_path: str | None = None,
    ) -> tuple[dict, str]:
        """Execute a playbook step with three-tier self-correction.

        Returns (result, tool_run_id) tuple.
        """
        args = {**step["args"]}
        if extra_args:
            args.update(extra_args)

        # First attempt
        result = await run_tool(step["tool"], evidence_path, args, hash_path=hash_path)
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

            result = await run_tool(alt["tool"], evidence_path, alt["args"], hash_path=hash_path)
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

    # Known-legitimate 32-bit vendor agents on 64-bit Windows. The EPROCESS
    # ImageFileName is truncated to 15 chars, so long names appear clipped.
    _VENDOR_WOW64_ALLOWLIST = {
        "armsvc.exe",        # Adobe Acrobat Updater
        "hipmgmt.exe",       # McAfee Host IPS
        "vstskmgr.exe",      # McAfee VirusScan task manager
        "mfeann.exe",        # McAfee announcer
        "mfevtps.exe",       # McAfee Event Parsing Server
        "mcsacore.exe",      # McAfee Security Agent Core
        "macompatsvc.ex",    # McAfee compatibility svc (truncated)
        "macompatsvc.exe",
        "mfemactl.exe",      # McAfee management control
        "mcshield.exe",      # McAfee on-access scanner
        "mctray.exe",        # McAfee tray
        "udateru i.exe",
        "udaterui.exe",      # McAfee updater UI
        "naprdmgr.exe",      # McAfee agent
        "frameworkservi",    # McAfee framework (truncated)
        "frameworkservice.exe",
        "f-response-ent",    # F-Response enterprise (forensic acquisition, truncated)
        "f-response-tac",    # F-Response tactical (truncated)
    }

    # EPROCESS ImageFileName is an ASCII char[15] field. Anything with
    # non-printable bytes, embedded '=' or unparseable PID/PPID came from
    # a corrupt pool decode, not a real process — drop the whole row.
    _PRINTABLE_NAME = re.compile(r"^[A-Za-z0-9._\- ]+$")
    # Windows PIDs are DWORDs but are recycled from a small pool. In
    # practice the kernel keeps them well below 100k, and anything in the
    # billions is a pointer leaking out of a bad EPROCESS decode.
    _MAX_SANE_PID = 1_000_000

    def _psscan_row_is_sane(self, pid: str, ppid: str, name: str) -> bool:
        try:
            pid_i = int(pid)
            ppid_i = int(ppid)
        except ValueError:
            return False
        if pid_i < 0 or pid_i > self._MAX_SANE_PID:
            return False
        if ppid_i < 0 or ppid_i > self._MAX_SANE_PID:
            return False
        if not name or len(name) > 15:
            return False
        return bool(self._PRINTABLE_NAME.match(name))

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
            if not self._psscan_row_is_sane(pid, ppid, name):
                continue
            wow64 = parts[7].strip() if len(parts) > 7 else ""
            vendor_ok = name.lower() in self._VENDOR_WOW64_ALLOWLIST

            if wow64 == "True" and name not in ("", "System") and not vendor_ok:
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
        """Parse malfind output. Any data row is a high-confidence indicator.

        Volatility 3 always emits a banner line ("Volatility 3 Framework ...")
        plus a TSV header row even when there are zero results, so a simple
        line-count check isn't enough — we have to look for a row that starts
        with a numeric PID.
        """
        findings = []
        data_rows = [
            line for line in stdout.splitlines()
            if line and line.split("\t", 1)[0].strip().isdigit()
        ]
        if not data_rows:
            return findings

        # Pull unique (PID, process) pairs so the KB's IOC extractor can
        # pick them up. The KB only scans description + raw_output, so we
        # embed the list in description in a grep-friendly form.
        affected: dict[str, str] = {}
        mz_hits: set[str] = set()
        for row in data_rows:
            parts = row.split("\t")
            if len(parts) < 2:
                continue
            pid, name = parts[0].strip(), parts[1].strip()
            if pid and name and pid not in affected:
                affected[pid] = name
            # Notes column (index 9 in Vol3 malfind TSV) carries "MZ header"
            # on actual injected PE payloads vs plain RWX shellcode.
            if len(parts) > 9 and "MZ header" in parts[9]:
                mz_hits.add(pid)

        process_list = ", ".join(
            f"{name} (PID {pid})" for pid, name in sorted(affected.items(), key=lambda x: int(x[0]))
        )
        mz_note = ""
        if mz_hits:
            mz_names = ", ".join(
                f"{affected[pid]} (PID {pid})" for pid in sorted(mz_hits, key=int) if pid in affected
            )
            mz_note = f" MZ-header hits (injected PE): {mz_names}."

        findings.append(Finding(
            title="Injected code detected by malfind",
            description=(
                f"Volatility malfind found executable code injected into process memory "
                f"({len(data_rows)} region(s) across {len(affected)} process(es)). "
                f"Affected processes: {process_list}.{mz_note} "
                f"This is a strong malware indicator."
            ),
            confidence=Confidence.CONFIRMED,
            tool_used="volatility_run",
            tool_args={"plugin": "windows.malfind"},
            raw_output="\n".join(data_rows)[:4000],
            mitre_attack=["T1055"],
        ))
        return findings

    # ------------------------------------------------------------------
    # Disk finding extractors
    # ------------------------------------------------------------------

    _SUSPICIOUS_PATHS = re.compile(
        r"(?i)([/\\]temp[/\\]|[/\\]tmp[/\\]|[/\\]appdata[/\\]local[/\\]temp[/\\]|[/\\]programdata[/\\]|"
        r"[/\\]recycle|[/\\]windows[/\\]fonts[/\\]|[/\\]perflogs[/\\]|/dev/shm/)",
    )
    _SUSPICIOUS_EXTS = re.compile(
        r"(?i)\.(exe|dll|ps1|bat|cmd|vbs|js|hta|scr|com|pif|msi|jar|py|sh)$",
    )
    _STAGING_EXTS = re.compile(r"(?i)\.(rar|zip|7z|tar|gz|cab)$")
    _DOUBLE_EXT = re.compile(r"(?i)\.\w{2,5}\.(exe|scr|com|pif|bat|cmd)$")

    # Paths to exclude from disk-finding heuristics. These are all sources of
    # legitimate churn on a normal Windows system — an attacker dropping
    # executables in WinSxS or the Windows Installer cache would be bizarre,
    # and the noise drowns real leads in the report. If a case specifically
    # needs to look inside these paths, that's a targeted follow-up, not a
    # blanket heuristic.
    _EXCLUDE_PATHS = re.compile(
        r"(?i)("
        r"\$OrphanFiles[/\\]|"           # TSK bucket for orphan inodes (SxS cleanup)
        r"[/\\]WinSxS[/\\]|"             # Windows side-by-side component store
        r"[/\\]Windows[/\\]Installer[/\\]|"  # MSI installer cache
        r"[/\\]SoftwareDistribution[/\\]|"   # Windows Update download cache
        r"[/\\]Microsoft[/\\]Windows Defender[/\\]|"
        r"[/\\]Microsoft\.NET[/\\]|"
        r"[/\\]assembly[/\\]"            # .NET GAC
        r")",
    )

    # Cap findings per extractor so a regression in the heuristics can't
    # flood the report with 3000+ false positives. Analysts can't read
    # reports that long anyway. The coordinator will add a single summary
    # finding noting the truncation.
    _MAX_FINDINGS_PER_EXTRACTOR = 100

    # When 5+ suspicious files share a parent directory, they are almost
    # always a single operation (DISM extraction, installer staging, update
    # download) rather than N independent attacker actions. Collapsing into
    # one directory-level finding keeps the signal (the dir itself) while
    # killing the noise (N per-file findings).
    _CLUSTER_THRESHOLD = 5

    # Regex to pull the parent directory out of an fls line. fls output looks
    # like:  r/r * 12345-128-1:\tUsers/alice/AppData/Local/Temp/foo/bar.exe
    # Some TSK builds emit the delete marker first ("* r/r 12345:\tfile.exe"),
    # so we accept either ordering before the inode field.
    # The inode-prefix guard (`r/r`, `d/d`, etc., optionally followed by `*`
    # for deleted) filters out banner lines, warnings, and malformed rows so
    # a stray `\t` in a log message doesn't get parsed as a path.
    _FLS_ROW_RE = re.compile(
        r"^(?:\*\s+)?[rdb\-]/[rdb\-]\s+(?:\*\s+)?[0-9][0-9\-]*\s*:\s*\t(.+)$",
    )

    def _fls_path(self, line: str) -> str | None:
        """Return the path portion of an fls row, or None if malformed."""
        m = self._FLS_ROW_RE.match(line.strip())
        if not m:
            return None
        return m.group(1).replace("\\", "/").split(":", 1)[0]

    def _parent_dir(self, line: str) -> str | None:
        """Extract the parent directory from an fls output line."""
        path = self._fls_path(line)
        if path is None:
            return None
        parent, _, _ = path.rpartition("/")
        return parent or None

    def _basename(self, line: str) -> str | None:
        """Extract the filename from an fls output line."""
        path = self._fls_path(line)
        if path is None:
            return None
        return path.rpartition("/")[2] or None

    def _cluster_or_emit(
        self,
        findings: list[Finding],
        category: str,
        tool_used: str,
        mitre: list[str],
        tool_args: dict | None = None,
    ) -> list[Finding]:
        """Compress noise with two clustering passes:

        1. By basename — catches the "same filename replicated across N
           installer/version dirs" pattern (e.g. 14× `ui-strings.js` in an
           Adobe Creative Cloud staging tree).
        2. By parent directory — catches the "single operation dropping N
           files in one dir" pattern (e.g. 116 DISM DLLs in a Windows Temp
           GUID directory).

        Clusters of >= 5 collapse into one finding; everything else passes
        through unchanged. Preserves signal (the cluster's existence) while
        killing per-file noise.
        """
        if not findings:
            return findings

        # Pass 1: cluster by basename
        by_name: dict[str, list[Finding]] = {}
        pass1_out: list[Finding] = []
        name_order: list[str] = []
        for f in findings:
            name = self._basename(f.raw_output)
            if name is None:
                pass1_out.append(f)
                continue
            if name not in by_name:
                by_name[name] = []
                name_order.append(name)
            by_name[name].append(f)

        for name in name_order:
            group = by_name[name]
            if len(group) < self._CLUSTER_THRESHOLD:
                pass1_out.extend(group)
                continue
            sample_dirs = []
            for f in group[:3]:
                parent = self._parent_dir(f.raw_output) or "<unknown>"
                sample_dirs.append(parent)
            pass1_out.append(Finding(
                title=f"{category}: {len(group)} copies of {name} across dirs",
                description=(
                    f"{len(group)} suspicious files named '{name}' found in "
                    f"different parent dirs — likely one file replicated by "
                    f"a versioned installer or staging tree. Sample dirs: "
                    f"{', '.join(sample_dirs)}"
                    f"{'...' if len(group) > 3 else ''}"
                ),
                confidence=Confidence.UNCERTAIN,
                tool_used=tool_used,
                tool_args=tool_args or {},
                raw_output=group[0].raw_output,
                mitre_attack=mitre,
            ))

        # Pass 2: cluster remaining findings by parent directory
        by_dir: dict[str, list[Finding]] = {}
        loose: list[Finding] = []
        dir_order: list[str] = []
        for f in pass1_out:
            # Don't re-cluster cluster summaries from pass 1.
            if f.title.startswith(f"{category}:"):
                loose.append(f)
                continue
            parent = self._parent_dir(f.raw_output)
            if parent is None:
                loose.append(f)
                continue
            if parent not in by_dir:
                by_dir[parent] = []
                dir_order.append(parent)
            by_dir[parent].append(f)

        out: list[Finding] = list(loose)
        for parent in dir_order:
            group = by_dir[parent]
            if len(group) < self._CLUSTER_THRESHOLD:
                out.extend(group)
                continue
            sample_names = []
            for f in group[:3]:
                sample_names.append(self._basename(f.raw_output) or "?")
            out.append(Finding(
                title=f"{category}: {len(group)} files clustered in {parent}",
                description=(
                    f"{len(group)} suspicious files share parent dir '{parent}'. "
                    f"Likely a single operation (DISM extraction, installer "
                    f"staging, update download). Sample: {', '.join(sample_names)}"
                    f"{'...' if len(group) > 3 else ''}"
                ),
                confidence=Confidence.UNCERTAIN,
                tool_used=tool_used,
                tool_args=tool_args or {},
                raw_output=group[0].raw_output,
                mitre_attack=mitre,
            ))
        return out

    def _cap_and_summarize(
        self,
        findings: list[Finding],
        category: str,
        tool_used: str,
        tool_args: dict | None = None,
    ) -> list[Finding]:
        """Cap a finding list and append a truncation-summary finding if hit."""
        if len(findings) <= self._MAX_FINDINGS_PER_EXTRACTOR:
            return findings
        truncated_count = len(findings) - self._MAX_FINDINGS_PER_EXTRACTOR
        capped = findings[: self._MAX_FINDINGS_PER_EXTRACTOR]
        capped.append(Finding(
            title=f"{category}: {truncated_count} additional matches truncated",
            description=(
                f"Extractor capped at {self._MAX_FINDINGS_PER_EXTRACTOR} "
                f"findings. {truncated_count} more matches were suppressed. "
                f"Re-run with tighter filters if this category is the lead."
            ),
            confidence=Confidence.UNCERTAIN,
            tool_used=tool_used,
            tool_args=tool_args or {},
            raw_output="",
            mitre_attack=[],
        ))
        return capped

    def _extract_findings_from_disk_files(self, stdout: str, tool_run_id: str) -> list[Finding]:
        """Parse fls output and flag suspicious file paths."""
        suspicious_path_findings: list[Finding] = []
        double_ext_findings: list[Finding] = []
        staging_findings: list[Finding] = []
        user_path = re.compile(r"(?i)(?:^|[/\\])(Users|home)(?:[/\\])")

        for line in stdout.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            path = self._fls_path(line) or line

            # Skip well-known noise paths before any other checks.
            if self._EXCLUDE_PATHS.search(path):
                continue

            # Deleted file flag
            is_deleted = line.startswith("*") or "* " in line[:5]

            # Check for suspicious locations + executables
            if self._SUSPICIOUS_PATHS.search(path) and self._SUSPICIOUS_EXTS.search(path):
                suspicious_path_findings.append(Finding(
                    title=f"Executable in suspicious path{' (DELETED)' if is_deleted else ''}",
                    description=line.strip(),
                    confidence=Confidence.INFERRED,
                    tool_used="disk_list_files",
                    raw_output=line,
                    mitre_attack=["T1059"],
                ))

            # Double extensions — only meaningful in user-writable locations.
            # System paths legitimately have names like 'Microsoft.NET.exe'.
            if self._DOUBLE_EXT.search(path) and (
                self._SUSPICIOUS_PATHS.search(path)
                or user_path.search(path)
            ):
                double_ext_findings.append(Finding(
                    title=f"Double extension file{' (DELETED)' if is_deleted else ''}",
                    description=f"Possible masquerading: {line.strip()}",
                    confidence=Confidence.INFERRED,
                    tool_used="disk_list_files",
                    raw_output=line,
                    mitre_attack=["T1036.007"],
                ))

            # Data staging archives in user dirs
            if self._STAGING_EXTS.search(path) and user_path.search(path):
                staging_findings.append(Finding(
                    title=f"Archive in user directory{' (DELETED)' if is_deleted else ''}",
                    description=f"Possible data staging: {line.strip()}",
                    confidence=Confidence.UNCERTAIN,
                    tool_used="disk_list_files",
                    raw_output=line,
                    mitre_attack=["T1074.001"],
                ))

        suspicious_path_findings = self._cluster_or_emit(
            suspicious_path_findings,
            "Executables in suspicious paths",
            "disk_list_files", ["T1059"],
        )
        double_ext_findings = self._cluster_or_emit(
            double_ext_findings,
            "Double-extension files",
            "disk_list_files", ["T1036.007"],
        )
        staging_findings = self._cluster_or_emit(
            staging_findings,
            "Archives in user dirs",
            "disk_list_files", ["T1074.001"],
        )

        findings: list[Finding] = []
        findings += self._cap_and_summarize(
            suspicious_path_findings, "Executables in suspicious paths", "disk_list_files",
        )
        findings += self._cap_and_summarize(
            double_ext_findings, "Double-extension files", "disk_list_files",
        )
        findings += self._cap_and_summarize(
            staging_findings, "Archives in user dirs", "disk_list_files",
        )
        return findings

    def _extract_findings_from_deleted_files(self, stdout: str, tool_run_id: str) -> list[Finding]:
        """Flag deleted executables and archives.

        Same path discipline as the active-file extractor: only consider
        files in attacker-writable locations (Temp, AppData, ProgramData,
        user dirs). Without this gate the extractor flags thousands of
        normal WinSxS / Windows Update orphan inodes as 'deleted executable'
        on every run.
        """
        exe_findings: list[Finding] = []
        archive_findings: list[Finding] = []
        user_path = re.compile(r"(?i)(?:^|[/\\])(Users|home)(?:[/\\])")

        for line in stdout.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            path = self._fls_path(line) or line
            filename = (
                path.replace("\\", "/").rpartition("/")[2]
                if path else line
            ) or path

            # Exclude Windows component store / update churn.
            if self._EXCLUDE_PATHS.search(path):
                continue

            # Attackers drop & delete from user-writable / suspicious paths,
            # not from C:\Windows\WinSxS. Bare orphan filenames are still
            # worth flagging because fls often loses the parent directory for
            # deleted entries.
            in_interesting_path = (
                self._SUSPICIOUS_PATHS.search(path)
                or user_path.search(path)
                or "/" not in path.replace("\\", "/")
            )
            if not in_interesting_path:
                continue

            if self._SUSPICIOUS_EXTS.search(path):
                exe_findings.append(Finding(
                    title=f"Deleted executable: {filename}",
                    description=f"Deleted file may contain malware or attacker tools: {line}",
                    confidence=Confidence.INFERRED,
                    tool_used="disk_list_files",
                    tool_args={"deleted_only": True},
                    raw_output=line,
                    mitre_attack=["T1070.004"],
                ))
            if self._STAGING_EXTS.search(path):
                archive_findings.append(Finding(
                    title=f"Deleted archive: {filename}",
                    description=f"Deleted archive may indicate data staging/exfiltration cleanup: {line}",
                    confidence=Confidence.UNCERTAIN,
                    tool_used="disk_list_files",
                    tool_args={"deleted_only": True},
                    raw_output=line,
                    mitre_attack=["T1070.004", "T1074.001"],
                ))

        exe_findings = self._cluster_or_emit(
            exe_findings,
            "Deleted executables",
            "disk_list_files", ["T1070.004"],
            tool_args={"deleted_only": True},
        )
        archive_findings = self._cluster_or_emit(
            archive_findings,
            "Deleted archives",
            "disk_list_files", ["T1070.004", "T1074.001"],
            tool_args={"deleted_only": True},
        )

        findings: list[Finding] = []
        findings += self._cap_and_summarize(
            exe_findings, "Deleted executables", "disk_list_files",
            tool_args={"deleted_only": True},
        )
        findings += self._cap_and_summarize(
            archive_findings, "Deleted archives", "disk_list_files",
            tool_args={"deleted_only": True},
        )
        return findings

    # ------------------------------------------------------------------
    # Network finding extractors
    # ------------------------------------------------------------------

    _DGA_PATTERN = re.compile(r"^[a-z0-9]{15,}\.(com|net|org|info|biz|xyz|top|tk|pw|cc)$", re.IGNORECASE)
    _SUSPICIOUS_TLDS = re.compile(r"\.(tk|pw|cc|top|xyz|club|work|date|bid|stream|gdn)$", re.IGNORECASE)

    def _extract_findings_from_dns(self, stdout: str, tool_run_id: str) -> list[Finding]:
        """Parse DNS query output and flag DGA/tunneling indicators."""
        findings = []
        seen_domains = set()
        for line in stdout.strip().split("\n"):
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            domain = parts[1].strip() if len(parts) > 1 else ""
            qtype = parts[2].strip() if len(parts) > 2 else ""
            if not domain or domain in seen_domains:
                continue
            seen_domains.add(domain)

            # DGA detection — long random-looking domain
            if self._DGA_PATTERN.match(domain):
                findings.append(Finding(
                    title=f"Possible DGA domain: {domain}",
                    description=f"High-entropy domain queried from {parts[0].strip()}",
                    confidence=Confidence.INFERRED,
                    tool_used="network_dns_queries",
                    raw_output=line,
                    mitre_attack=["T1568.002"],
                ))

            # Suspicious TLD
            elif self._SUSPICIOUS_TLDS.search(domain):
                findings.append(Finding(
                    title=f"Query to suspicious TLD: {domain}",
                    description=f"Domain with suspicious TLD queried from {parts[0].strip()}",
                    confidence=Confidence.UNCERTAIN,
                    tool_used="network_dns_queries",
                    raw_output=line,
                    mitre_attack=["T1071.004"],
                ))

            # DNS TXT queries — tunneling indicator
            if qtype in ("16", "TXT"):
                findings.append(Finding(
                    title=f"DNS TXT query: {domain}",
                    description=f"TXT record query may indicate DNS tunneling from {parts[0].strip()}",
                    confidence=Confidence.INFERRED,
                    tool_used="network_dns_queries",
                    raw_output=line,
                    mitre_attack=["T1071.004"],
                ))

        return findings

    _SUSPICIOUS_UAS = re.compile(
        r"(?i)(mozilla/4\.0\s*$|msie\s+[567]\.|python-requests|curl/|wget/|"
        r"powershell|java/|go-http-client|meterpreter|cobalt)",
    )

    def _extract_findings_from_http(self, stdout: str, tool_run_id: str) -> list[Finding]:
        """Parse HTTP traffic and flag C2/exfil indicators."""
        findings = []
        for line in stdout.strip().split("\n"):
            parts = line.split("\t")
            if len(parts) < 4:
                continue
            src_ip = parts[0].strip()
            dst_ip = parts[1].strip() if len(parts) > 1 else ""
            method = parts[2].strip() if len(parts) > 2 else ""
            host = parts[3].strip() if len(parts) > 3 else ""
            uri = parts[4].strip() if len(parts) > 4 else ""
            ua = parts[5].strip() if len(parts) > 5 else ""

            # Suspicious User-Agent
            if ua and self._SUSPICIOUS_UAS.search(ua):
                findings.append(Finding(
                    title=f"Suspicious User-Agent to {host}",
                    description=f"{src_ip} → {dst_ip} {method} {host}{uri} UA: {ua[:100]}",
                    confidence=Confidence.INFERRED,
                    tool_used="network_http_hosts",
                    raw_output=line,
                    mitre_attack=["T1071.001"],
                ))

            # POST to external IP (no domain)
            if method == "POST" and re.match(r"\d+\.\d+\.\d+\.\d+", host):
                findings.append(Finding(
                    title=f"HTTP POST to raw IP: {host}",
                    description=f"{src_ip} POSTed to {host}{uri} — possible C2 or exfiltration",
                    confidence=Confidence.INFERRED,
                    tool_used="network_http_hosts",
                    raw_output=line,
                    mitre_attack=["T1041"],
                ))

        return findings

    # ------------------------------------------------------------------
    # Timeline finding extractors
    # ------------------------------------------------------------------

    _TIMELINE_SUSPICIOUS_SOURCES = re.compile(
        r"(?i)(prefetch|amcache|userassist|shimcache|appcompat|mru|jump.?list)",
    )
    _TIMELINE_PERSISTENCE_KEYS = re.compile(
        r"(?i)(run\\|runonce\\|services\\|currentversion\\explorer\\shell)",
    )

    def _extract_findings_from_timeline(self, stdout: str, tool_run_id: str) -> list[Finding]:
        """Parse timeline output (JSON or CSV) and flag suspicious events."""
        findings = []
        for line in stdout.strip().split("\n"):
            line = line.strip()
            if not line:
                continue

            # Executables in temp/suspicious paths
            if self._SUSPICIOUS_PATHS.search(line) and self._SUSPICIOUS_EXTS.search(line):
                findings.append(Finding(
                    title="Timeline: executable in suspicious path",
                    description=f"Timeline event references executable in unusual location",
                    confidence=Confidence.INFERRED,
                    tool_used="timeline_filter",
                    raw_output=line[:500],
                    mitre_attack=["T1059"],
                ))

            # Persistence registry keys
            if self._TIMELINE_PERSISTENCE_KEYS.search(line):
                findings.append(Finding(
                    title="Timeline: registry persistence modification",
                    description="Timeline event shows modification to a known persistence registry key",
                    confidence=Confidence.INFERRED,
                    tool_used="timeline_filter",
                    raw_output=line[:500],
                    mitre_attack=["T1547.001"],
                ))

            # Execution artifacts (Prefetch, AmCache, ShimCache, etc.)
            if self._TIMELINE_SUSPICIOUS_SOURCES.search(line) and self._SUSPICIOUS_EXTS.search(line):
                findings.append(Finding(
                    title="Timeline: execution artifact detected",
                    description="Execution evidence from forensic artifact (Prefetch/AmCache/ShimCache)",
                    confidence=Confidence.CONFIRMED,
                    tool_used="timeline_filter",
                    raw_output=line[:500],
                    mitre_attack=["T1059"],
                ))

        return findings

    # ------------------------------------------------------------------
    # Completion verification
    # ------------------------------------------------------------------

    _RC_RE = re.compile(r"\brc=(-?\d+)")
    _STDOUT_LEN_RE = re.compile(r"\bstdout_len=(\d+)")

    def _has_meaningful_tool_output(self) -> bool:
        """Return True when at least one successful tool emitted useful output."""
        for tr in self.report.tools_run:
            rc_match = self._RC_RE.search(tr.result_summary)
            stdout_len_match = self._STDOUT_LEN_RE.search(tr.result_summary)
            rc = int(rc_match.group(1)) if rc_match else None
            stdout_len = int(stdout_len_match.group(1)) if stdout_len_match else 0
            if rc == 0 and stdout_len > 0:
                return True
        return False

    def _verify_completion(self, playbook: list[dict]) -> tuple[bool, list[str]]:
        """Verify all investigation goals are met before declaring complete.

        Returns (is_complete, list_of_issues).
        """
        issues = []

        # Check all playbook steps were attempted
        steps_attempted = {tr.step_index for tr in self.report.tools_run}
        for i, step in enumerate(playbook):
            if i not in steps_attempted and step.get("on_empty") != "abort":
                # Disk steps are expected to be skipped when ewfmount failed.
                # That's a valid hard-abort path, not an incomplete run.
                if self._disk_tools_unavailable and step["tool"] in self._DISK_TOOLS:
                    continue
                issues.append(f"Step '{step['name']}' was never attempted")

        # Hard-fail disk investigations whose TSK half never ran.
        if self._disk_tools_unavailable:
            issues.append(
                "Disk tools unavailable (ewfmount failed) — rerun with "
                "/dev/fuse + SYS_ADMIN to read .E01 evidence"
            )

        # Check for unresolved errors
        if self.report.errors:
            critical = [e for e in self.report.errors if "abort" in e.lower() or "failed" in e.lower()]
            if critical:
                issues.append(f"{len(critical)} critical error(s): {critical[0][:100]}")

        # Benign captures can legitimately finish with zero suspicious findings.
        # Only flag the run as incomplete when multiple steps ran and none of
        # them produced analyzable output.
        if (
            len(self.report.tools_run) >= 3
            and not self.report.findings
            and not self._has_meaningful_tool_output()
        ):
            issues.append("No analyzable tool output produced despite multiple tool runs")

        return len(issues) == 0, issues

    async def investigate(self, evidence_path: str) -> InvestigationReport:
        """Run a full investigation on an evidence file.

        Detects evidence type, selects playbook, executes steps,
        extracts findings, and returns a structured report.
        Automatically checks cross-case KB at start and ingests at end.
        """
        evidence_type = detect_evidence_type(evidence_path)
        Evidence(path=evidence_path, evidence_type=evidence_type)

        self.report.evidence_path = evidence_path
        self.report.evidence_type = evidence_type.value

        # For E01 disk images, ewfmount once here and hand the raw FUSE path
        # to tools below. TSK on Ubuntu isn't built with libewf support, so
        # mmls/fls/fsstat/icat cannot read .E01 directly. We keep the original
        # path around as the hash target so audit logs reference the real
        # evidence file (16GB E01) rather than the multi-TB FUSE view.
        tool_evidence_path = evidence_path
        hash_path: str | None = None
        if evidence_type == EvidenceType.DISK and is_ewf(evidence_path):
            try:
                tool_evidence_path = ensure_raw(evidence_path)
                hash_path = evidence_path
            except (RuntimeError, ValueError) as e:
                # Set the hard-abort flag so the main loop skips TSK steps
                # and `_verify_completion` refuses to claim success. Without
                # the flag we fall through to running mmls/fls on the raw
                # .E01 bytes, which emits one cryptic libewf error per step.
                self._disk_tools_unavailable = True
                self.report.errors.append(
                    f"EWF auto-mount failed: {e}. TSK tools cannot read .E01 "
                    "directly — ensure /dev/fuse and SYS_ADMIN are available "
                    "in the container."
                )

        # Start a clean live dashboard file for this case.
        reset_live_findings()

        # Initialize KB and check for prior case intelligence
        try:
            init_db()
            prior_hits = self._kb_check_logged(evidence_path)
            if prior_hits:
                self.cross_case_hits = prior_hits
        except Exception:
            pass  # KB is optional — don't block investigation

        playbook = self._select_playbook(evidence_type)
        suspicious_pids: set[str] = set()
        total_steps = len(playbook)

        self._write_progress(0, "starting", "in_progress")
        print(
            f"\n>>> REAGENT playbook: {evidence_type} ({total_steps} steps) "
            f"on {evidence_path}\n",
            flush=True,
        )

        for step_index, step in enumerate(playbook):
            step_started = time.monotonic()
            tool_label = step["tool"]
            if step["tool"] == "volatility_run":
                tool_label = f"volatility_run({step['args'].get('plugin','?')})"
            print(
                f"[{step_index+1:>2}/{total_steps}] ▶ {step['name']} — {tool_label}",
                flush=True,
            )
            try:
                # Skip TSK steps when ewfmount failed — running them against
                # the raw .E01 would just emit libewf errors for each step.
                if self._disk_tools_unavailable and step["tool"] in self._DISK_TOOLS:
                    self.report.log_self_correction(
                        step_name=step["name"],
                        original_tool=step["tool"],
                        original_args=step.get("args", {}),
                        corrected_tool="<skipped>",
                        corrected_args={},
                        reason="ewfmount failed; skipping TSK steps — rerun with /dev/fuse + SYS_ADMIN",
                        tier=3,
                    )
                    self._write_progress(step_index, step["name"], "skipped")
                    continue

                self._write_progress(step_index, step["name"], "in_progress")

                result, tool_run_id = await self._run_step_with_retries(
                    step, step_index, tool_evidence_path, hash_path=hash_path,
                )
                stdout = result.get("stdout", "")
                # After retries, the *actual* tool that ran may not be the
                # playbook-declared one (e.g. tier-3 fell back to
                # search_evidence_strings). Look it up from the last tool
                # run record so we can route extraction correctly.
                actual_tool = step["tool"]
                for tr in reversed(self.report.tools_run):
                    if tr.id == tool_run_id:
                        actual_tool = tr.tool
                        break

                # Enrich with forensic domain knowledge (mirrors MCP path)
                knowledge_key = step["tool"]
                if step["tool"] == "volatility_run":
                    knowledge_key = step["args"].get("plugin", step["tool"])
                enriched = enrich_tool_response(
                    knowledge_key,
                    stdout,
                    result.get("return_code", -1),
                )
                # Attach enriched output to the tool run record
                for tr in self.report.tools_run:
                    if tr.id == tool_run_id:
                        tr.enriched_output = enriched
                        break

                # Partition-image handling: mmls fails with rc!=0 when the
                # "disk" image is actually a single-filesystem partition with
                # no MBR/GPT (common in SRL-2018-style "c-drive" E01s). Log it
                # as a self-correction note instead of a hard failure — the
                # rest of the disk playbook already defaults to offset=0
                # which works directly on partition images.
                if (
                    step["tool"] == "disk_partitions"
                    and result.get("return_code", -1) != 0
                ):
                    self.report.log_self_correction(
                        step_name=step["name"],
                        original_tool="mmls",
                        original_args={"image": tool_evidence_path},
                        corrected_tool="fsstat",
                        corrected_args={"offset": 0},
                        reason=(
                            "mmls found no partition table — evidence is a "
                            "single-filesystem partition image, not a full "
                            "disk. Continuing with offset=0."
                        ),
                        tier=1,
                    )

                # --- Extract findings based on tool type ---
                new_findings: list[Finding] = []

                if step["tool"] == "volatility_run":
                    plugin = step["args"].get("plugin", "")

                    if plugin in ("windows.psscan", "windows.pslist", "windows.pstree"):
                        new_findings = self._extract_findings_from_psscan(stdout, tool_run_id)
                        for f in new_findings:
                            if "PID" in f.description:
                                try:
                                    pid = f.description.split("PID ")[1].split(",")[0].strip(")")
                                    suspicious_pids.add(pid)
                                except (IndexError, ValueError):
                                    pass

                    elif plugin in ("windows.netscan", "windows.netstat"):
                        new_findings = self._extract_findings_from_netscan(stdout, suspicious_pids, tool_run_id)

                    elif plugin in ("windows.malfind", "windows.malware.malfind.Malfind"):
                        new_findings = self._extract_findings_from_malfind(stdout, tool_run_id)

                elif step["tool"] == "disk_list_files":
                    if step["args"].get("deleted_only"):
                        new_findings = self._extract_findings_from_deleted_files(stdout, tool_run_id)
                    else:
                        new_findings = self._extract_findings_from_disk_files(stdout, tool_run_id)

                elif step["tool"] == "network_dns_queries":
                    new_findings = self._extract_findings_from_dns(stdout, tool_run_id)

                elif step["tool"] == "network_http_hosts":
                    new_findings = self._extract_findings_from_http(stdout, tool_run_id)

                elif step["tool"] == "timeline_filter":
                    new_findings = self._extract_findings_from_timeline(stdout, tool_run_id)

                # Tier-3 fallback: when a structured plugin retry dropped us
                # into `search_evidence_strings`, the raw grep output won't
                # match any of the TSV extractors above. Emit a single
                # UNCERTAIN "raw evidence" finding so the audit trail shows
                # recovery produced *something* — rather than a
                # self-correction followed by zero findings.
                if (
                    not new_findings
                    and actual_tool == "search_evidence_strings"
                    and stdout.strip()
                ):
                    original_plugin = step["args"].get("plugin", step["tool"])
                    sample = "\n".join(stdout.strip().splitlines()[:10])
                    new_findings = [Finding(
                        title=f"Memory string fallback evidence for {original_plugin}",
                        description=(
                            f"Structured plugin {original_plugin} failed; tier-3 "
                            f"string-search fallback surfaced raw matches. Low "
                            f"confidence — these are grep hits, not parsed rows."
                        ),
                        confidence=Confidence.UNCERTAIN,
                        tool_used="search_evidence_strings",
                        tool_args={"original_plugin": original_plugin},
                        raw_output=sample[:2000],
                        mitre_attack=[],
                    )]

                for f in new_findings:
                    self.report.add_finding(f, tool_run_id=tool_run_id)
                    conf = f.confidence.value.upper()
                    mitre_s = f" [{', '.join(f.mitre_attack)}]" if f.mitre_attack else ""
                    print(
                        f"         ⚑ {conf}: {f.title}{mitre_s}",
                        flush=True,
                    )

                    # Stream finding to the live dashboard. Best-effort: a
                    # broken dashboard must never abort an investigation.
                    try:
                        live_record_finding(
                            title=f.title,
                            confidence=f.confidence.value.upper(),
                            observation=f.raw_output[:500] or f.description,
                            interpretation=f.description + (
                                f" MITRE: {', '.join(f.mitre_attack)}" if f.mitre_attack else ""
                            ),
                            tools_used=f.tool_used,
                        )
                    except Exception:
                        pass

                    # Live cross-case correlation on each finding — routed
                    # through the audit-logged KB helper.
                    try:
                        text = f"{f.title} {f.description} {f.raw_output}"
                        hits = self._kb_check_logged(text)
                        for hit in hits:
                            f.supporting_findings.append(
                                f"Cross-case: {hit['value']} ({hit['ioc_type']}) "
                                f"seen in {hit['prior_case']}: {hit['prior_context']}"
                            )
                    except Exception:
                        pass

                self._write_progress(step_index, step["name"], "completed")
                elapsed = time.monotonic() - step_started
                print(
                    f"         ✓ done in {elapsed:5.1f}s "
                    f"({len(new_findings)} new finding(s))",
                    flush=True,
                )

            except Exception as e:
                self.report.errors.append(f"Step '{step['name']}' failed: {str(e)}")
                self._write_progress(step_index, step["name"], "error")
                elapsed = time.monotonic() - step_started
                print(
                    f"         ✗ error after {elapsed:5.1f}s: {e}",
                    flush=True,
                )

        # Completion verification
        is_complete, issues = self._verify_completion(playbook)
        self.report.completed_at = datetime.now(timezone.utc)

        if is_complete:
            completion_status = "verified_complete"
        else:
            completion_status = f"incomplete: {'; '.join(issues)}"
            self.report.errors.extend(issues)

        # Ingest results into cross-case knowledge base
        try:
            self.kb_summary = ingest_report(self.report)
        except Exception:
            self.kb_summary = None

        self._write_progress(len(playbook), "complete", completion_status)

        return self.report

    @property
    def completion_promise(self) -> str | None:
        """Return the completion promise string only if investigation verified complete."""
        if self.report.completed_at and not any(
            "never attempted" in e or "critical error" in e for e in self.report.errors
        ):
            return COMPLETION_PROMISE
        return None
