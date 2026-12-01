"""Export a finished REAGENT case as a note in an Obsidian vault (optional).

Runs on the host (not in the container) because the vault lives on the user's
filesystem outside the project. Reads ``cases/<CASE-ID>/report.json`` and
writes ``projects/reagent/cases/<CASE-ID>.md`` into the vault.

The vault is taken from ``--vault`` or the ``REAGENT_VAULT`` environment
variable. There is no default: without either, nothing is written.

Usage:
    REAGENT_VAULT=~/notes python tools/export_to_vault.py NROMANOFF-001
    python tools/export_to_vault.py NFURY-001 --vault "/path/to/vault"
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_VAULT = os.environ.get("REAGENT_VAULT", "")
CASES_SUBDIR = Path("projects/reagent/cases")


def _fmt_duration(started: str, completed: str) -> str:
    try:
        s = datetime.fromisoformat(started.replace("Z", "+00:00"))
        c = datetime.fromisoformat(completed.replace("Z", "+00:00"))
        secs = int((c - s).total_seconds())
        return f"{secs // 60}m {secs % 60}s"
    except Exception:
        return "unknown"


def _summarize_tools(tools_run: list[dict]) -> str:
    lines = []
    for t in tools_run:
        plugin = (t.get("args") or {}).get("plugin", "")
        label = f"{t.get('tool','?')}({plugin})" if plugin else t.get("tool", "?")
        hits = len(t.get("finding_ids") or [])
        hits_s = f" → {hits} finding(s)" if hits else ""
        lines.append(f"- `[{t.get('step_index','?')}]` {label}{hits_s}")
    return "\n".join(lines)


def _render(report: dict) -> str:
    case_id = report["case_id"]
    started = report.get("started_at", "")
    completed = report.get("completed_at", "") or ""
    duration = _fmt_duration(started, completed) if started and completed else "—"
    findings = report.get("findings", [])
    tools_run = report.get("tools_run", [])
    summary_counts = {
        "confirmed": sum(1 for f in findings if f.get("confidence") == "confirmed"),
        "inferred": sum(1 for f in findings if f.get("confidence") == "inferred"),
        "uncertain": sum(1 for f in findings if f.get("confidence") == "uncertain"),
    }
    mitre = sorted({t for f in findings for t in f.get("mitre_attack", [])})

    lines = [
        "---",
        "status: complete",
        f"created: {datetime.now(timezone.utc).date().isoformat()}",
        f"case_id: {case_id}",
        f"evidence_type: {report.get('evidence_type','unknown')}",
        "project: reagent",
        "tags:",
        "  - dfir",
        "  - forensics",
        f"  - {report.get('evidence_type','')}-analysis" if report.get("evidence_type") else "",
        "---",
        "",
        f"# {case_id}",
        "",
        f"Auto-exported from REAGENT. Part of [[reagent]].",
        "",
        "## Evidence",
        f"- `{report.get('evidence_path','')}`",
        f"- Type: {report.get('evidence_type','')}",
        "",
        "## Run",
        f"- Started {started}",
        f"- Completed {completed}",
        f"- Duration **{duration}**",
        f"- Tools executed: {len(tools_run)}",
        f"- Errors: {len(report.get('errors', []))} · self-corrections: {len(report.get('self_corrections', []))}",
        "",
        "## Findings",
        f"{len(findings)} total · {summary_counts['confirmed']} confirmed · "
        f"{summary_counts['inferred']} inferred · {summary_counts['uncertain']} uncertain",
        "",
    ]

    for i, f in enumerate(findings, 1):
        conf = (f.get("confidence") or "").upper()
        title = f.get("title", "(untitled)")
        desc = (f.get("description") or "").strip()
        f_mitre = ", ".join(f.get("mitre_attack", [])) or "—"
        lines += [
            f"### {i}. {title} — {conf}",
            desc,
            "",
            f"- Tool: `{f.get('tool_used','')}` args `{json.dumps(f.get('tool_args',{}))}`",
            f"- MITRE: {f_mitre}",
            "",
        ]

    lines += [
        "## Tool execution log",
        _summarize_tools(tools_run),
        "",
        "## MITRE ATT&CK coverage",
        ", ".join(mitre) if mitre else "—",
        "",
        "## Artifacts",
        f"- `cases/{case_id}/report.txt`",
        f"- `cases/{case_id}/report.json`",
        f"- `cases/{case_id}/progress.json`",
        "",
        "#dfir #forensics",
        "",
    ]
    return "\n".join(l for l in lines if l is not None)


def export(case_id: str, project_root: Path, vault: Path) -> Path:
    report_path = project_root / "cases" / case_id / "report.json"
    if not report_path.exists():
        raise FileNotFoundError(f"No report.json at {report_path}")
    with report_path.open("r", encoding="utf-8") as fh:
        report = json.load(fh)
    target = vault / CASES_SUBDIR / f"{case_id}.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(_render(report), encoding="utf-8")
    return target


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("case_id", help="Case directory name (e.g. NROMANOFF-001)")
    ap.add_argument(
        "--vault",
        default=DEFAULT_VAULT,
        help="Obsidian vault root (defaults to $REAGENT_VAULT)",
    )
    ap.add_argument(
        "--project-root",
        default=str(Path(__file__).resolve().parent.parent),
        help="REAGENT project root (contains cases/)",
    )
    args = ap.parse_args()
    if not args.vault:
        print(
            "[vault-export] no vault configured (set REAGENT_VAULT or pass --vault); skipping",
            file=sys.stderr,
        )
        return 0
    try:
        path = export(args.case_id, Path(args.project_root), Path(args.vault))
    except FileNotFoundError as e:
        print(f"[vault-export] {e}", file=sys.stderr)
        return 1
    print(f"[vault-export] wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
