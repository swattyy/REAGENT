"""Unit test for disk clustering on a small fls fixture.

Guards against regressions in the two-pass clustering logic (by basename,
then by parent directory) and the row-prefix guard on `_FLS_ROW_RE`.

The fixture contains:
  - 6 executables in /Temp/foo/  → cluster by parent dir
  - 6 copies of ui-strings.js   → cluster by basename
  - 1 lone exe                  → passes through
  - 1 lone exe in its own dir   → passes through
  - 1 malformed log line        → must be ignored
"""
from __future__ import annotations

import pathlib

from agents.coordinator import Coordinator
from agents.models import Confidence, Finding

FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "fls_sample.txt"


def _build_findings(lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for line in lines:
        out.append(Finding(
            title="Executable in suspicious path",
            description=line,
            confidence=Confidence.INFERRED,
            tool_used="disk_list_files",
            raw_output=line,
            mitre_attack=["T1059"],
        ))
    return out


def test_fls_row_parsing_rejects_malformed_lines() -> None:
    coord = Coordinator(case_id="TEST-CLUSTER")
    assert coord._fls_path("++ Could not read some inode") is None
    assert coord._fls_path("Some random log line") is None
    assert coord._fls_path(
        "r/r * 20001-128-1:\tUsers/alice/AppData/Local/Temp/baz/ui-strings.js"
    ) == "Users/alice/AppData/Local/Temp/baz/ui-strings.js"


def test_cluster_or_emit_collapses_basename_and_parent_dir() -> None:
    coord = Coordinator(case_id="TEST-CLUSTER")
    raw_lines = [l for l in FIXTURE.read_text().splitlines() if l.strip()]
    # Drop malformed line — the real code gate happens in the extractors;
    # _cluster_or_emit only sees Finding objects.
    parseable = [l for l in raw_lines if coord._fls_path(l) is not None]
    assert len(parseable) == 14  # sanity: 15 lines minus the malformed one

    findings = _build_findings(parseable)
    out = coord._cluster_or_emit(
        findings,
        "Executables in suspicious paths",
        "disk_list_files",
        ["T1059"],
    )

    # Expected clusters:
    #   - ui-strings.js (6 copies)     → 1 basename cluster
    #   - /Temp/foo/ (6 exes)          → 1 parent-dir cluster
    #   - loneexe.exe                  → passes through
    #   - garply.exe                   → passes through
    cluster_titles = [f.title for f in out if f.title.startswith("Executables in suspicious paths:")]
    loose = [f for f in out if not f.title.startswith("Executables in suspicious paths:")]

    assert len(cluster_titles) == 2, f"expected 2 clusters, got {cluster_titles}"
    assert any("ui-strings.js" in t for t in cluster_titles)
    assert any("Temp/foo" in t for t in cluster_titles)
    assert len(loose) == 2, f"expected 2 loose findings, got {[f.title for f in loose]}"
