"""Cross-case knowledge base backed by SQLite.

Stores findings, IOCs, YARA hits, and TTPs across investigations.
The agent writes after each case and queries before/during the next,
enabling cross-case correlation like "this IP was also seen in Case A".

Schema is intentionally flat for fast queries and zero dependencies.
"""

from __future__ import annotations

import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = os.environ.get("KNOWLEDGE_DB", "./knowledge.db")

# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    case_id         TEXT PRIMARY KEY,
    evidence_path   TEXT,
    evidence_type   TEXT,
    started_at      TEXT,
    completed_at    TEXT,
    summary         TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id      TEXT PRIMARY KEY,
    case_id         TEXT NOT NULL,
    title           TEXT NOT NULL,
    description     TEXT,
    confidence      TEXT,
    tool_used       TEXT,
    mitre_attack    TEXT,
    raw_output      TEXT,
    created_at      TEXT,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS iocs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id         TEXT NOT NULL,
    finding_id      TEXT,
    ioc_type        TEXT NOT NULL,
    value           TEXT NOT NULL,
    context         TEXT,
    created_at      TEXT,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS yara_hits (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id         TEXT NOT NULL,
    rule_name       TEXT NOT NULL,
    target_file     TEXT,
    matched_strings TEXT,
    created_at      TEXT,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS ttps (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id         TEXT NOT NULL,
    finding_id      TEXT,
    mitre_id        TEXT NOT NULL,
    technique_name  TEXT,
    evidence_summary TEXT,
    created_at      TEXT,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);

CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value);
CREATE INDEX IF NOT EXISTS idx_iocs_type_value ON iocs(ioc_type, value);
CREATE INDEX IF NOT EXISTS idx_findings_case ON findings(case_id);
CREATE INDEX IF NOT EXISTS idx_ttps_mitre ON ttps(mitre_id);
CREATE INDEX IF NOT EXISTS idx_yara_rule ON yara_hits(rule_name);
"""


# ---------------------------------------------------------------------------
# Connection management
# ---------------------------------------------------------------------------

def _get_conn(db_path: str | None = None) -> sqlite3.Connection:
    path = db_path or DB_PATH
    os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(db_path: str | None = None) -> None:
    """Create tables and indexes if they don't exist."""
    conn = _get_conn(db_path)
    conn.executescript(_SCHEMA)
    conn.close()


# ---------------------------------------------------------------------------
# Write operations — agent calls these after each investigation
# ---------------------------------------------------------------------------

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def save_case(
    case_id: str,
    evidence_path: str = "",
    evidence_type: str = "",
    summary: str = "",
    completed: bool = False,
    db_path: str | None = None,
) -> None:
    """Insert or update a case record."""
    conn = _get_conn(db_path)
    conn.execute(
        """INSERT INTO cases (case_id, evidence_path, evidence_type, started_at, completed_at, summary)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(case_id) DO UPDATE SET
               evidence_path=excluded.evidence_path,
               evidence_type=excluded.evidence_type,
               completed_at=excluded.completed_at,
               summary=excluded.summary
        """,
        (case_id, evidence_path, evidence_type, _now(),
         _now() if completed else None, summary),
    )
    conn.commit()
    conn.close()


def save_finding(
    finding_id: str,
    case_id: str,
    title: str,
    description: str = "",
    confidence: str = "",
    tool_used: str = "",
    mitre_attack: list[str] | None = None,
    raw_output: str = "",
    db_path: str | None = None,
) -> None:
    """Insert a finding record."""
    conn = _get_conn(db_path)
    conn.execute(
        """INSERT OR REPLACE INTO findings
           (finding_id, case_id, title, description, confidence, tool_used, mitre_attack, raw_output, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (finding_id, case_id, title, description, confidence, tool_used,
         ",".join(mitre_attack) if mitre_attack else "", raw_output[:5000], _now()),
    )
    conn.commit()
    conn.close()


def save_ioc(
    case_id: str,
    ioc_type: str,
    value: str,
    finding_id: str = "",
    context: str = "",
    db_path: str | None = None,
) -> None:
    """Insert an IOC (IP, domain, hash, URL, email, etc.)."""
    conn = _get_conn(db_path)
    conn.execute(
        """INSERT INTO iocs (case_id, finding_id, ioc_type, value, context, created_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (case_id, finding_id, ioc_type, value, context, _now()),
    )
    conn.commit()
    conn.close()


def save_yara_hit(
    case_id: str,
    rule_name: str,
    target_file: str = "",
    matched_strings: str = "",
    db_path: str | None = None,
) -> None:
    """Insert a YARA match record."""
    conn = _get_conn(db_path)
    conn.execute(
        """INSERT INTO yara_hits (case_id, rule_name, target_file, matched_strings, created_at)
           VALUES (?, ?, ?, ?, ?)""",
        (case_id, rule_name, target_file, matched_strings, _now()),
    )
    conn.commit()
    conn.close()


def save_ttp(
    case_id: str,
    mitre_id: str,
    technique_name: str = "",
    finding_id: str = "",
    evidence_summary: str = "",
    db_path: str | None = None,
) -> None:
    """Insert a MITRE ATT&CK TTP record."""
    conn = _get_conn(db_path)
    conn.execute(
        """INSERT INTO ttps (case_id, finding_id, mitre_id, technique_name, evidence_summary, created_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (case_id, finding_id, mitre_id, technique_name, evidence_summary, _now()),
    )
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Query operations — agent calls these before/during investigations
# ---------------------------------------------------------------------------

def lookup_ioc(
    value: str,
    db_path: str | None = None,
) -> list[dict]:
    """Find all cases where this IOC value appeared."""
    conn = _get_conn(db_path)
    rows = conn.execute(
        """SELECT i.*, c.evidence_type, c.summary as case_summary
           FROM iocs i
           JOIN cases c ON i.case_id = c.case_id
           WHERE i.value = ?
           ORDER BY i.created_at DESC""",
        (value,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def search_iocs(
    pattern: str,
    ioc_type: str | None = None,
    db_path: str | None = None,
) -> list[dict]:
    """Search IOCs by pattern (LIKE match). Optionally filter by type."""
    conn = _get_conn(db_path)
    if ioc_type:
        rows = conn.execute(
            """SELECT i.*, c.summary as case_summary
               FROM iocs i JOIN cases c ON i.case_id = c.case_id
               WHERE i.ioc_type = ? AND i.value LIKE ?
               ORDER BY i.created_at DESC LIMIT 100""",
            (ioc_type, f"%{pattern}%"),
        ).fetchall()
    else:
        rows = conn.execute(
            """SELECT i.*, c.summary as case_summary
               FROM iocs i JOIN cases c ON i.case_id = c.case_id
               WHERE i.value LIKE ?
               ORDER BY i.created_at DESC LIMIT 100""",
            (f"%{pattern}%",),
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def lookup_ttp(
    mitre_id: str,
    db_path: str | None = None,
) -> list[dict]:
    """Find all cases where this MITRE ATT&CK technique was observed."""
    conn = _get_conn(db_path)
    rows = conn.execute(
        """SELECT t.*, c.summary as case_summary
           FROM ttps t
           JOIN cases c ON t.case_id = c.case_id
           WHERE t.mitre_id = ?
           ORDER BY t.created_at DESC""",
        (mitre_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_case_findings(
    case_id: str,
    db_path: str | None = None,
) -> list[dict]:
    """Get all findings for a specific case."""
    conn = _get_conn(db_path)
    rows = conn.execute(
        "SELECT * FROM findings WHERE case_id = ? ORDER BY created_at",
        (case_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_all_cases(db_path: str | None = None) -> list[dict]:
    """List all investigated cases."""
    conn = _get_conn(db_path)
    rows = conn.execute(
        "SELECT * FROM cases ORDER BY started_at DESC",
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_case_iocs(
    case_id: str,
    db_path: str | None = None,
) -> list[dict]:
    """Get all IOCs for a specific case."""
    conn = _get_conn(db_path)
    rows = conn.execute(
        "SELECT * FROM iocs WHERE case_id = ? ORDER BY created_at",
        (case_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Auto-IOC extraction from finding text
# ---------------------------------------------------------------------------

# Private/reserved ranges are often legitimate — but we still want to track
# them for lateral movement correlation across cases.
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b"
)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|info|biz|io|co|xyz|top|tk|pw|cc|club|ru|cn|de|uk|fr|br|in)\b",
    re.IGNORECASE,
)
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
# "procname.exe (PID 1234)" — produced by malfind/psscan finding enrichers.
# Captured as a single compound IOC so hunts can pivot on the pair.
_PROCESS_PID_RE = re.compile(
    r"\b([A-Za-z0-9._\- ]{1,15}\.exe)\s*\(PID\s+(\d{1,7})\)",
    re.IGNORECASE,
)

# IPs to skip (broadcast, loopback, unspecified)
_SKIP_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255"}


def extract_iocs_from_text(text: str) -> list[tuple[str, str]]:
    """Extract IOCs from free text. Returns list of (ioc_type, value) tuples."""
    iocs: list[tuple[str, str]] = []
    seen: set[str] = set()

    for ip in _IPV4_RE.findall(text):
        if ip not in _SKIP_IPS and ip not in seen:
            seen.add(ip)
            iocs.append(("ip", ip))

    for domain in _DOMAIN_RE.findall(text):
        domain = domain.lower().rstrip(".")
        if domain not in seen:
            seen.add(domain)
            iocs.append(("domain", domain))

    for h in _SHA256_RE.findall(text):
        h = h.lower()
        if h not in seen:
            seen.add(h)
            iocs.append(("sha256", h))

    for h in _SHA1_RE.findall(text):
        h = h.lower()
        if h not in seen and h not in seen:
            seen.add(h)
            iocs.append(("sha1", h))

    for h in _MD5_RE.findall(text):
        h = h.lower()
        if h not in seen:
            seen.add(h)
            iocs.append(("md5", h))

    for email in _EMAIL_RE.findall(text):
        email = email.lower()
        if email not in seen:
            seen.add(email)
            iocs.append(("email", email))

    for proc_name, proc_pid in _PROCESS_PID_RE.findall(text):
        value = f"{proc_name.lower()}:{proc_pid}"
        if value not in seen:
            seen.add(value)
            iocs.append(("process", value))

    return iocs


# ---------------------------------------------------------------------------
# Bulk ingest — save a full investigation report to the KB
# ---------------------------------------------------------------------------

def ingest_report(report, db_path: str | None = None) -> dict:
    """Save all data from an InvestigationReport to the knowledge base.

    Auto-extracts IOCs from finding descriptions and raw output.
    Returns summary of what was saved.
    """
    init_db(db_path)

    save_case(
        case_id=report.case_id,
        evidence_path=report.evidence_path,
        evidence_type=report.evidence_type,
        summary=f"{len(report.findings)} findings, {len(report.self_corrections)} self-corrections",
        completed=report.completed_at is not None,
        db_path=db_path,
    )

    ioc_count = 0
    ttp_count = 0

    for finding in report.findings:
        save_finding(
            finding_id=finding.id,
            case_id=report.case_id,
            title=finding.title,
            description=finding.description,
            confidence=finding.confidence.value,
            tool_used=finding.tool_used,
            mitre_attack=finding.mitre_attack,
            raw_output=finding.raw_output,
            db_path=db_path,
        )

        # Auto-extract IOCs from description + raw output
        text = f"{finding.title} {finding.description} {finding.raw_output}"
        for ioc_type, value in extract_iocs_from_text(text):
            save_ioc(
                case_id=report.case_id,
                ioc_type=ioc_type,
                value=value,
                finding_id=finding.id,
                context=finding.title,
                db_path=db_path,
            )
            ioc_count += 1

        # Save MITRE ATT&CK TTPs
        for mitre_id in finding.mitre_attack:
            save_ttp(
                case_id=report.case_id,
                mitre_id=mitre_id,
                finding_id=finding.id,
                evidence_summary=finding.title,
                db_path=db_path,
            )
            ttp_count += 1

    return {
        "case_id": report.case_id,
        "findings_saved": len(report.findings),
        "iocs_extracted": ioc_count,
        "ttps_saved": ttp_count,
    }


def check_known_iocs(text: str, exclude_case: str = "", db_path: str | None = None) -> list[dict]:
    """Check if any IOCs in text have been seen in previous cases.

    Returns list of cross-case hits with case context.
    Used by the coordinator at the start and during investigations.
    """
    iocs = extract_iocs_from_text(text)
    hits = []
    for ioc_type, value in iocs:
        prior = lookup_ioc(value, db_path)
        for p in prior:
            if p["case_id"] != exclude_case:
                hits.append({
                    "ioc_type": ioc_type,
                    "value": value,
                    "prior_case": p["case_id"],
                    "prior_context": p.get("context", ""),
                    "case_summary": p.get("case_summary", ""),
                })
    return hits
