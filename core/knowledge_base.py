"""Cross-case knowledge base backed by SQLite.

Stores findings, IOCs, YARA hits, and TTPs across investigations.
The agent writes after each case and queries before/during the next,
enabling cross-case correlation like "this IP was also seen in Case A".

Schema is intentionally flat for fast queries and zero dependencies.
"""

from __future__ import annotations

import os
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
