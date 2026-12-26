"""Incident deduplication (Stage 4, test case TC06).

The same incident re-ingested inside a short window must not
create a second ticket, a second alert or a second lockout row
(the lockout row would also inflate the 24h risk counter — the
self-scoring bug from the Gemini doc).

Dedup key: ``event_type + primary_user + source_ip``. The first
processed incident inside the window is stored in SQLite
(``processed_incidents``) with its full response payload; a
repeat inside ``DEDUP_WINDOW_MINUTES`` returns that stored
incident with ``duplicate=True`` and dispatches nothing.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB_PATH = ROOT / "data" / "incidents.db"

DEDUP_WINDOW_MINUTES = 10


def _connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path else DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(path)


def init_dedup_db(db_path: Path | str | None = None) -> None:
    with closing(_connect(db_path)) as conn, conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS processed_incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                dedup_key TEXT NOT NULL,
                event_type TEXT,
                primary_user TEXT,
                source_ip TEXT,
                severity TEXT,
                risk_score INTEGER,
                first_seen_at TEXT NOT NULL,
                incident_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_dedup_key_time "
            "ON processed_incidents (dedup_key, first_seen_at)"
        )


def dedup_key(event_type: str | None, primary_user: str | None,
              source_ip: str | None) -> str:
    return "|".join([
        str(event_type or "FAILED_LOGON_ACTIVITY"),
        str(primary_user or "").lower(),
        str(source_ip or ""),
    ])


def find_duplicate(
    event_type: str | None,
    primary_user: str | None,
    source_ip: str | None,
    window_minutes: int = DEDUP_WINDOW_MINUTES,
    now: datetime | None = None,
    db_path: Path | str | None = None,
) -> dict | None:
    """Stored incident payload if the same incident was processed
    inside the window, else None."""
    init_dedup_db(db_path)
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    since = (current - timedelta(minutes=window_minutes)).astimezone(
        timezone.utc).isoformat()
    key = dedup_key(event_type, primary_user, source_ip)
    with closing(_connect(db_path)) as conn, conn:
        row = conn.execute(
            "SELECT incident_json, first_seen_at FROM processed_incidents "
            "WHERE dedup_key = ? AND first_seen_at >= ? "
            "ORDER BY first_seen_at DESC LIMIT 1",
            (key, since),
        ).fetchone()
    if not row:
        return None
    try:
        incident = json.loads(row[0])
    except json.JSONDecodeError:
        return None
    incident["duplicate_of_first_seen_at"] = row[1]
    return incident


def record_processed(
    incident: dict,
    event_type: str | None,
    primary_user: str | None,
    source_ip: str | None,
    now: datetime | None = None,
    db_path: Path | str | None = None,
) -> int:
    """Store a freshly processed incident for dedup lookups."""
    init_dedup_db(db_path)
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    with closing(_connect(db_path)) as conn, conn:
        cursor = conn.execute(
            "INSERT INTO processed_incidents (dedup_key, event_type, "
            "primary_user, source_ip, severity, risk_score, "
            "first_seen_at, incident_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                dedup_key(event_type, primary_user, source_ip),
                event_type, primary_user, source_ip,
                incident.get("severity"), incident.get("risk_score"),
                current.astimezone(timezone.utc).isoformat(),
                json.dumps(incident, ensure_ascii=False, default=str),
            ),
        )
        return int(cursor.lastrowid)
