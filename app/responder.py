"""Active response — dry-run first (Stage 4).

Containment actions (block IP / lock user) are SIMULATED by
default: the exact firewall / account command that WOULD run is
built, logged and written to an audit table, but nothing is
actually blocked or locked. Real enforcement is deliberately not
implemented yet — asking for it (``dry_run=False``) returns
``not_implemented`` instead of pretending success. Wiring real
firewall/AD commands needs its own stage, its own approval and
rollback (TTL) handling.

Safety rails, in order:
1. SYSTEM_ALLOWLIST — infrastructure IPs (loopback, VPN gateway,
   domain controller, core gateway, public DNS) can NEVER be
   blocked, approved or not. Touching one aborts the action.
2. Human approval is enforced by the API layer
   (``POST /response/execute``) using the scorer's
   ``requires_human_approval`` / ``auto_block_allowed`` flags;
   this module records who approved (or ``auto``).
3. Every attempt — executed, aborted or refused — writes an
   audit record to SQLite (``response_audit``) and a log line.
"""

from __future__ import annotations

import logging
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB_PATH = ROOT / "data" / "incidents.db"

logger = logging.getLogger("mini_soar.responder")

# Infrastructure that must never be blocked. Values follow the
# Gemini process doc's lab addressing; adjust per real network.
SYSTEM_ALLOWLIST = {
    "127.0.0.1",     # loopback
    "10.8.0.1",      # VPN gateway
    "10.8.0.2",      # Active Directory domain controller
    "192.168.1.1",   # core gateway
    "8.8.8.8",       # public DNS
}

DEFAULT_BLOCK_TTL_SECONDS = 1800  # 30 minutes, then auto-rollback

SUPPORTED_ACTIONS = ("block_ip", "lock_user")


def _connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path else DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(path)


def init_audit_db(db_path: Path | str | None = None) -> None:
    with closing(_connect(db_path)) as conn, conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS response_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT,
                incident_user TEXT,
                incident_source_ip TEXT,
                severity TEXT,
                risk_score INTEGER,
                approved_by TEXT,
                dry_run INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL,
                detail TEXT
            )
            """
        )


def _write_audit(record: dict, db_path: Path | str | None = None) -> int:
    init_audit_db(db_path)
    with closing(_connect(db_path)) as conn, conn:
        cursor = conn.execute(
            "INSERT INTO response_audit (timestamp, action, target, "
            "incident_user, incident_source_ip, severity, risk_score, "
            "approved_by, dry_run, status, detail) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record["timestamp"], record["action"], record["target"],
                record["incident_user"], record["incident_source_ip"],
                record["severity"], record["risk_score"],
                record["approved_by"], 1 if record["dry_run"] else 0,
                record["status"], record["detail"],
            ),
        )
        return int(cursor.lastrowid)


def _incident_field(incident: dict, *names: str):
    """Read a field from the incident root or its ``details`` —
    the scorer nests source_ip/target_user under ``details``."""
    details = incident.get("details") or {}
    for name in names:
        if incident.get(name):
            return incident[name]
        if details.get(name):
            return details[name]
    return None


def _simulated_command(action: str, target: str, ttl: int) -> str:
    if action == "block_ip":
        return (
            f"iptables -I INPUT -s {target} -j DROP "
            f"# auto-rollback after {ttl}s (TTL)"
        )
    return (
        f"Disable-ADAccount -Identity {target} "
        "# temporary lock, review before re-enable"
    )


def execute_containment_action(
    incident: dict,
    action: str,
    approved_by: str | None = None,
    dry_run: bool = True,
    ttl_seconds: int = DEFAULT_BLOCK_TTL_SECONDS,
    db_path: Path | str | None = None,
) -> dict:
    """Run (simulate) one containment action for an incident.

    Returns a result dict with ``status`` one of:
        dry_run_executed — simulated, command recorded, nothing
            actually blocked/locked.
        aborted_allowlist — target IP is protected infrastructure.
        not_implemented — real enforcement requested but not built.
        invalid_action — unknown action name or missing target.
    Every outcome is audit-logged; the result carries ``audit_id``.
    """
    incident = incident or {}
    source_ip = _incident_field(incident, "source_ip")
    target_user = _incident_field(incident, "primary_user", "target_user")
    target = source_ip if action == "block_ip" else target_user

    base = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "target": target,
        "incident_user": target_user,
        "incident_source_ip": source_ip,
        "severity": incident.get("severity"),
        "risk_score": incident.get("risk_score"),
        "approved_by": approved_by,
        "dry_run": dry_run,
    }

    def finish(status: str, detail: str, **extra) -> dict:
        audit_id = _write_audit(
            {**base, "status": status, "detail": detail}, db_path=db_path
        )
        logger.info(
            "response action=%s target=%s status=%s approved_by=%s "
            "dry_run=%s audit_id=%s",
            action, target, status, approved_by, dry_run, audit_id,
        )
        return {
            "status": status,
            "action": action,
            "target": target,
            "dry_run": dry_run,
            "approved_by": approved_by,
            "detail": detail,
            "audit_id": audit_id,
            **extra,
        }

    if action not in SUPPORTED_ACTIONS:
        return finish(
            "invalid_action",
            f"unsupported action {action!r}; supported: "
            f"{', '.join(SUPPORTED_ACTIONS)}",
        )

    if action == "block_ip" and str(source_ip).strip() in SYSTEM_ALLOWLIST:
        return finish(
            "aborted_allowlist",
            f"{source_ip} is in SYSTEM_ALLOWLIST (protected "
            "infrastructure); block aborted, nothing executed",
        )

    if not target:
        return finish(
            "invalid_action",
            "incident has no "
            f"{'source_ip' if action == 'block_ip' else 'primary_user'} "
            "to act on",
        )

    if not dry_run:
        return finish(
            "not_implemented",
            "real enforcement is not implemented yet; only dry-run "
            "simulation is available in this stage",
        )

    command = _simulated_command(action, str(target), ttl_seconds)
    return finish(
        "dry_run_executed",
        "dry-run only: command simulated, nothing actually "
        "blocked or locked",
        simulated_command=command,
        ttl_seconds=ttl_seconds if action == "block_ip" else None,
    )
