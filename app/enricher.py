"""IOC & context enrichment for Mini-SOAR (Stage 2).

Three kinds of context are added to a parsed FAILED_LOGON_ACTIVITY:

1. VPN session correlation against ``data/vpn_sessions.json`` —
   is the source IP a VPN address, whose session is it, and does
   the pattern look like someone else's VPN session being used to
   attack the target account?
2. Lockout history in SQLite (``data/incidents.db``) — how often
   was this account already locked out in the last 24 hours?
3. Public-IP reputation via AbuseIPDB / VirusTotal — only for
   public IPs and only when an API key is configured. Internal
   IPs, missing keys and network failures are reported explicitly
   (``skipped`` / ``unavailable``), never silently treated as clean.
"""

from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_VPN_SESSIONS = ROOT / "data" / "vpn_sessions.json"
DEFAULT_DB_PATH = ROOT / "data" / "incidents.db"

load_dotenv(ROOT / ".env")

HTTP_TIMEOUT_SECONDS = 5


# ---------------------------------------------------------------- IP utils

def is_internal_ip(ip: str | None) -> bool:
    """True for RFC1918 / loopback / link-local / reserved addresses.

    Unparseable or missing values count as internal: threat-intel
    lookups must never fire on something that is not a valid
    public IP.
    """
    if not ip:
        return True
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


# ------------------------------------------------------------ VPN context

def load_vpn_sessions(path: Path | str | None = None) -> list[dict]:
    """Load active VPN sessions; missing/corrupt file -> empty list."""
    sessions_path = Path(path) if path else DEFAULT_VPN_SESSIONS
    try:
        with open(sessions_path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return []
    if isinstance(data, dict):  # tolerate {"sessions": [...]}
        data = data.get("sessions", [])
    return [s for s in data if isinstance(s, dict)]


def get_vpn_context(
    source_ip: str | None,
    target_user: str | None,
    sessions: list[dict] | None = None,
    sessions_path: Path | str | None = None,
) -> dict:
    """Correlate a source IP with active VPN sessions.

    lockout_pattern:
        other_users_vpn_session — IP belongs to a different user
            than the account under attack (possible session abuse
            or a compromised device; needs human verification).
        own_vpn_session — IP belongs to the target user themself
            (often a stale saved password; lower risk).
        none — IP is not a known active VPN session.
    """
    if sessions is None:
        sessions = load_vpn_sessions(sessions_path)

    match = None
    for session in sessions:
        if str(session.get("ip", "")).strip() == str(source_ip or "").strip():
            if str(session.get("status", "active")).lower() == "active":
                match = session
                break

    if match is None:
        return {
            "is_vpn_ip": False,
            "vpn_session_owner": None,
            "client_device": None,
            "gateway": None,
            "connected_at": None,
            "lockout_pattern": "none",
        }

    owner = match.get("username")
    if owner and target_user and owner.lower() == str(target_user).lower():
        pattern = "own_vpn_session"
    elif owner:
        pattern = "other_users_vpn_session"
    else:
        pattern = "none"

    return {
        "is_vpn_ip": True,
        "vpn_session_owner": owner,
        "client_device": match.get("device"),
        "gateway": match.get("gateway"),
        "connected_at": match.get("connected_at"),
        "lockout_pattern": pattern,
    }


# ------------------------------------------------------- lockout history

def _connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path else DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(path)


def init_db(db_path: Path | str | None = None) -> None:
    with closing(_connect(db_path)) as conn, conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS lockout_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                source_ip TEXT,
                timestamp TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT 'FAILED_LOGON_EXCEEDED'
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_lockout_user_time "
            "ON lockout_history (username, timestamp)"
        )


def record_lockout(
    username: str,
    source_ip: str | None = None,
    reason: str = "FAILED_LOGON_EXCEEDED",
    timestamp: datetime | None = None,
    db_path: Path | str | None = None,
) -> None:
    """Record one lockout. Callers must NOT call this on every
    ingest of the same incident, or the 24h count (and therefore
    the risk score) inflates itself — dedup lands in Stage 4."""
    init_db(db_path)
    ts = timestamp or datetime.now(timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    with closing(_connect(db_path)) as conn, conn:
        conn.execute(
            "INSERT INTO lockout_history (username, source_ip, timestamp, reason) "
            "VALUES (?, ?, ?, ?)",
            (username, source_ip, ts.astimezone(timezone.utc).isoformat(), reason),
        )


def get_lockouts_last_24h(
    username: str | None,
    now: datetime | None = None,
    db_path: Path | str | None = None,
) -> int:
    if not username:
        return 0
    init_db(db_path)
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    since = (current - timedelta(hours=24)).astimezone(timezone.utc).isoformat()
    with closing(_connect(db_path)) as conn, conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM lockout_history "
            "WHERE username = ? AND timestamp >= ?",
            (username, since),
        ).fetchone()
    return int(row[0]) if row else 0


# ------------------------------------------------------------ threat intel

def _skipped(reason: str) -> dict:
    return {"status": "skipped", "reason": reason}


def _configured_key(value: str | None) -> str:
    """Normalize an API key from .env; placeholder values
    (empty, '', "", change-me) count as not configured."""
    key = (value or "").strip()
    return "" if key in {"", "''", '""', "change-me"} else key


def check_abuseipdb(ip: str | None, api_key: str | None = None) -> dict:
    """AbuseIPDB reputation. Skips internal IPs / missing key;
    network or API errors return status=unavailable, never raise."""
    if is_internal_ip(ip):
        return _skipped("internal_ip")
    key = _configured_key(
        api_key if api_key is not None else os.getenv("ABUSEIPDB_API_KEY")
    )
    if not key:
        return _skipped("missing_api_key")
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 30},
            headers={"Key": key, "Accept": "application/json"},
            timeout=HTTP_TIMEOUT_SECONDS,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {})
    except (requests.RequestException, ValueError) as exc:
        return {"status": "unavailable", "reason": type(exc).__name__}
    return {
        "status": "ok",
        "abuse_confidence_score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "country_code": data.get("countryCode"),
        "usage_type": data.get("usageType"),
        "is_whitelisted": data.get("isWhitelisted"),
    }


def check_virustotal(ip: str | None, api_key: str | None = None) -> dict:
    """VirusTotal IP verdicts. Same skip/unavailable contract."""
    if is_internal_ip(ip):
        return _skipped("internal_ip")
    key = _configured_key(
        api_key if api_key is not None else os.getenv("VIRUSTOTAL_API_KEY")
    )
    if not key:
        return _skipped("missing_api_key")
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": key, "Accept": "application/json"},
            timeout=HTTP_TIMEOUT_SECONDS,
        )
        resp.raise_for_status()
        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
    except (requests.RequestException, ValueError) as exc:
        return {"status": "unavailable", "reason": type(exc).__name__}
    return {
        "status": "ok",
        "malicious": stats.get("malicious"),
        "suspicious": stats.get("suspicious"),
        "harmless": stats.get("harmless"),
        "undetected": stats.get("undetected"),
        "country": attrs.get("country"),
        "reputation": attrs.get("reputation"),
    }


def get_threat_intel(ip: str | None) -> dict:
    """Combined threat-intel block for the scorer / Shuffle payload."""
    internal = is_internal_ip(ip)
    return {
        "source_ip": ip,
        "is_internal": internal,
        "classification": "RFC1918_Internal_Address" if internal else "Public_Address",
        "abuseipdb": check_abuseipdb(ip),
        "virustotal": check_virustotal(ip),
    }
