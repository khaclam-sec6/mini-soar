"""Real-time alerting for Mini-SOAR (Stage 3).

Sends a Telegram message for incidents at severity >= medium
when ``TELEGRAM_BOT_TOKEN`` + ``TELEGRAM_CHAT_ID`` are configured
in ``.env``. Missing configuration is reported explicitly as
``skipped`` and network/API failures as ``unavailable`` — the
pipeline never crashes because alerting is not set up.

The bot token travels in the request URL (that is how the
Telegram Bot API works), so error reasons are reduced to the
exception type / HTTP status: the raw exception text, which
could contain the URL and therefore the token, is never
returned or logged.
"""

from __future__ import annotations

import os

import requests
from dotenv import load_dotenv

from app.enricher import ROOT
from app.ticketing import SEVERITY_ORDER

load_dotenv(ROOT / ".env")

HTTP_TIMEOUT_SECONDS = 10
MIN_ALERT_SEVERITY = "medium"


_PLACEHOLDERS = {"", "''", '""', "change-me"}


def _env(name: str, override: str | None) -> str:
    value = override if override is not None else os.getenv(name)
    value = (value or "").strip()
    # Placeholder values left in .env count as "not configured".
    return "" if value in _PLACEHOLDERS else value


def _escape_markdown(value) -> str:
    """Escape legacy-Markdown metacharacters in dynamic values
    (usernames like j.doe are fine, but lockout_pattern values
    contain underscores that would start italics)."""
    text = str(value)
    for char in ("\\", "_", "*", "`", "["):
        text = text.replace(char, "\\" + char)
    return text


def build_alert_text(incident: dict, ticket: dict | None = None) -> str:
    details = incident.get("details") or {}
    vpn = details.get("vpn_context") or {}
    severity = str(incident.get("severity", "unknown")).upper()
    lines = [
        f"🚨 *Mini-SOAR alert — {severity}*",
        "",
        f"*Event:* {_escape_markdown(incident.get('event_type'))}",
        f"*Risk score:* {incident.get('risk_score')}/100",
        f"*Target user:* {_escape_markdown(details.get('target_user'))}",
        f"*Source IP:* {_escape_markdown(details.get('source_ip'))}",
        f"*Failed logons:* {details.get('failed_logons_total')}",
        f"*VPN pattern:* {_escape_markdown(vpn.get('lockout_pattern'))}",
    ]
    if vpn.get("vpn_session_owner"):
        lines.append(
            f"*VPN session owner:* "
            f"{_escape_markdown(vpn.get('vpn_session_owner'))}"
        )
    lines += [
        f"*MITRE:* T1110 Brute Force",
        f"*Human approval required:* {incident.get('requires_human_approval')}",
        "",
        _escape_markdown(incident.get("summary", "")),
    ]
    if ticket and ticket.get("ticket_url"):
        lines += ["", f"*Ticket:* {ticket['ticket_url']}"]
    return "\n".join(lines)


def send_telegram_alert(
    incident: dict,
    ticket: dict | None = None,
    bot_token: str | None = None,
    chat_id: str | None = None,
) -> dict:
    """Send one Telegram alert for an incident.

    Returns one of:
        {"status": "sent", "message_id": ...}
        {"status": "skipped", "reason": "below_medium_threshold"}
        {"status": "skipped", "reason": "missing_telegram_config",
         "missing": ["TELEGRAM_BOT_TOKEN", ...]}
        {"status": "unavailable", "reason": <exception type>,
         "http_status": <int, when known>}
    """
    severity = str(incident.get("severity", "low")).lower()
    if SEVERITY_ORDER.get(severity, 0) < SEVERITY_ORDER[MIN_ALERT_SEVERITY]:
        return {"status": "skipped", "reason": "below_medium_threshold"}

    bot_token = _env("TELEGRAM_BOT_TOKEN", bot_token)
    chat_id = _env("TELEGRAM_CHAT_ID", chat_id)
    missing = [
        name for name, value in (
            ("TELEGRAM_BOT_TOKEN", bot_token),
            ("TELEGRAM_CHAT_ID", chat_id),
        ) if not value
    ]
    if missing:
        return {
            "status": "skipped",
            "reason": "missing_telegram_config",
            "missing": missing,
        }

    try:
        resp = requests.post(
            f"https://api.telegram.org/bot{bot_token}/sendMessage",
            json={
                "chat_id": chat_id,
                "text": build_alert_text(incident, ticket),
                "parse_mode": "Markdown",
                "disable_web_page_preview": True,
            },
            timeout=HTTP_TIMEOUT_SECONDS,
        )
        resp.raise_for_status()
        data = resp.json()
    except (requests.RequestException, ValueError) as exc:
        result = {"status": "unavailable", "reason": type(exc).__name__}
        response = getattr(exc, "response", None)
        if response is not None and getattr(response, "status_code", None):
            result["http_status"] = response.status_code
        return result

    if not data.get("ok"):
        return {"status": "unavailable", "reason": "telegram_api_not_ok"}
    return {
        "status": "sent",
        "message_id": (data.get("result") or {}).get("message_id"),
    }
