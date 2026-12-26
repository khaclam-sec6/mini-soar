"""Incident ticketing for Mini-SOAR (Stage 3).

Creates a GitHub Issue for incidents at severity >= medium when
``GITHUB_TOKEN`` + ``GITHUB_REPO_OWNER`` + ``GITHUB_REPO_NAME``
are configured in ``.env``. Missing configuration is reported
explicitly as ``skipped`` (never silently dropped, never a
crash), and network/API failures return ``unavailable``.

The token is only ever sent in the Authorization header. It is
never included in the ticket body, the return value, or error
reasons (exception messages are reduced to their type name).
"""

from __future__ import annotations

import os

import requests
from dotenv import load_dotenv

from app.enricher import ROOT

load_dotenv(ROOT / ".env")

HTTP_TIMEOUT_SECONDS = 10
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
MIN_TICKET_SEVERITY = "medium"


_PLACEHOLDERS = {"", "''", '""', "change-me"}


def _env(name: str, override: str | None) -> str:
    value = override if override is not None else os.getenv(name)
    value = (value or "").strip()
    # Placeholder values left in .env count as "not configured",
    # so dispatch reports skipped instead of calling the real
    # API with an empty token.
    return "" if value in _PLACEHOLDERS else value


def build_ticket_title(incident: dict) -> str:
    details = incident.get("details") or {}
    severity = str(incident.get("severity", "unknown")).upper()
    return (
        f"[{severity}] {incident.get('event_type', 'FAILED_LOGON_ACTIVITY')} "
        f"{details.get('target_user')} from {details.get('source_ip')} "
        f"(risk {incident.get('risk_score')}/100)"
    )


def build_ticket_body(incident: dict) -> str:
    """Markdown technical summary for the SOC analyst."""
    details = incident.get("details") or {}
    vpn = details.get("vpn_context") or {}
    intel = details.get("external_intel") or {}
    mitre = incident.get("mitre_technique") or {}

    factors = "\n".join(
        f"- {f.get('points'):+d} — {f.get('reason')}"
        for f in incident.get("risk_factors", [])
    ) or "- (none)"

    abuse = intel.get("abuseipdb") or {}
    vt = intel.get("virustotal") or {}

    lines = [
        "## Summary",
        "",
        str(incident.get("summary", "")),
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Severity | **{incident.get('severity')}** |",
        f"| Risk score | {incident.get('risk_score')}/100 |",
        f"| Event ID | {incident.get('event_id')} |",
        f"| Target user | {details.get('target_user')} |",
        f"| Affected users | {', '.join(details.get('affected_users') or [])} |",
        f"| Source IP | {details.get('source_ip')} "
        f"({'internal' if details.get('is_internal_ip') else 'public'}) |",
        f"| Workstations | {', '.join(details.get('workstations') or [])} |",
        f"| Caller computers | {', '.join(details.get('caller_computers') or [])} |",
        f"| Failed logons | {details.get('failed_logons_total')} |",
        f"| Event codes | {details.get('event_code_counts')} |",
        f"| Failure codes | {details.get('failure_codes')} |",
        f"| Attempts rate | {details.get('attempts_rate')} |",
        f"| First seen | {details.get('first_seen')} |",
        f"| Last seen | {details.get('last_seen')} |",
        f"| Previous lockouts (24h) | {details.get('previous_lockouts_24h')} |",
        f"| MITRE ATT&CK | [{mitre.get('id')} {mitre.get('name')}]"
        f"({mitre.get('url')}) |",
        "",
        "## VPN context",
        "",
        f"- Pattern: `{vpn.get('lockout_pattern')}`",
        f"- Session owner: {vpn.get('vpn_session_owner')}",
        f"- Device: {vpn.get('client_device')}",
        f"- Gateway: {vpn.get('gateway')}",
        f"- Connected at: {vpn.get('connected_at')}",
        "",
        "## Threat intel",
        "",
        f"- Classification: {intel.get('classification')}",
        f"- AbuseIPDB: {abuse.get('status')}"
        + (f" ({abuse.get('reason')})" if abuse.get("reason") else "")
        + (f", score {abuse.get('abuse_confidence_score')}"
           if abuse.get("abuse_confidence_score") is not None else ""),
        f"- VirusTotal: {vt.get('status')}"
        + (f" ({vt.get('reason')})" if vt.get("reason") else "")
        + (f", malicious {vt.get('malicious')}"
           if vt.get("malicious") is not None else ""),
        "",
        "## Risk factors",
        "",
        factors,
        "",
        "## Recommended action",
        "",
        str(incident.get("recommended_action", "")),
        "",
        f"- Requires human approval: {incident.get('requires_human_approval')}",
        f"- Auto-block allowed: {incident.get('auto_block_allowed')}",
        "",
        "_Created automatically by Mini-SOAR._",
    ]
    return "\n".join(lines)


def create_github_ticket(
    incident: dict,
    token: str | None = None,
    owner: str | None = None,
    repo: str | None = None,
) -> dict:
    """Create a GitHub Issue ticket for one incident.

    Returns one of:
        {"status": "created", "ticket_url": ..., "ticket_number": ...}
        {"status": "skipped", "reason": "below_medium_threshold"}
        {"status": "skipped", "reason": "missing_github_config",
         "missing": ["GITHUB_TOKEN", ...]}
        {"status": "unavailable", "reason": <exception type>,
         "http_status": <int, when known>}
    """
    severity = str(incident.get("severity", "low")).lower()
    if SEVERITY_ORDER.get(severity, 0) < SEVERITY_ORDER[MIN_TICKET_SEVERITY]:
        return {"status": "skipped", "reason": "below_medium_threshold"}

    token = _env("GITHUB_TOKEN", token)
    owner = _env("GITHUB_REPO_OWNER", owner)
    repo = _env("GITHUB_REPO_NAME", repo)
    missing = [
        name for name, value in (
            ("GITHUB_TOKEN", token),
            ("GITHUB_REPO_OWNER", owner),
            ("GITHUB_REPO_NAME", repo),
        ) if not value
    ]
    if missing:
        return {
            "status": "skipped",
            "reason": "missing_github_config",
            "missing": missing,
        }

    payload = {
        "title": build_ticket_title(incident),
        "body": build_ticket_body(incident),
        "labels": ["security", "MITRE-T1110", severity],
    }
    try:
        resp = requests.post(
            f"https://api.github.com/repos/{owner}/{repo}/issues",
            json=payload,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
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

    return {
        "status": "created",
        "ticket_url": data.get("html_url"),
        "ticket_number": data.get("number"),
    }
