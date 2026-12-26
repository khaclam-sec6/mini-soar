"""Risk scoring for Mini-SOAR (Stage 2).

Scoring table — REVISED from the Gemini process doc, on purpose.

The original table scored the sample case (j.doe, 10 failures in
5 minutes from r.roe's VPN IP) at 80 = critical, while the doc's
own test matrix expected medium and human approval. Both cannot
be true, and auto-blocking another employee's VPN address on a
first incident would lock out a possibly innocent user.

Revised table (only the highest tier of each group applies):

    Failed logons        >=10: +30   >=5: +18   >=3: +8
    Burst (attempts/5m)  >=5:  +10   >=3: +5
    VPN context          other user's session: +25
                         unknown internal source: +10
                         own session: -5 (likely stale password)
    Public source IP     +10 (internet-facing attacker)
    Lockouts last 24h    1: +8   >=2: +15
    Threat intel         AbuseIPDB >=50 or VT malicious >=3: +35
                         any positive signal: +15

Severity bands (unchanged from the doc):
    low <35 · medium 35-59 · high 60-79 · critical >=80

Sample case: 30 + 10 + 25 = 65 -> HIGH. One consistent severity:
serious enough for a ticket, an alert and human approval, but an
internal VPN address belonging to another user is NEVER
auto-blocked (``auto_block_allowed`` stays False); a human must
verify with both users first. Critical + auto-block is reserved
for public IPs with bad threat intel (e.g. 30+10+10+35 = 85).
"""

from __future__ import annotations

from app.enricher import is_internal_ip

MITRE_TECHNIQUE = {
    "id": "T1110",
    "name": "Brute Force",
    "url": "https://attack.mitre.org/techniques/T1110/",
    "sub_techniques": [
        {"id": "T1110.001", "name": "Password Guessing"},
        {"id": "T1110.003", "name": "Password Spraying"},
    ],
}


def _severity(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def _threat_intel_points(threat_intel: dict | None) -> tuple[int, str | None]:
    if not threat_intel:
        return 0, None
    abuse = threat_intel.get("abuseipdb") or {}
    vt = threat_intel.get("virustotal") or {}
    abuse_score = abuse.get("abuse_confidence_score") or 0
    vt_malicious = vt.get("malicious") or 0
    vt_suspicious = vt.get("suspicious") or 0
    if abuse_score >= 50 or vt_malicious >= 3:
        return 35, (
            f"Threat intel strongly negative "
            f"(AbuseIPDB={abuse_score}, VT malicious={vt_malicious})"
        )
    if abuse_score > 0 or vt_malicious > 0 or vt_suspicious > 0:
        return 15, (
            f"Threat intel positive signal "
            f"(AbuseIPDB={abuse_score}, VT malicious={vt_malicious}, "
            f"suspicious={vt_suspicious})"
        )
    return 0, None


def calculate_risk(
    parsed: dict,
    vpn_ctx: dict | None = None,
    threat_intel: dict | None = None,
    lockouts_24h: int = 0,
) -> dict:
    """Score one parsed FAILED_LOGON_ACTIVITY with its context.

    Returns the enriched incident dict that Stage 3 will send to
    Shuffle / ticketing / alerting. ``severity`` lives at the top
    level of this dict — Stage 3/5 must read it from here, not
    from a nested ``incident_data`` (one of the doc's bugs).
    """
    vpn_ctx = vpn_ctx or {}
    factors: list[dict] = []

    def add(points: int, reason: str) -> None:
        if points:
            factors.append({"points": points, "reason": reason})

    failures = int(parsed.get("total_failures") or 0)
    if failures >= 10:
        add(30, f"{failures} failed logons (>=10)")
    elif failures >= 5:
        add(18, f"{failures} failed logons (>=5)")
    elif failures >= 3:
        add(8, f"{failures} failed logons (>=3)")

    attempts_5m = int((parsed.get("attempts_rate") or {}).get("5m") or 0)
    if attempts_5m >= 5:
        add(10, f"Burst: {attempts_5m} attempts in 5 minutes")
    elif attempts_5m >= 3:
        add(5, f"Burst: {attempts_5m} attempts in 5 minutes")

    pattern = vpn_ctx.get("lockout_pattern", "none")
    source_ip = parsed.get("source_ip")
    internal = is_internal_ip(source_ip)
    if pattern == "other_users_vpn_session":
        add(25, "Source IP is another user's active VPN session "
                f"({vpn_ctx.get('vpn_session_owner')})")
    elif pattern == "own_vpn_session":
        add(-5, "Source IP is the target user's own VPN session "
                "(likely stale saved password)")
    elif internal:
        add(10, "Unknown internal source (not a known VPN session)")

    if not internal:
        add(10, "Public source IP (internet-facing)")

    if lockouts_24h >= 2:
        add(15, f"{lockouts_24h} lockouts in last 24h")
    elif lockouts_24h == 1:
        add(8, "1 lockout in last 24h")

    intel_points, intel_reason = _threat_intel_points(threat_intel)
    if intel_points and intel_reason:
        add(intel_points, intel_reason)

    score = max(0, min(100, sum(f["points"] for f in factors)))
    severity = _severity(score)

    # Safety rule: never auto-block an internal / VPN address.
    # Auto-block is only allowed for public IPs at critical.
    auto_block_allowed = (not internal) and severity == "critical"
    requires_human_approval = severity in ("high", "critical") and not auto_block_allowed

    target_user = parsed.get("primary_user")
    if pattern == "other_users_vpn_session":
        recommended = (
            "Human approval required: verify with both "
            f"{target_user} and VPN session owner "
            f"{vpn_ctx.get('vpn_session_owner')} before any containment; "
            "do NOT auto-block another user's VPN IP. If unexplained, "
            "revoke the VPN session and force password reset."
        )
    elif severity == "critical":
        recommended = (
            "Auto-block source IP, force password reset, revoke "
            "sessions, open critical ticket."
        )
    elif severity == "high":
        recommended = (
            "Human approval: isolate source / temporarily lock "
            "account, verify with the user via a secondary channel."
        )
    elif severity == "medium":
        recommended = (
            "Alert SOC, verify with the user via a secondary "
            "channel, monitor for further attempts."
        )
    else:
        recommended = "Log for audit only; no ticket unless it repeats."

    summary = (
        f"{failures} failed logons for {target_user} from {source_ip} "
        f"({pattern}); risk {score}/100 ({severity})."
    )

    return {
        "event_type": parsed.get("event_type", "FAILED_LOGON_ACTIVITY"),
        "event_id": parsed.get("event_id"),
        "severity": severity,
        "risk_score": score,
        "risk_factors": factors,
        "summary": summary,
        "recommended_action": recommended,
        "requires_human_approval": requires_human_approval,
        "auto_block_allowed": auto_block_allowed,
        "mitre_technique": MITRE_TECHNIQUE,
        "details": {
            "target_user": target_user,
            "affected_users": parsed.get("affected_users"),
            "source_ip": source_ip,
            "is_internal_ip": internal,
            "workstations": parsed.get("workstations"),
            "caller_computers": parsed.get("caller_computers"),
            "failed_logons_total": failures,
            "failure_codes": parsed.get("failure_codes"),
            "event_code_counts": parsed.get("event_code_counts"),
            "attempts_rate": parsed.get("attempts_rate"),
            "first_seen": parsed.get("first_seen"),
            "last_seen": parsed.get("last_seen"),
            "vpn_context": vpn_ctx,
            "previous_lockouts_24h": lockouts_24h,
            "external_intel": threat_intel,
        },
    }
