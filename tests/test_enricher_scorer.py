"""Stage 2 tests for app.enricher + app.scorer.

Runnable two ways:
    .venv\\Scripts\\python tests\\test_enricher_scorer.py
    .venv\\Scripts\\python -m pytest tests -q   (pytest in requirements-dev.txt)

Threat-intel HTTP calls are mocked — no real API key needed.
"""

import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import enricher  # noqa: E402
from app.parser import parse_failed_logon_events  # noqa: E402
from app.scorer import calculate_risk  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def load_sample_parsed() -> dict:
    with open(ROOT / "data" / "sample_events.json", encoding="utf-8") as f:
        return parse_failed_logon_events(json.load(f))


def test_sample_case_is_high_with_human_approval():
    """j.doe, 10 failures/5m from r.roe's VPN IP -> 65, HIGH.

    This is the corrected severity: the Gemini doc's table gave
    80/critical while its test matrix expected medium. High +
    human approval is the one consistent answer, and another
    user's VPN IP must never be auto-blocked.
    """
    parsed = load_sample_parsed()
    vpn_ctx = enricher.get_vpn_context(parsed["source_ip"], parsed["primary_user"])
    assert vpn_ctx["is_vpn_ip"] is True
    assert vpn_ctx["vpn_session_owner"] == "r.roe"
    assert vpn_ctx["client_device"] == "LAPTOP-RROE-MAC"
    assert vpn_ctx["lockout_pattern"] == "other_users_vpn_session"

    intel = enricher.get_threat_intel(parsed["source_ip"])
    assert intel["is_internal"] is True
    assert intel["abuseipdb"] == {"status": "skipped", "reason": "internal_ip"}
    assert intel["virustotal"] == {"status": "skipped", "reason": "internal_ip"}

    incident = calculate_risk(parsed, vpn_ctx, intel, lockouts_24h=0)
    assert incident["risk_score"] == 65, incident["risk_factors"]
    assert incident["severity"] == "high"
    assert incident["requires_human_approval"] is True
    assert incident["auto_block_allowed"] is False
    assert incident["mitre_technique"]["id"] == "T1110"
    assert incident["details"]["target_user"] == "j.doe"


def test_own_vpn_session_scores_lower():
    parsed = load_sample_parsed()
    parsed["primary_user"] = "r.roe"  # attacks own account from own VPN IP
    vpn_ctx = enricher.get_vpn_context(parsed["source_ip"], "r.roe")
    assert vpn_ctx["lockout_pattern"] == "own_vpn_session"
    incident = calculate_risk(parsed, vpn_ctx, None, lockouts_24h=0)
    assert incident["risk_score"] == 35, incident["risk_factors"]  # 30+10-5
    assert incident["severity"] == "medium"
    assert incident["risk_score"] < 65


def test_public_ip_bad_threat_intel_is_critical():
    parsed = load_sample_parsed()
    parsed["source_ip"] = "203.0.113.66"  # TEST-NET-3, documentation range
    # 203.0.113.0/24 is is_private in Python (documentation range),
    # so use a plainly public address for the scorer path instead.
    parsed["source_ip"] = "45.155.204.10"
    vpn_ctx = enricher.get_vpn_context(parsed["source_ip"], parsed["primary_user"])
    assert vpn_ctx["lockout_pattern"] == "none"
    intel = {
        "source_ip": parsed["source_ip"],
        "is_internal": False,
        "classification": "Public_Address",
        "abuseipdb": {"status": "ok", "abuse_confidence_score": 92},
        "virustotal": {"status": "ok", "malicious": 7, "suspicious": 1},
    }
    incident = calculate_risk(parsed, vpn_ctx, intel, lockouts_24h=0)
    assert incident["risk_score"] == 85, incident["risk_factors"]  # 30+10+10+35
    assert incident["severity"] == "critical"
    assert incident["auto_block_allowed"] is True
    assert incident["requires_human_approval"] is False


def test_threat_intel_skips_and_unavailable():
    # Internal IP: skipped even with a key present.
    assert enricher.check_abuseipdb("10.8.4.33", api_key="x")["reason"] == "internal_ip"
    assert enricher.check_virustotal("192.168.1.5", api_key="x")["reason"] == "internal_ip"
    # Public IP, no key: skipped, explicit.
    with patch.dict("os.environ", {}, clear=True):
        assert enricher.check_abuseipdb("45.155.204.10")["reason"] == "missing_api_key"
        assert enricher.check_virustotal("45.155.204.10")["reason"] == "missing_api_key"
    # Network failure: unavailable, never raises.
    with patch.object(enricher.requests, "get",
                      side_effect=enricher.requests.ConnectionError("down")):
        result = enricher.check_abuseipdb("45.155.204.10", api_key="x")
        assert result["status"] == "unavailable"
    # Mocked success path parses the real API shapes.
    abuse_resp = MagicMock()
    abuse_resp.json.return_value = {"data": {
        "abuseConfidenceScore": 92, "totalReports": 140,
        "countryCode": "NL", "usageType": "Data Center", "isWhitelisted": False}}
    vt_resp = MagicMock()
    vt_resp.json.return_value = {"data": {"attributes": {
        "last_analysis_stats": {"malicious": 7, "suspicious": 1,
                                "harmless": 60, "undetected": 20},
        "country": "NL", "reputation": -42}}}
    with patch.object(enricher.requests, "get", return_value=abuse_resp):
        result = enricher.check_abuseipdb("45.155.204.10", api_key="x")
        assert result["status"] == "ok" and result["abuse_confidence_score"] == 92
    with patch.object(enricher.requests, "get", return_value=vt_resp):
        result = enricher.check_virustotal("45.155.204.10", api_key="x")
        assert result["status"] == "ok" and result["malicious"] == 7


def test_lockout_history_24h_adds_points():
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "incidents.db"
        now = datetime(2026, 3, 30, 9, 0, tzinfo=timezone.utc)
        assert enricher.get_lockouts_last_24h("j.doe", now=now, db_path=db) == 0
        enricher.record_lockout("j.doe", "10.8.4.33",
                                timestamp=now - timedelta(hours=2), db_path=db)
        enricher.record_lockout("j.doe", "10.8.4.33",
                                timestamp=now - timedelta(hours=30), db_path=db)
        # Only the one inside 24h counts.
        assert enricher.get_lockouts_last_24h("j.doe", now=now, db_path=db) == 1

    parsed = load_sample_parsed()
    vpn_ctx = enricher.get_vpn_context(parsed["source_ip"], parsed["primary_user"])
    base = calculate_risk(parsed, vpn_ctx, None, lockouts_24h=0)
    one = calculate_risk(parsed, vpn_ctx, None, lockouts_24h=1)
    two = calculate_risk(parsed, vpn_ctx, None, lockouts_24h=2)
    assert (base["risk_score"], one["risk_score"], two["risk_score"]) == (65, 73, 80)
    # Even at critical, another user's VPN IP is never auto-blocked.
    assert two["severity"] == "critical"
    assert two["auto_block_allowed"] is False
    assert two["requires_human_approval"] is True


def test_is_internal_ip():
    assert enricher.is_internal_ip("10.8.4.33") is True
    assert enricher.is_internal_ip("172.16.0.9") is True
    assert enricher.is_internal_ip("127.0.0.1") is True
    assert enricher.is_internal_ip("45.155.204.10") is False
    assert enricher.is_internal_ip("not-an-ip") is True
    assert enricher.is_internal_ip(None) is True


if __name__ == "__main__":
    tests = [
        test_sample_case_is_high_with_human_approval,
        test_own_vpn_session_scores_lower,
        test_public_ip_bad_threat_intel_is_critical,
        test_threat_intel_skips_and_unavailable,
        test_lockout_history_24h_adds_points,
        test_is_internal_ip,
    ]
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    parsed = load_sample_parsed()
    incident = calculate_risk(
        parsed,
        enricher.get_vpn_context(parsed["source_ip"], parsed["primary_user"]),
        enricher.get_threat_intel(parsed["source_ip"]),
        lockouts_24h=0,
    )
    print()
    print(json.dumps(incident, indent=2, ensure_ascii=False))
    print()
    print(f"ALL TESTS PASSED ({len(tests)}/{len(tests)})")
