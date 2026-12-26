"""Stage 3 tests: FastAPI /ingest + GitHub ticket + Telegram alert.

Runnable two ways:
    .venv\\Scripts\\python tests\\test_stage3.py
    .venv\\Scripts\\python -m pytest tests -q

GitHub / Telegram HTTP calls are mocked — no real token needed.
Each ingest test uses a throwaway SQLite file (MINI_SOAR_DB_PATH)
so the lockout counter starts at a known state.
"""

import json
import os
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app import alerting, ticketing  # noqa: E402
from app.main import app  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TEST_API_KEY = "test-secret-key-stage3"


def load_sample_payload() -> dict:
    with open(ROOT / "data" / "sample_events.json", encoding="utf-8") as f:
        return json.load(f)


@contextmanager
def stage3_env(db_path: Path):
    """Deterministic env: known API key, empty lockout DB,
    no GitHub/Telegram config (dispatch must report skipped)."""
    overrides = {
        "API_SECRET_KEY": TEST_API_KEY,
        "MINI_SOAR_DB_PATH": str(db_path),
    }
    removed = ("GITHUB_TOKEN", "GITHUB_REPO_OWNER",
               "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID")
    saved = {k: os.environ.get(k) for k in list(overrides) + list(removed)}
    os.environ.update(overrides)
    for key in removed:
        os.environ.pop(key, None)
    try:
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def sample_incident(severity: str = "high", score: int = 65) -> dict:
    return {
        "event_type": "FAILED_LOGON_ACTIVITY",
        "event_id": "EVT-2026-90412",
        "severity": severity,
        "risk_score": score,
        "risk_factors": [{"points": 30, "reason": "10 failed logons (>=10)"}],
        "summary": "10 failed logons for j.doe from 10.8.4.33 "
                   "(other_users_vpn_session); risk 65/100 (high).",
        "recommended_action": "Human approval required.",
        "requires_human_approval": True,
        "auto_block_allowed": False,
        "mitre_technique": {
            "id": "T1110", "name": "Brute Force",
            "url": "https://attack.mitre.org/techniques/T1110/",
        },
        "details": {
            "target_user": "j.doe",
            "affected_users": ["j.doe"],
            "source_ip": "10.8.4.33",
            "is_internal_ip": True,
            "workstations": ["WIN-K3J8Q2"],
            "caller_computers": ["WS-0142"],
            "failed_logons_total": 10,
            "failure_codes": {"0x18": 6, "0xc000006a": 4},
            "event_code_counts": {"logon_4625": 0, "kerberos_4771": 6,
                                  "ntlm_4776": 4},
            "attempts_rate": {"5m": 10, "15m": 10, "30m": 10},
            "first_seen": "2026-03-30T08:42:01Z",
            "last_seen": "2026-03-30T08:45:08Z",
            "vpn_context": {
                "is_vpn_ip": True,
                "vpn_session_owner": "r.roe",
                "client_device": "LAPTOP-RROE-MAC",
                "gateway": "gw01-corp-ext",
                "connected_at": "2026-03-30T07:15:00Z",
                "lockout_pattern": "other_users_vpn_session",
            },
            "previous_lockouts_24h": 0,
            "external_intel": {
                "classification": "RFC1918_Internal_Address",
                "abuseipdb": {"status": "skipped", "reason": "internal_ip"},
                "virustotal": {"status": "skipped", "reason": "internal_ip"},
            },
        },
    }


# ------------------------------------------------------------- /ingest

def test_health():
    with TestClient(app) as client:
        resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_ingest_sample_case_high_ticket_alert_skipped():
    with tempfile.TemporaryDirectory() as tmp:
        with stage3_env(Path(tmp) / "incidents.db"):
            with TestClient(app) as client:
                resp = client.post(
                    "/ingest",
                    json=load_sample_payload(),
                    headers={"X-API-Key": TEST_API_KEY},
                )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "processed"
    assert body["severity"] == "high"          # top level, not nested
    assert body["risk_score"] == 65
    assert body["details"]["target_user"] == "j.doe"
    assert body["requires_human_approval"] is True
    # No GitHub token / Telegram bot configured yet -> explicit skip.
    assert body["ticket"]["status"] == "skipped"
    assert body["ticket"]["reason"] == "missing_github_config"
    assert body["alert"]["status"] == "skipped"
    assert body["alert"]["reason"] == "missing_telegram_config"
    assert body["lockout_recorded"] is True    # severity >= medium


def test_ingest_second_time_counts_recorded_lockout():
    """Lockout is recorded after scoring, so a NEW incident for
    the same user (different source IP, not a Stage 4 duplicate)
    sees 1 lockout in 24h. Re-ingesting the SAME incident is now
    deduplicated instead (TC06, tests/test_stage4.py)."""
    payload = load_sample_payload()
    other_source = load_sample_payload()
    for event in other_source["raw_events"]:
        event["source_ip"] = "10.8.4.55"  # a.smith's VPN session
    with tempfile.TemporaryDirectory() as tmp:
        with stage3_env(Path(tmp) / "incidents.db"):
            with TestClient(app) as client:
                first = client.post("/ingest", json=payload,
                                    headers={"X-API-Key": TEST_API_KEY})
                second = client.post("/ingest", json=other_source,
                                     headers={"X-API-Key": TEST_API_KEY})
    assert first.json()["risk_score"] == 65
    assert second.json()["duplicate"] is False
    assert second.json()["details"]["previous_lockouts_24h"] == 1
    assert second.json()["risk_score"] == 73


def test_ingest_wrong_or_missing_api_key_401():
    with tempfile.TemporaryDirectory() as tmp:
        with stage3_env(Path(tmp) / "incidents.db"):
            with TestClient(app) as client:
                wrong = client.post("/ingest", json=load_sample_payload(),
                                    headers={"X-API-Key": "wrong-key"})
                missing = client.post("/ingest", json=load_sample_payload())
    assert wrong.status_code == 401
    assert missing.status_code == 401


def test_ingest_empty_or_invalid_payload_400():
    with tempfile.TemporaryDirectory() as tmp:
        with stage3_env(Path(tmp) / "incidents.db"):
            with TestClient(app) as client:
                empty = client.post("/ingest", json={},
                                    headers={"X-API-Key": TEST_API_KEY})
                invalid = client.post(
                    "/ingest", content=b"not json",
                    headers={"X-API-Key": TEST_API_KEY,
                             "Content-Type": "application/json"},
                )
    assert empty.status_code == 400
    assert invalid.status_code == 400


def test_ingest_low_severity_no_ticket_no_alert_no_lockout():
    payload = {"raw_events": [{
        "timestamp": "2026-03-30T08:42:01Z", "event_code": 4625,
        "username": "j.doe", "source_ip": "10.8.4.99",
        "workstation": "WIN-K3J8Q2", "failure_code": "0xc000006a",
    }]}
    with tempfile.TemporaryDirectory() as tmp:
        with stage3_env(Path(tmp) / "incidents.db"):
            with TestClient(app) as client:
                resp = client.post("/ingest", json=payload,
                                   headers={"X-API-Key": TEST_API_KEY})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["severity"] == "low"
    assert body["ticket"] == {"status": "skipped",
                              "reason": "below_medium_threshold"}
    assert body["alert"] == {"status": "skipped",
                             "reason": "below_medium_threshold"}
    assert body["lockout_recorded"] is False


# ------------------------------------------------------------ ticketing

def test_ticket_created_with_mocked_github():
    resp = MagicMock()
    resp.json.return_value = {
        "html_url": "https://github.com/khaclam-sec6/mini-soar-incidents/issues/7",
        "number": 7,
    }
    with patch.object(ticketing.requests, "post", return_value=resp) as post:
        result = ticketing.create_github_ticket(
            sample_incident(), token="fake-token",
            owner="khaclam-sec6", repo="mini-soar-incidents",
        )
    assert result["status"] == "created"
    assert result["ticket_number"] == 7
    assert result["ticket_url"].endswith("/issues/7")
    sent = post.call_args.kwargs["json"]
    assert sent["labels"] == ["security", "MITRE-T1110", "high"]
    assert "[HIGH]" in sent["title"] and "j.doe" in sent["title"]
    assert "T1110" in sent["body"] and "r.roe" in sent["body"]
    assert "fake-token" not in sent["body"]


def test_ticket_skipped_missing_config_and_below_threshold():
    with patch.dict(os.environ, {}, clear=True):
        result = ticketing.create_github_ticket(sample_incident())
    assert result["status"] == "skipped"
    assert result["reason"] == "missing_github_config"
    assert "GITHUB_TOKEN" in result["missing"]

    result = ticketing.create_github_ticket(
        sample_incident(severity="low", score=10),
        token="fake-token", owner="o", repo="r",
    )
    assert result == {"status": "skipped", "reason": "below_medium_threshold"}


def test_ticket_unavailable_on_http_error():
    error = ticketing.requests.HTTPError("401 Unauthorized")
    error.response = MagicMock(status_code=401)
    with patch.object(ticketing.requests, "post", side_effect=error):
        result = ticketing.create_github_ticket(
            sample_incident(), token="fake-token", owner="o", repo="r",
        )
    assert result["status"] == "unavailable"
    assert result["http_status"] == 401
    assert "fake-token" not in str(result)


# ------------------------------------------------------------- alerting

def test_alert_sent_with_mocked_telegram():
    resp = MagicMock()
    resp.json.return_value = {"ok": True, "result": {"message_id": 42}}
    ticket = {"status": "created",
              "ticket_url": "https://github.com/o/r/issues/7"}
    with patch.object(alerting.requests, "post", return_value=resp) as post:
        result = alerting.send_telegram_alert(
            sample_incident(), ticket,
            bot_token="fake-bot-token", chat_id="123456",
        )
    assert result == {"status": "sent", "message_id": 42}
    sent = post.call_args.kwargs["json"]
    assert sent["chat_id"] == "123456"
    assert "HIGH" in sent["text"] and "65/100" in sent["text"]
    assert "j.doe" in sent["text"] and "10.8.4.33" in sent["text"]
    assert "https://github.com/o/r/issues/7" in sent["text"]
    assert "fake-bot-token" not in sent["text"]


def test_alert_skipped_missing_config_and_below_threshold():
    with patch.dict(os.environ, {}, clear=True):
        result = alerting.send_telegram_alert(sample_incident())
    assert result["status"] == "skipped"
    assert result["reason"] == "missing_telegram_config"
    assert "TELEGRAM_BOT_TOKEN" in result["missing"]

    result = alerting.send_telegram_alert(
        sample_incident(severity="low", score=10),
        bot_token="fake-bot-token", chat_id="123456",
    )
    assert result == {"status": "skipped", "reason": "below_medium_threshold"}


def test_placeholder_env_values_count_as_not_configured():
    """A .env left with '' / change-me placeholders must report
    skipped, not call the real APIs with an empty token."""
    with patch.dict(os.environ, {
        "GITHUB_TOKEN": "''", "GITHUB_REPO_OWNER": "''",
        "GITHUB_REPO_NAME": "mini-soar-incidents",
        "TELEGRAM_BOT_TOKEN": "''", "TELEGRAM_CHAT_ID": "''",
    }):
        ticket = ticketing.create_github_ticket(sample_incident())
        alert = alerting.send_telegram_alert(sample_incident())
    assert ticket["status"] == "skipped"
    assert ticket["reason"] == "missing_github_config"
    assert alert["status"] == "skipped"
    assert alert["reason"] == "missing_telegram_config"


def test_alert_unavailable_never_leaks_token():
    # Real requests exceptions embed the URL (with the bot token)
    # in their message; the result must not echo it.
    error = alerting.requests.ConnectionError(
        "failed https://api.telegram.org/botfake-bot-token/sendMessage"
    )
    with patch.object(alerting.requests, "post", side_effect=error):
        result = alerting.send_telegram_alert(
            sample_incident(), bot_token="fake-bot-token", chat_id="123456",
        )
    assert result["status"] == "unavailable"
    assert "fake-bot-token" not in str(result)


if __name__ == "__main__":
    tests = [
        test_health,
        test_ingest_sample_case_high_ticket_alert_skipped,
        test_ingest_second_time_counts_recorded_lockout,
        test_ingest_wrong_or_missing_api_key_401,
        test_ingest_empty_or_invalid_payload_400,
        test_ingest_low_severity_no_ticket_no_alert_no_lockout,
        test_ticket_created_with_mocked_github,
        test_ticket_skipped_missing_config_and_below_threshold,
        test_ticket_unavailable_on_http_error,
        test_alert_sent_with_mocked_telegram,
        test_alert_skipped_missing_config_and_below_threshold,
        test_placeholder_env_values_count_as_not_configured,
        test_alert_unavailable_never_leaks_token,
    ]
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"ALL TESTS PASSED ({len(tests)}/{len(tests)})")
