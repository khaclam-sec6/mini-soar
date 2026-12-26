"""Stage 4 tests: responder dry-run, human approval, dedup TC06.

Runnable two ways:
    .venv\\Scripts\\python tests\\test_stage4.py
    .venv\\Scripts\\python -m pytest tests -q

GitHub / Telegram HTTP calls are mocked in the dedup test.
"""

import json
import os
import sqlite3
import sys
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app import alerting, ticketing  # noqa: E402
from app.main import app  # noqa: E402
from app.responder import execute_containment_action  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TEST_API_KEY = "stage4-test-key"


def high_incident() -> dict:
    """Sample case shape: HIGH, approval required, no auto-block."""
    return {
        "event_type": "FAILED_LOGON_ACTIVITY",
        "severity": "high",
        "risk_score": 65,
        "requires_human_approval": True,
        "auto_block_allowed": False,
        "details": {"target_user": "j.doe", "source_ip": "10.8.4.33"},
    }


def critical_incident() -> dict:
    return {
        "event_type": "FAILED_LOGON_ACTIVITY",
        "severity": "critical",
        "risk_score": 85,
        "requires_human_approval": False,
        "auto_block_allowed": True,
        "details": {"target_user": "j.doe", "source_ip": "203.0.113.9"},
    }


@contextmanager
def stage4_env(db_path: Path):
    overrides = {"API_SECRET_KEY": TEST_API_KEY,
                 "MINI_SOAR_DB_PATH": str(db_path)}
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


def audit_rows(db_path: Path) -> list[tuple]:
    with closing(sqlite3.connect(db_path)) as conn:
        return conn.execute(
            "SELECT action, target, status, approved_by "
            "FROM response_audit ORDER BY id"
        ).fetchall()


def test_responder_dry_run_and_audit():
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "incidents.db"
        result = execute_containment_action(
            high_incident(), "block_ip", approved_by="lam",
            db_path=db)
        assert result["status"] == "dry_run_executed"
        assert result["dry_run"] is True
        assert "10.8.4.33" in result["simulated_command"]
        assert result["ttl_seconds"] == 1800
        assert result["audit_id"] == 1
        assert audit_rows(db) == [
            ("block_ip", "10.8.4.33", "dry_run_executed", "lam")]


def test_responder_allowlist_abort():
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "incidents.db"
        incident = high_incident()
        incident["details"]["source_ip"] = "8.8.8.8"
        result = execute_containment_action(
            incident, "block_ip", approved_by="lam", db_path=db)
        assert result["status"] == "aborted_allowlist"
        assert audit_rows(db)[0][2] == "aborted_allowlist"


def test_responder_real_enforcement_not_implemented():
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "incidents.db"
        result = execute_containment_action(
            critical_incident(), "block_ip", approved_by="auto",
            dry_run=False, db_path=db)
        assert result["status"] == "not_implemented"


def test_response_endpoint_requires_approval():
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "incidents.db"
        with stage4_env(db):
            client = TestClient(app)
            headers = {"X-API-Key": TEST_API_KEY}
            refused = client.post(
                "/response/execute", headers=headers,
                json={"incident": high_incident(), "action": "block_ip"})
            assert refused.status_code == 403

            approved = client.post(
                "/response/execute", headers=headers,
                json={"incident": high_incident(), "action": "block_ip",
                      "approved_by": "lam"})
            assert approved.status_code == 200
            response = approved.json()["response"]
            assert response["status"] == "dry_run_executed"
            assert response["audit_id"] >= 1

            auto = client.post(
                "/response/execute", headers=headers,
                json={"incident": critical_incident(),
                      "action": "block_ip"})
            assert auto.status_code == 200
            assert auto.json()["response"]["approved_by"] == "auto"

            no_key = client.post(
                "/response/execute",
                json={"incident": high_incident(),
                      "action": "block_ip", "approved_by": "lam"})
            assert no_key.status_code == 401


def test_ingest_deduplication_tc06():
    with open(ROOT / "data" / "sample_events.json", encoding="utf-8") as f:
        payload = json.load(f)
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "incidents.db"
        with stage4_env(db):
            client = TestClient(app)
            headers = {"X-API-Key": TEST_API_KEY}
            first = client.post("/ingest", headers=headers, json=payload)
            assert first.status_code == 200
            assert first.json()["duplicate"] is False
            assert first.json()["lockout_recorded"] is True

            second = client.post("/ingest", headers=headers, json=payload)
            assert second.status_code == 200
            body = second.json()
            assert body["duplicate"] is True
            assert body["status"] == "duplicate"
            assert body["ticket"]["reason"] == "duplicate_incident"
            assert body["lockout_recorded"] is False
            # Score must NOT inflate on the duplicate.
            assert body["risk_score"] == first.json()["risk_score"]


if __name__ == "__main__":
    test_responder_dry_run_and_audit()
    test_responder_allowlist_abort()
    test_responder_real_enforcement_not_implemented()
    test_response_endpoint_requires_approval()
    test_ingest_deduplication_tc06()
    print("stage4 tests OK")
