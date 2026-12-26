"""Run the TC01-TC06 end-to-end test matrix (Stage 5).

Uses FastAPI TestClient with a throwaway SQLite DB and with
GitHub/Telegram dispatch disabled (empty tokens), so the matrix
never creates real tickets or alerts. Threat intel for TC02 is
mocked (bad reputation); TC05 simulates missing keys and a
network failure. Prints one JSON line per case and a summary;
exit code 0 only when every case passes.

Run:  .venv\\Scripts\\python.exe scripts\\run_test_matrix.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# Deterministic, side-effect-free environment BEFORE importing app.
_tmp = tempfile.mkdtemp(prefix="mini-soar-matrix-")
os.environ["MINI_SOAR_DB_PATH"] = str(Path(_tmp) / "matrix.db")
os.environ["API_SECRET_KEY"] = "matrix-test-secret"
for _name in ("GITHUB_TOKEN", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID",
              "ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY"):
    os.environ[_name] = ""

from fastapi.testclient import TestClient  # noqa: E402

from app import enricher  # noqa: E402
from app.main import app  # noqa: E402

client = TestClient(app)
HEADERS = {"X-API-Key": "matrix-test-secret"}
results: list[dict] = []


def record(case: str, ok: bool, detail: str) -> None:
    results.append({"case": case, "pass": bool(ok), "detail": detail})
    print(json.dumps(results[-1], ensure_ascii=False))


def make_payload(user: str, ip: str, count: int, event_id: str) -> dict:
    events = []
    for i in range(count):
        events.append({
            "caller_computer": "WS-0142",
            "event_code": 4771 if i % 2 == 0 else 4776,
            "failure_code": "0x18" if i % 2 == 0 else "0xc000006a",
            "source_ip": ip,
            "timestamp": f"2026-03-30T08:{42 + i // 6:02d}:{(i * 10) % 60:02d}Z",
            "username": user,
            "workstation": "WIN-K3J8Q2",
        })
    return {"event_id": event_id, "raw_events": events}


# TC01 — other user's VPN IP: HIGH, human approval, no auto-block.
sample = json.loads((ROOT / "data" / "sample_events.json").read_text(encoding="utf-8"))
r = client.post("/ingest", json=sample, headers=HEADERS)
b = r.json()
record("TC01", r.status_code == 200 and b.get("severity") == "high"
       and b.get("risk_score") == 65 and b.get("requires_human_approval") is True
       and b.get("auto_block_allowed") is False,
       f"status={r.status_code} severity={b.get('severity')} "
       f"score={b.get('risk_score')} approval={b.get('requires_human_approval')} "
       f"auto_block={b.get('auto_block_allowed')} ticket={b.get('ticket')}")

# TC06 — same incident again within 10 min: duplicate, no new dispatch.
r = client.post("/ingest", json=sample, headers=HEADERS)
b = r.json()
record("TC06", r.status_code == 200 and b.get("duplicate") is True
       and (b.get("ticket") or {}).get("reason") == "duplicate_incident"
       and b.get("lockout_recorded") is False,
       f"status={r.status_code} duplicate={b.get('duplicate')} "
       f"ticket={b.get('ticket')} lockout_recorded={b.get('lockout_recorded')}")

# TC02 — public IP + bad threat intel (mock): CRITICAL, auto-block dry-run.
_real_intel = enricher.get_threat_intel
enricher.get_threat_intel = lambda ip: {  # noqa: E731
    "source_ip": ip, "is_internal": False,
    "classification": "Public_Address",
    "abuseipdb": {"status": "ok", "abuse_confidence_score": 90,
                  "total_reports": 500},
    "virustotal": {"status": "skipped", "reason": "missing_api_key"},
}
try:
    r = client.post("/ingest", headers=HEADERS,
                    json=make_payload("svc.admin", "45.155.204.10", 10, "EVT-TC02"))
    b = r.json()
    resp = client.post("/response/execute", headers=HEADERS, json={
        "incident": b, "action": "block_ip", "dry_run": True})
    rb = resp.json()
    record("TC02", r.status_code == 200 and b.get("severity") == "critical"
           and b.get("risk_score") == 85 and b.get("auto_block_allowed") is True
           and resp.status_code == 200,
           f"severity={b.get('severity')} score={b.get('risk_score')} "
           f"auto_block={b.get('auto_block_allowed')} "
           f"response_status={resp.status_code} response={rb}")
finally:
    enricher.get_threat_intel = _real_intel

# TC03 — only 2 failures: LOW, no ticket.
r = client.post("/ingest", headers=HEADERS,
                json=make_payload("a.smith", "10.8.4.99", 2, "EVT-TC03"))
b = r.json()
record("TC03", r.status_code == 200 and b.get("severity") == "low"
       and (b.get("ticket") or {}).get("status") == "skipped",
       f"severity={b.get('severity')} score={b.get('risk_score')} "
       f"ticket={b.get('ticket')} alert={b.get('alert')}")

# TC04 — allowlisted IP: containment aborted.
resp = client.post("/response/execute", headers=HEADERS, json={
    "incident": {"severity": "critical", "requires_human_approval": False,
                 "auto_block_allowed": True,
                 "details": {"source_ip": "8.8.8.8", "target_user": "j.doe"}},
    "action": "block_ip", "approved_by": "lam", "dry_run": True})
rb = resp.json()
record("TC04", resp.status_code == 200
       and (rb.get("response") or {}).get("status") == "aborted_allowlist",
       f"response_status={resp.status_code} response={rb}")

# TC05 — missing intel keys + network failure: graceful degradation.
intel = enricher.get_threat_intel("45.155.204.11")
import requests as _requests  # noqa: E402
_real_get = enricher.requests.get


def _boom(*args, **kwargs):
    raise _requests.ConnectionError("simulated network failure")


enricher.requests.get = _boom
try:
    net = enricher.check_abuseipdb("45.155.204.11", api_key="dummy-key")
finally:
    enricher.requests.get = _real_get
r = client.post("/ingest", headers=HEADERS,
                json=make_payload("r.roe", "45.155.204.11", 3, "EVT-TC05"))
b = r.json()
record("TC05", intel["abuseipdb"]["status"] == "skipped"
       and intel["virustotal"]["status"] == "skipped"
       and net["status"] == "unavailable" and r.status_code == 200,
       f"missing_key_intel={intel} network_failure={net} "
       f"ingest_status={r.status_code} severity={b.get('severity')} "
       f"score={b.get('risk_score')}")

passed = sum(1 for x in results if x["pass"])
print(json.dumps({"summary": f"{passed}/{len(results)} passed"},
                 ensure_ascii=False))
sys.exit(0 if passed == len(results) else 1)
