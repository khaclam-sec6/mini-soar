"""FastAPI ingestion service for Mini-SOAR (Stage 3).

Endpoints:
    GET  /health  — liveness probe, no auth.
    POST /ingest  — one batch of raw failed-logon events.
                    Requires header ``X-API-Key`` matching
                    ``API_SECRET_KEY`` in ``.env``.

Pipeline: parser -> enricher (VPN context, lockout history,
threat intel for public IPs) -> scorer -> ticket (GitHub
Issues) -> alert (Telegram). The response is the incident dict
with ``severity`` at the TOP level, plus ``ticket`` / ``alert``
dispatch results — this is the one canonical payload shape for
later Shuffle integration (the Gemini doc's sample code and
playbook disagreed about nesting; see README).

Lockout recording is deliberately controlled: a lockout row is
written only AFTER scoring and only when severity >= medium.
Low-severity noise never feeds the 24h counter, and the current
incident is never scored against itself. Re-ingesting the same
incident repeatedly still adds rows (points are capped at +15),
so true deduplication remains Stage 4 work (TC06).

Not in this stage: responder / active response and the
``POST /response/execute`` endpoint (Stage 4), Shuffle (Stage 5).
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from app import enricher
from app.alerting import send_telegram_alert
from app.parser import parse_failed_logon_events
from app.scorer import calculate_risk
from app.ticketing import SEVERITY_ORDER, create_github_ticket

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")

app = FastAPI(
    title="Mini-SOAR",
    description="SOC automation: failed-logon parsing, enrichment, "
                "risk scoring, ticketing and alerting.",
    version="0.3.0",
)


def _db_path() -> Path | str | None:
    """SQLite path; MINI_SOAR_DB_PATH overrides (used by tests to
    keep the lockout state deterministic)."""
    override = (os.getenv("MINI_SOAR_DB_PATH") or "").strip()
    return override or None  # None -> enricher.DEFAULT_DB_PATH


def _check_api_key(x_api_key: str | None) -> JSONResponse | None:
    """None when the key is valid, else the error response."""
    configured = (os.getenv("API_SECRET_KEY") or "").strip()
    if not configured or configured == "change-me":
        return JSONResponse(
            status_code=503,
            content={"detail": "API_SECRET_KEY is not configured on the server"},
        )
    if not x_api_key or not secrets.compare_digest(x_api_key, configured):
        return JSONResponse(
            status_code=401,
            content={"detail": "invalid or missing X-API-Key"},
        )
    return None


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "mini-soar", "stage": 3}


@app.post("/ingest")
async def ingest(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    auth_error = _check_api_key(x_api_key)
    if auth_error is not None:
        return auth_error

    try:
        payload = await request.json()
    except ValueError:
        return JSONResponse(
            status_code=400, content={"detail": "request body is not valid JSON"}
        )
    if not isinstance(payload, dict):
        return JSONResponse(
            status_code=400, content={"detail": "payload must be a JSON object"}
        )

    try:
        parsed = parse_failed_logon_events(payload)
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    db_path = _db_path()
    vpn_ctx = enricher.get_vpn_context(parsed["source_ip"], parsed["primary_user"])
    lockouts_24h = enricher.get_lockouts_last_24h(
        parsed["primary_user"], db_path=db_path
    )
    threat_intel = enricher.get_threat_intel(parsed["source_ip"])
    incident = calculate_risk(parsed, vpn_ctx, threat_intel, lockouts_24h)

    ticket = create_github_ticket(incident)
    alert = send_telegram_alert(incident, ticket)

    lockout_recorded = False
    if SEVERITY_ORDER.get(incident["severity"], 0) >= SEVERITY_ORDER["medium"]:
        enricher.record_lockout(
            parsed["primary_user"], parsed["source_ip"], db_path=db_path
        )
        lockout_recorded = True

    return {
        "status": "processed",
        **incident,
        "ticket": ticket,
        "alert": alert,
        "lockout_recorded": lockout_recorded,
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
