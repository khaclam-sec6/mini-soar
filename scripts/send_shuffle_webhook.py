"""Send one incident payload to a Shuffle webhook (Stage 5).

Shuffle itself is NOT deployed yet (see docs/shuffle-playbook.md
for why, and how to deploy it on a machine with enough RAM).
When it is, set SHUFFLE_WEBHOOK_URL in .env and run:

    .venv\\Scripts\\python.exe scripts\\send_shuffle_webhook.py

It POSTs data/sample_incident.json — the exact payload shape
POST /ingest returns, with ``severity`` at the TOP level — to
the webhook and prints Shuffle's HTTP response. Without the
URL configured it exits with a clear message instead of
pretending anything was sent.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import requests
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")


def main() -> int:
    url = (os.getenv("SHUFFLE_WEBHOOK_URL") or "").strip()
    if not url or url in {"''", '""', "change-me"}:
        print("SHUFFLE_WEBHOOK_URL is not configured in .env — "
              "nothing sent. Deploy Shuffle first "
              "(docs/shuffle-playbook.md), create the workflow, "
              "then paste its webhook URL into .env.")
        return 2
    payload = json.loads(
        (ROOT / "data" / "sample_incident.json").read_text(encoding="utf-8"))
    resp = requests.post(url, json=payload, timeout=10)
    print(f"POST {url} -> HTTP {resp.status_code}")
    print(resp.text[:500])
    return 0 if resp.ok else 1


if __name__ == "__main__":
    sys.exit(main())
