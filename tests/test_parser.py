"""Stage 1 tests for app.parser.

Runnable two ways:
    .venv\\Scripts\\python tests\\test_parser.py   (plain script, no pytest needed)
    .venv\\Scripts\\python -m pytest tests -q     (if pytest is installed)
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.parser import parse_failed_logon_events  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def load_sample() -> dict:
    with open(ROOT / "data" / "sample_events.json", encoding="utf-8") as f:
        return json.load(f)


def check_sample_case() -> dict:
    """Assert the sample case and return the parsed result.

    Kept separate from the pytest test below: pytest warns when a
    test function returns a value (PytestReturnNotNoneWarning).
    """
    result = parse_failed_logon_events(load_sample())
    assert result["event_type"] == "FAILED_LOGON_ACTIVITY"
    assert result["total_failures"] == 10
    assert result["event_code_counts"]["kerberos_4771"] == 6
    assert result["event_code_counts"]["ntlm_4776"] == 4
    assert result["event_code_counts"]["logon_4625"] == 0
    assert result["primary_user"] == "j.doe"
    assert result["affected_users"] == ["j.doe"]
    assert result["source_ip"] == "10.8.4.33"
    assert result["source_ips"] == ["10.8.4.33"]
    assert result["workstations"] == ["WIN-K3J8Q2"]
    assert result["caller_computers"] == ["WS-0142"]
    assert result["failure_codes"] == {"0x18": 6, "0xc000006a": 4}
    # All 10 events fall within 08:42:01-08:45:08, anchored at last_seen.
    assert result["attempts_rate"] == {"5m": 10, "15m": 10, "30m": 10}
    assert result["first_seen"] == "2026-03-30T08:42:01Z"
    assert result["last_seen"] == "2026-03-30T08:45:08Z"
    assert result["event_id"] == "EVT-2026-90412"
    return result


def test_sample_case_failed_logon_activity():
    check_sample_case()


def test_empty_raw_events_raises():
    for bad_payload in ({}, {"raw_events": []}, {"raw_events": None}):
        try:
            parse_failed_logon_events(bad_payload)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for {bad_payload!r}")


def test_attempt_windows_anchor_at_last_event():
    payload = {
        "raw_events": [
            {"timestamp": "2026-03-30T08:00:00Z", "event_code": 4625,
             "username": "j.doe", "source_ip": "10.8.4.33",
             "failure_code": "0xc000006a"},
            {"timestamp": "2026-03-30T08:29:00Z", "event_code": 4625,
             "username": "j.doe", "source_ip": "10.8.4.33",
             "failure_code": "0xc000006a"},
            {"timestamp": "2026-03-30T08:30:00Z", "event_code": 4625,
             "username": "j.doe", "source_ip": "10.8.4.33",
             "failure_code": "0xc000006a"},
        ]
    }
    result = parse_failed_logon_events(payload)
    assert result["total_failures"] == 3
    assert result["event_code_counts"]["logon_4625"] == 3
    # Anchored at 08:30:00 -> 5m: last 2, 15m: last 2, 30m: all 3.
    assert result["attempts_rate"] == {"5m": 2, "15m": 2, "30m": 3}


if __name__ == "__main__":
    sample_result = check_sample_case()
    print("PASS test_sample_case_failed_logon_activity")
    test_empty_raw_events_raises()
    print("PASS test_empty_raw_events_raises")
    test_attempt_windows_anchor_at_last_event()
    print("PASS test_attempt_windows_anchor_at_last_event")
    print()
    print(json.dumps(sample_result, indent=2, ensure_ascii=False))
    print()
    print("ALL TESTS PASSED (3/3)")
