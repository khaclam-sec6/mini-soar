"""Log parsing for Mini-SOAR (Stage 1).

Normalizes a batch of raw failed-logon events (Windows Event IDs
4625 / 4771 / 4776, plus VPN-style records using the same field names)
into one FAILED_LOGON_ACTIVITY summary dict.

Expected input payload:
    {
        "event_id": "EVT-2026-90412",            # optional, passed through
        "source_collector": "DC01.corp.internal", # optional
        "detection_time": "2026-03-30T08:45:10Z", # optional
        "raw_events": [
            {
                "timestamp": "2026-03-30T08:42:01Z",
                "event_code": 4771,
                "username": "j.doe",
                "source_ip": "10.8.4.33",
                "workstation": "WIN-K3J8Q2",
                "caller_computer": "WS-0142",
                "failure_code": "0x18"
            },
            ...
        ]
    }

Field aliases accepted per raw event (first present wins):
    username        <- username | target_user | user
    source_ip       <- source_ip | ip_address | ip
    workstation     <- workstation | workstation_name
    caller_computer <- caller_computer | caller
    failure_code    <- failure_code | status | sub_status
    timestamp       <- timestamp | time_created | time
    event_code      <- event_code | event_id | code
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone

EVENT_TYPE = "FAILED_LOGON_ACTIVITY"

# Windows event codes this parser understands.
EVENT_CODE_NAMES = {
    4625: "logon_4625",      # Failed Logon
    4771: "kerberos_4771",   # Kerberos Pre-authentication Failure
    4776: "ntlm_4776",       # NTLM Authentication Failure
}

_ALIASES = {
    "username": ("username", "target_user", "user"),
    "source_ip": ("source_ip", "ip_address", "ip"),
    "workstation": ("workstation", "workstation_name"),
    "caller_computer": ("caller_computer", "caller"),
    "failure_code": ("failure_code", "status", "sub_status"),
    "timestamp": ("timestamp", "time_created", "time"),
    "event_code": ("event_code", "event_id", "code"),
}


def _get(event: dict, field: str):
    for key in _ALIASES[field]:
        value = event.get(key)
        if value is not None and value != "":
            return value
    return None


def _parse_timestamp(value) -> datetime | None:
    """Parse an ISO-8601 timestamp; return None if unparseable/missing."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _format_timestamp(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unique_sorted(values) -> list:
    return sorted({str(v) for v in values if v is not None and str(v) != ""})


def _most_common(values) -> str | None:
    cleaned = [str(v) for v in values if v is not None and str(v) != ""]
    if not cleaned:
        return None
    return Counter(cleaned).most_common(1)[0][0]


def parse_failed_logon_events(payload: dict) -> dict:
    """Parse a batch of raw failed-logon events into one summary dict.

    Raises:
        ValueError: if payload is not a dict, or raw_events is
            missing, not a list, or empty.
    """
    if not isinstance(payload, dict):
        raise ValueError("payload must be a dict")

    raw_events = payload.get("raw_events")
    if not isinstance(raw_events, list) or len(raw_events) == 0:
        raise ValueError("raw_events is missing or empty")

    usernames, source_ips, workstations, caller_computers = [], [], [], []
    failure_codes: Counter = Counter()
    event_code_counts = {name: 0 for name in EVENT_CODE_NAMES.values()}
    other_event_codes: Counter = Counter()
    timestamps: list[datetime] = []

    for event in raw_events:
        if not isinstance(event, dict):
            raise ValueError("each raw event must be a dict")

        usernames.append(_get(event, "username"))
        source_ips.append(_get(event, "source_ip"))
        workstations.append(_get(event, "workstation"))
        caller_computers.append(_get(event, "caller_computer"))

        failure_code = _get(event, "failure_code")
        if failure_code is not None:
            failure_codes[str(failure_code)] += 1

        raw_code = _get(event, "event_code")
        try:
            code = int(raw_code) if raw_code is not None else None
        except (TypeError, ValueError):
            code = None
        if code in EVENT_CODE_NAMES:
            event_code_counts[EVENT_CODE_NAMES[code]] += 1
        elif raw_code is not None:
            other_event_codes[str(raw_code)] += 1

        parsed_ts = _parse_timestamp(_get(event, "timestamp"))
        if parsed_ts is not None:
            timestamps.append(parsed_ts)

    timestamps.sort()
    first_seen = timestamps[0] if timestamps else None
    last_seen = timestamps[-1] if timestamps else None

    # Attempt windows are anchored at the LAST event timestamp,
    # per the Gemini process doc (5m / 15m / 30m burst windows).
    attempts_rate = {"5m": 0, "15m": 0, "30m": 0}
    if last_seen is not None:
        for label, minutes in (("5m", 5), ("15m", 15), ("30m", 30)):
            window_start = last_seen - timedelta(minutes=minutes)
            attempts_rate[label] = sum(
                1 for ts in timestamps if window_start <= ts <= last_seen
            )

    result = {
        "event_type": EVENT_TYPE,
        "primary_user": _most_common(usernames),
        "affected_users": _unique_sorted(usernames),
        "source_ip": _most_common(source_ips),
        "source_ips": _unique_sorted(source_ips),
        "workstations": _unique_sorted(workstations),
        "caller_computers": _unique_sorted(caller_computers),
        "total_failures": len(raw_events),
        "event_code_counts": event_code_counts,
        "failure_codes": dict(sorted(failure_codes.items())),
        "attempts_rate": attempts_rate,
        "first_seen": _format_timestamp(first_seen),
        "last_seen": _format_timestamp(last_seen),
    }
    if other_event_codes:
        result["other_event_codes"] = dict(sorted(other_event_codes.items()))
    # Pass collector metadata through when present, so later stages
    # (enricher / scorer / Shuffle payload) keep the same incident id.
    for key in ("event_id", "source_collector", "detection_time"):
        if payload.get(key) is not None:
            result[key] = payload[key]
    return result
