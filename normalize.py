"""Schedule/target normalization -> one stable, identifier-shaped key.

Mirrors the load-bearing part of ``cron.jobs.parse_schedule`` (Hermes main,
commit 3b42157858) without importing core: ``every 1d`` and ``every 24h`` both
become ``interval:1440``. The display name is deliberately excluded from the
target hash, so re-proposing the same job under a new name still matches.
Nothing raw is written to disk: only a digest of schedule + target.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Any, Optional

_MULTIPLIERS = {"m": 1, "h": 60, "d": 1440}
_DURATION_RE = re.compile(r"^(\d*)\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days)$")
_WEEKDAYS = {
    "sun": "0", "sunday": "0", "mon": "1", "monday": "1", "tue": "2", "tues": "2",
    "tuesday": "2", "wed": "3", "weds": "3", "wednesday": "3", "thu": "4", "thur": "4",
    "thurs": "4", "thursday": "4", "fri": "5", "friday": "5", "sat": "6",
    "saturday": "6", "weekday": "1-5", "weekdays": "1-5", "weekend": "0,6",
    "weekends": "0,6", "day": "*", "daily": "*", "everyday": "*",
}
_CLOCK_RE = re.compile(r"^(\d{1,2})(?::(\d{2}))?(am|pm)?$")

# Only these whitelisted fields feed the target hash. No free-form user message
# text is ever stored; a digest of the job target is the "what/who" identifier.
_WHAT_FIELDS = ("prompt", "task", "command", "message", "job")
_WHO_FIELDS = ("deliver_to", "to", "channel", "session_key", "delivery")


def _digest(text: str, length: int = 16) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:length]


def _duration_minutes(value: str) -> int:
    text = value.strip().lower()
    match = _DURATION_RE.match(text)
    if match is None:
        raise ValueError(f"invalid duration: {value!r}")
    count = int(match.group(1)) if match.group(1) else 1
    return count * _MULTIPLIERS[match.group(2)[0]]


def _clock(text: str) -> Optional[tuple[int, int]]:
    match = _CLOCK_RE.match(text.strip().lower().replace(" ", ""))
    if match is None:
        return None
    hour = int(match.group(1))
    minute = int(match.group(2) or 0)
    suffix = match.group(3) or ""
    if suffix == "pm" and hour < 12:
        hour += 12
    elif suffix == "am" and hour == 12:
        hour = 0
    if hour < 24 and minute < 60:
        return hour, minute
    return None


def _natural_cron(rest: str) -> Optional[str]:
    """``monday 9am`` / ``weekdays at 9am`` -> cron expression (same as main)."""
    text = rest.strip().lower().replace(" at ", " ")
    parts = text.split()
    if len(parts) < 2:
        return None
    day = _WEEKDAYS.get(parts[0])
    if day is None:
        return None
    clock = _clock(" ".join(parts[1:]))
    if clock is None:
        return None
    return f"{clock[1]} {clock[0]} * * {day}"


def canonical_schedule(schedule: Any) -> str:
    """Canonical form of a schedule string; never returns raw display text."""
    if not isinstance(schedule, str) or not schedule.strip():
        return "unknown:none"
    raw = schedule.strip()
    text = raw.lower()
    every = text.startswith("every ")
    rest = raw[6:].strip() if every else text
    natural = _natural_cron(rest)
    if natural is not None:
        return f"cron:{natural}"
    if every:
        try:
            return f"interval:{_duration_minutes(rest)}"
        except ValueError:
            return f"unknown:{_digest(raw)}"
    fields = raw.split()
    if len(fields) >= 5 and all(re.match(r"^[A-Za-z\d*\-,\/]+$", f) for f in fields[:5]):
        return "cron:" + " ".join(f.lower() for f in fields[:6])
    if "T" in raw or re.match(r"^\d{4}-\d{2}-\d{2}", raw):
        try:
            return "once:" + datetime.fromisoformat(raw).isoformat()
        except ValueError:
            return f"unknown:{_digest(raw)}"
    if text.startswith("in "):
        try:
            return f"once-delay:{_duration_minutes(raw[3:])}"
        except ValueError:
            return f"unknown:{_digest(raw)}"
    try:
        return f"interval:{_duration_minutes(raw)}"
    except ValueError:
        return f"unknown:{_digest(raw)}"


def target_token(args: dict[str, Any]) -> str:
    """Identifier-shaped digest of the job's what/who; name/display excluded."""
    chunks: list[str] = []
    for field in _WHAT_FIELDS + _WHO_FIELDS:
        value = args.get(field)
        if isinstance(value, (str, int, float, bool)) and value != "":
            chunks.append(f"{field}={str(value)[:512]}")
    if not chunks:
        chunks.append("target=none")
    return "id_" + _digest("|".join(sorted(chunks)), 20)


def build_key(args: dict[str, Any]) -> str:
    """Stable key for a job proposal: canonical when + hashed what/who."""
    canonical = canonical_schedule(args.get("schedule", args.get("when", "")))
    target = target_token(args if isinstance(args, dict) else {})
    return "dr_" + _digest(canonical + "\x1f" + target, 20)
