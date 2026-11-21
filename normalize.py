"""Schedule/target normalization -> one stable, identifier-shaped key.

Mirrors the load-bearing part of ``cron.jobs.parse_schedule`` (Hermes main,
commit 3b42157858) without importing core: ``every 1d`` and ``every 24h`` both
become ``interval:1440``. The display name is deliberately excluded from the
target hash, so re-proposing the same job under a new name still matches.
Nothing raw is written to disk: only a digest of schedule + target.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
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


# Display-only or already-canonicalized fields: a rename or a change of
# schedule phrasing must not change the key (the canonical schedule is part
# of build_key). Every other argument is material.
_DISPLAY_FIELDS = frozenset({"name", "display_name", "title", "schedule", "when"})


_WEEKDAY_TOKENS = {
    "sun": "0", "sunday": "0", "mon": "1", "monday": "1", "tue": "2", "tuesday": "2",
    "wed": "3", "wednesday": "3", "thu": "4", "thursday": "4", "fri": "5", "friday": "5",
    "sat": "6", "saturday": "6",
}


def _cron_expr(expr: Any) -> str:
    """Main returns raw cron text; collapse whitespace and named weekdays."""
    fields = " ".join(str(expr).strip().lower().split()).split(" ")
    if len(fields) == 5:
        fields[-1] = ",".join(
            _WEEKDAY_TOKENS.get(part.strip(" ,"), part.strip(" ,"))
            for part in fields[-1].split(",")
        )
    return "cron:" + " ".join(fields)


def _core_canonical(schedule: str) -> Optional[str]:
    """Ask main's parser when available; the fallback below is only for standalone use."""
    try:
        from cron.jobs import parse_schedule
        parsed = parse_schedule(schedule)
        kind = parsed.get("kind")
        if kind == "interval":
            return f"interval:{int(parsed.get('minutes', 0))}"
        if kind == "cron":
            return _cron_expr(parsed.get("expr", ""))
        if kind == "once" and parsed.get("run_at"):
            moment = datetime.fromisoformat(str(parsed["run_at"]))
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            return "once:" + moment.astimezone(timezone.utc).isoformat()
    except Exception:
        return None
    return None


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
    word = text.strip().lower().replace(" ", "")
    if word == "noon":
        return 12, 0
    if word == "midnight":
        return 0, 0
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
    """``monday 9am`` / ``weekdays at noon`` / ``mon and wed at 9am`` -> cron."""
    text = rest.strip().lower().replace(" at ", " ")
    parts = text.split()
    if len(parts) < 2:
        return None
    clock: Optional[tuple[int, int]] = None
    day_words: list[str] = []
    for tail in range(1, min(4, len(parts)) + 1):
        candidate = _clock(" ".join(parts[-tail:]))
        if candidate is not None:
            clock = candidate
            day_words = parts[:-tail]
            break
    if clock is None or not day_words:
        return None
    tokens = [t.strip(" ,") for t in " ".join(day_words).replace(" and ", " ").replace(",", " ").split()]
    days = [_WEEKDAYS.get(t) for t in tokens]
    if not days or any(day is None for day in days):
        return None
    day_expr = ",".join(dict.fromkeys(days)) if len(days) > 1 else days[0]
    return f"{clock[1]} {clock[0]} * * {day_expr}"


def canonical_schedule(schedule: Any) -> str:
    """Canonical form of a schedule string; never returns raw display text."""
    if not isinstance(schedule, str) or not schedule.strip():
        return "unknown:none"
    raw = schedule.strip()
    core = _core_canonical(raw)
    if core is not None:
        return core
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
        return _cron_expr(" ".join(f.lower() for f in fields[:6]))
    if "T" in raw or re.match(r"^\d{4}-\d{2}-\d{2}", raw):
        try:
            moment = datetime.fromisoformat(raw)
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            return "once:" + moment.astimezone(timezone.utc).isoformat()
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
    """Identifier-shaped digest of every material argument; name/display excluded."""
    if not isinstance(args, dict):
        args = {}
    material = {str(k): v for k, v in args.items() if str(k) not in _DISPLAY_FIELDS}
    try:
        blob = json.dumps(material, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, default=str)
    except Exception:
        blob = repr(sorted((str(k), str(v)) for k, v in material.items()))
    return "id_" + _digest(blob, 20)


def build_key(args: dict[str, Any]) -> str:
    """Stable key for a job proposal: canonical when + hashed what/who."""
    canonical = canonical_schedule(args.get("schedule", args.get("when", "")))
    target = target_token(args if isinstance(args, dict) else {})
    return "dr_" + _digest(canonical + "\x1f" + target, 20)
