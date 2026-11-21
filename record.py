"""Private, fail-open JSONL store of denied job proposals.

One line per explicit user denial::

    {"ts": "<iso>", "profile": "<id>", "key": "<normalized>", "tool": "cronjob_manage"}

Privacy discipline (mirrors hermes-tripwire): identifier-shaped values only,
0700 data dir / 0600 event file, no network, no message content. Recording
errors never block the agent. The in-memory ``_PENDING`` table correlates the
pre_tool_call hook (which sees tool args) with post_approval_response (which
does not), keyed by tool_call_id with a TTL and a hard cap.
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

DATA_DIR_ENV = "DENY_RECORD_DATA_DIR"
EVENT_FILE = "denied-jobs.jsonl"
TOOL_NAME = "cronjob_manage"
_PENDING_TTL_SECONDS = 600
_PENDING_CAP = 256

# tool_call_id -> (monotonic expiry, normalized record fields without ts)
_PENDING: dict[str, tuple[float, dict[str, str]]] = {}


def data_dir() -> Path:
    """Resolve the store root on every call; HERMES_HOME keeps profiles apart."""
    override = os.environ.get(DATA_DIR_ENV, "").strip()
    if override:
        return Path(override).expanduser()
    home = os.environ.get("HERMES_HOME", "").strip()
    return (Path(home).expanduser() if home else Path.home() / ".hermes") / "deny-record"


def events_path() -> Path:
    return data_dir() / EVENT_FILE


def profile_id() -> str:
    """Identifier-shaped profile scope; no session id, no raw display name."""
    raw = os.environ.get("HERMES_PROFILE", "") or os.environ.get("HERMES_PROFILE_NAME", "") or "default"
    safe = "".join(c if (c.isascii() and (c.isalnum() or c in "_-")) else "_" for c in str(raw))
    return (safe[:80] or "default")


def ensure_store() -> Optional[Path]:
    """Create 0700 dir / 0600 file. Return the path, or None on any failure."""
    try:
        path = events_path()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(path.parent, 0o700)
        if not path.exists():
            path.touch(mode=0o600, exist_ok=True)
        os.chmod(path, 0o600)
        return path
    except Exception:
        return None  # fail open: recording never blocks the agent


def append_record(key: str, profile: Optional[str] = None) -> Optional[dict]:
    entry = {
        # Z-suffixed UTC stays identifier-shaped (no '+' offset character).
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile": profile or profile_id(),
        "key": key,
        "tool": TOOL_NAME,
    }
    try:
        path = ensure_store()
        if path is None:
            return None
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, separators=(",", ":"), sort_keys=True) + "\n")
        return entry
    except Exception:
        return None  # fail open


def read_records() -> list[dict]:
    try:
        path = events_path()
        if not path.exists():
            return []
        out: list[dict] = []
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict) and obj.get("tool") == TOOL_NAME:
                        out.append(obj)
                except (ValueError, TypeError):
                    continue  # skip a torn line; never fail the agent
        return out
    except Exception:
        return []


def find_match(key: str, profile: Optional[str] = None) -> Optional[dict]:
    """Latest matching denial, profile-scoped; None when there is no match."""
    scope = profile or profile_id()
    for entry in reversed(read_records()):
        if entry.get("key") == key and (entry.get("profile") == scope or not entry.get("profile")):
            return entry
    return None


def remember(tool_call_id: str, key: str, profile: Optional[str] = None) -> None:
    if not tool_call_id:
        return
    try:
        now = time.monotonic()
        expired = [tid for tid, (deadline, _) in _PENDING.items() if deadline <= now]
        for tid in expired:
            _PENDING.pop(tid, None)
        if len(_PENDING) >= _PENDING_CAP:
            oldest = min(_PENDING, key=lambda tid: _PENDING[tid][0])
            _PENDING.pop(oldest, None)
        _PENDING[tool_call_id] = (
            now + _PENDING_TTL_SECONDS,
            {"key": key, "profile": profile or profile_id()},
        )
    except Exception:
        pass


def take(tool_call_id: str) -> Optional[dict]:
    try:
        entry = _PENDING.pop(tool_call_id, None)
        if entry is None:
            return None
        deadline, payload = entry
        return payload if deadline > time.monotonic() else None
    except Exception:
        return None


def forget(tool_call_id: str) -> None:
    try:
        _PENDING.pop(tool_call_id, None)
    except Exception:
        pass
