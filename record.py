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
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

DATA_DIR_ENV = "DENY_RECORD_DATA_DIR"
EVENT_FILE = "denied-jobs.jsonl"
TOOL_NAME = "cronjob_manage"
DEFAULT_RULE_KEY = "deny-record:cronjob_manage"
_PENDING_TTL_SECONDS = 600
_PENDING_CAP = 256

# tool_call_id -> (monotonic expiry, normalized record fields without ts)
_PENDING: dict[str, tuple[float, dict[str, str]]] = {}
_CTX: Any = None  # bound at register(); the host context is the profile source


def bind_context(ctx: Any) -> None:
    """Keep the plugin host context for profile identity (no private core imports)."""
    global _CTX
    _CTX = ctx


def _hermes_home() -> Path:
    """Active profile's home — the context-local override, not the launch env."""
    try:
        from hermes_constants import get_hermes_home
        return Path(get_hermes_home())
    except Exception:
        home = os.environ.get("HERMES_HOME", "").strip()
        return Path(home).expanduser() if home else Path.home() / ".hermes"


def data_dir() -> Path:
    """Resolve the store root on every call; the active profile owns it."""
    override = os.environ.get(DATA_DIR_ENV, "").strip()
    if override:
        return Path(override).expanduser()
    return _hermes_home() / "deny-record"


def events_path() -> Path:
    return data_dir() / EVENT_FILE


def profile_id() -> str:
    """Identifier-shaped identity of the profile the hook runs FOR."""
    raw = ""
    try:
        if _CTX is not None:
            raw = str(getattr(_CTX, "profile_name", "") or "")
    except Exception:
        raw = ""
    if not raw:
        raw = os.environ.get("HERMES_PROFILE_NAME", "") or os.environ.get("HERMES_PROFILE", "") or "default"
    safe = "".join(c if (c.isascii() and (c.isalnum() or c in "_-")) else "_" for c in str(raw))
    return (safe[:80] or "default")


def ensure_store() -> Optional[Path]:
    """Create/refuse a private store. Never chmod or follow a directory we do not own."""
    try:
        path = events_path()
        parent = path.parent
        if path.is_symlink() or (parent.exists() and parent.is_symlink()):
            return None
        if parent.exists():
            if not parent.is_dir() or stat.S_IMODE(parent.stat().st_mode) != 0o700:
                return None
        else:
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(parent, 0o700)
        if not path.exists():
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                os.close(fd)
            except FileExistsError:
                pass  # another thread won the create race; validate it below
        if path.exists():
            if path.is_symlink() or not path.is_file() or stat.S_IMODE(path.stat().st_mode) != 0o600:
                return None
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
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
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


def remember(tool_call_id: str, key: str, profile: Optional[str] = None,
             rule_key: Optional[str] = None) -> None:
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
            {"key": key, "profile": profile or profile_id(),
             "rule_key": rule_key or DEFAULT_RULE_KEY},
        )
    except Exception:
        pass


def peek(tool_call_id: str) -> Optional[dict]:
    """Read the pending correlation without consuming it (for exact rule-key checks)."""
    try:
        entry = _PENDING.get(tool_call_id)
        if entry is None:
            return None
        deadline, payload = entry
        return payload if deadline > time.monotonic() else None
    except Exception:
        return None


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
