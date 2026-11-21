"""Observation side: record an explicit user denial of an agent job proposal.

Hermes main fires ``post_approval_response`` with ``choice`` and the same
``tool_call_id`` the ``pre_tool_call`` hook saw. Only an explicit ``deny`` for
our own approval rule, with a matching pending entry from check.py, is recorded.
Direct CLI ``hermes cron add`` never produces a tool-call pending entry, so it
is untouched. All errors fail open.
"""

from __future__ import annotations

from typing import Any, Optional

try:
    from . import record
except ImportError:
    import record  # type: ignore[no-redef]

_RULE_KEY = "deny-record:cronjob_manage"
_PATTERN_PREFIX = "plugin_rule:" + _RULE_KEY


def post_approval_response(
    command: str = "",
    description: str = "",
    pattern_key: str = "",
    pattern_keys: Optional[list] = None,
    choice: str = "",
    decided_by: str = "",
    tool_call_id: str = "",
    surface: str = "",
    **_: Any,
) -> None:
    """Write one record when the user denied the approval we annotated."""
    try:
        if str(choice).strip().lower() not in ("deny", "denied"):
            return None
        if str(decided_by or "").strip().lower() == "aux_llm":
            return None  # smart/guardrail denial is not a user denial
        keys = list(pattern_keys or [])
        if pattern_key and not str(pattern_key).startswith(_PATTERN_PREFIX):
            if not any(str(k).startswith(_PATTERN_PREFIX) for k in keys):
                return None
        pending = record.take(tool_call_id)
        if pending is None:
            return None  # CLI/user path or an unrelated approval: untouched
        record.append_record(pending["key"], pending.get("profile"))
    except Exception:
        return None  # fail open, never block the agent
    return None
