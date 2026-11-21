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
# Hermes passes pattern_key=f"plugin_rule:{rule_key}" for a plugin escalation.
# The expected rule_key is stored per pending tool call, so a denial is only
# attributed to us when its key matches that exact call. A startswith() check
# or an empty key would let an impostor rule steal a denial.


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
        candidates = [str(k) for k in ([pattern_key] if pattern_key else [])]
        candidates += [str(k) for k in (pattern_keys or []) if k]
        pending = record.peek(tool_call_id)
        if pending is None:
            return None  # CLI/user path or an unrelated approval: untouched
        expected = pending.get("rule_key") or _RULE_KEY
        accepted = {f"plugin_rule:{expected}", expected}
        if not any(k in accepted for k in candidates):
            return None
        record.take(tool_call_id)
        record.append_record(pending["key"], pending.get("profile"))
    except Exception:
        return None  # fail open, never block the agent
    return None
