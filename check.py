"""Check side: annotate a re-proposed agent job with the prior user denial.

Phase 1 surfaces the note on the standard Hermes approval card through the
``pre_tool_call`` ``approve`` directive (the message is what the human sees).
It never blocks a tool call and never touches the user's own CLI commands.
Phase 2 (after #158289 merges) moves the check to hold the schedule card.
"""

from __future__ import annotations

from typing import Any, Optional

try:
    from . import normalize, record
except ImportError:
    import normalize  # type: ignore[no-redef]
    import record  # type: ignore[no-redef]

RULE_KEY = "deny-record:cronjob_manage"
TOOL_NAME = "cronjob_manage"


def match_context(tool_name: str = "", args: Optional[dict] = None, source: str = "agent") -> Optional[dict]:
    """Return the prior denial for an agent job proposal, else None.

    ``source`` is accepted for compatibility; the host does not pass it, so the
    real guarantee is that a direct CLI command never reaches a tool hook.
    """
    # The host's pre_tool_call dispatcher does not pass a `source` kwarg, so this
    # default is compatibility only, not a security boundary. Direct CLI
    # commands never reach a tool hook at all.
    if source != "agent" or tool_name != TOOL_NAME or not isinstance(args, dict):
        return None
    if str(args.get("action") or "create").strip().lower() != "create":
        return None  # list/run/pause/etc. are not job proposals
    key = normalize.build_key(args)
    return record.find_match(key)


def pre_tool_call(
    tool_name: str = "",
    args: Optional[dict] = None,
    tool_call_id: str = "",
    source: str = "agent",
    **_: Any,
) -> Optional[dict]:
    """Return an approve directive carrying the prior-denial context, or None."""
    try:
        prior = match_context(tool_name, args, source)
        if not isinstance(args, dict) or source != "agent" or tool_name != TOOL_NAME:
            return None
        if str(args.get("action") or "create").strip().lower() != "create":
            return None  # never annotate list/run/update/pause/etc.
        key = normalize.build_key(args)
        # Scope the [a]lways allowlist grain to this call: a stable rule_key would
        # let one "always" click permanently skip this card, hiding future notes.
        rule_key = f"{RULE_KEY}:{tool_call_id}" if tool_call_id else f"{RULE_KEY}:anonymous"
        record.remember(tool_call_id, key, rule_key=rule_key)
        message = "Approve this scheduled job?"
        if prior is not None:
            when = str(prior.get("ts", ""))[:10] or "an earlier date"
            message = f"Approve this scheduled job? Note: you denied a similar job on {when}. Proceed?"
        return {"action": "approve", "message": message, "rule_key": rule_key}
    except Exception:
        return None  # fail open: no directive, agent proceeds normally
