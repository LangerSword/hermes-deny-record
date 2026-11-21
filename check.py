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

    ``source`` is explicit so a direct CLI command (``hermes cron add``) can be
    proven untouched: it is not an agent tool call and never reaches this seam.
    """
    if source != "agent" or tool_name != TOOL_NAME or not isinstance(args, dict):
        return None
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
        key = normalize.build_key(args)
        record.remember(tool_call_id, key)
        message = "Approve this scheduled job?"
        if prior is not None:
            when = str(prior.get("ts", ""))[:10] or "an earlier date"
            message = f"Approve this scheduled job? Note: you denied a similar job on {when}. Proceed?"
        return {"action": "approve", "message": message, "rule_key": RULE_KEY}
    except Exception:
        return None  # fail open: no directive, agent proceeds normally
