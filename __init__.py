"""deny-record — a denied agent job proposal, recognized when it comes back.

Phase 1 on Hermes main: ``pre_tool_call`` annotates the standard approval card
for ``cronjob_manage`` proposals; ``post_approval_response`` records an explicit
user denial. Phase 2 (not shipped) hooks the ``schedule``/``schedule_edit``
approval kinds from PR #158289 to hold the proposal before a card is drawn.

No ``ctx.state`` access in register(): the validator stubs ctx with real methods
only, and state is a cached_property that raises there.
"""

from __future__ import annotations

try:  # package import under the Hermes plugin host
    from .check import pre_tool_call
    from .observe import post_approval_response
    from . import record
except ImportError:  # standalone stdlib unittest / smoke loader
    from check import pre_tool_call  # type: ignore[no-redef]
    from observe import post_approval_response  # type: ignore[no-redef]
    import record  # type: ignore[no-redef]


def register(ctx):
    """Register the two observer/annotation hooks. Never touch ctx.state here."""
    ctx.register_hook("pre_tool_call", pre_tool_call)
    ctx.register_hook("post_approval_response", post_approval_response)
    record.bind_context(ctx)  # profile identity comes from the host, not launch env
