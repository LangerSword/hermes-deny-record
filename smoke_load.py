"""Standalone served-surface proof: load the repo as a plugin and drive real hooks.

No Hermes install, no config edit, no model. Validates only calls register();
this script also dispatches both registered hooks with real payloads.
Run: python3 smoke_load.py
"""

from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO))
os.environ["DENY_RECORD_DATA_DIR"] = tempfile.mkdtemp(prefix="deny-record-smoke-", dir="/tmp")

spec = importlib.util.spec_from_file_location(
    "deny_record_plugin", REPO / "__init__.py", submodule_search_locations=[str(REPO)])
plugin = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = plugin
spec.loader.exec_module(plugin)


class RecordingCtx:
    def __init__(self):
        self.hooks = {}

    def register_hook(self, name, fn):
        self.hooks[name] = fn


import record  # noqa: E402  (same modules the plugin loaded)

ctx = RecordingCtx()
plugin.register(ctx)
declared = {"pre_tool_call", "post_approval_response"}
assert set(ctx.hooks) == declared, f"registered hooks {set(ctx.hooks)} != declared {declared}"
assert all(callable(fn) for fn in ctx.hooks.values())

args = {"action": "create", "schedule": "every 1d", "name": "nightly", "prompt": "private text"}
first = ctx.hooks["pre_tool_call"](
    tool_name="cronjob_manage", args=args, tool_call_id="smoke-1", source="agent")
assert first and first["action"] == "approve" and first["rule_key"].startswith("deny-record:cronjob_manage:")
assert "denied" not in first["message"]
ctx.hooks["post_approval_response"](
    choice="deny", pattern_key="plugin_rule:" + first["rule_key"],
    tool_call_id="smoke-1", surface="cli")
assert len(record.read_records()) == 1, "denial was not recorded by the real hook"
assert "private text" not in record.events_path().read_text(encoding="utf-8")

again = dict(args, schedule="every 24h", name="renamed")
second = ctx.hooks["pre_tool_call"](
    tool_name="cronjob_manage", args=again, tool_call_id="smoke-2", source="agent")
assert second and "you denied a similar job on" in second["message"], second

cli = ctx.hooks["pre_tool_call"](
    tool_name="cronjob_manage", args=args, tool_call_id="smoke-cli", source="cli")
assert cli is None, "direct CLI command was annotated"
assert len(record.read_records()) == 1
print("SMOKE_OK: register + both hooks dispatched; 1 record; renamed/24h match; CLI untouched")
