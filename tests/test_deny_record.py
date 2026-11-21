"""Phase 1 tests for deny-record — stdlib unittest, no Hermes host required.

The four handoff scenarios are named test_1_* .. test_4_*; the rest guard
privacy, fail-open, and the observation filters.
"""

from __future__ import annotations

import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

os.environ["DENY_RECORD_DATA_DIR"] = tempfile.mkdtemp(prefix="deny-record-tests-", dir="/tmp")

import check  # noqa: E402
import normalize  # noqa: E402
import observe  # noqa: E402
import record  # noqa: E402

PROMPT = "summarize the inbox and post to discord"
RULE = "plugin_rule:deny-record:cronjob_manage"
ID_SHAPED = re.compile(r"^[A-Za-z0-9_.:/-]{1,80}$")


def proposal(schedule: str, name: str = "nightly", **extra):
    args = {"action": "create", "schedule": schedule, "name": name, "prompt": PROMPT}
    args.update(extra)
    return args


def deny_one(schedule: str, tool_call_id: str, name: str = "nightly") -> dict:
    directive = check.pre_tool_call(
        "cronjob_manage", proposal(schedule, name), tool_call_id=tool_call_id)
    assert directive is not None and directive["action"] == "approve"
    observe.post_approval_response(
        command="<cronjob_manage> (plugin approval rule)",
        description=directive["message"],
        pattern_key=RULE,
        choice="deny",
        tool_call_id=tool_call_id,
        surface="cli",
    )
    return directive


class DenyRecordTests(unittest.TestCase):
    def setUp(self):
        os.environ["DENY_RECORD_DATA_DIR"] = tempfile.mkdtemp(prefix="deny-record-case-", dir="/tmp")
        record._PENDING.clear()

    def test_1_same_job_new_display_string_matches(self):
        """'every 1d' denied, 'every 24h' proposed -> same key, context surfaces."""
        deny_one("every 1d", "tc-1", name="nightly")
        self.assertEqual(len(record.read_records()), 1)
        directive = check.pre_tool_call(
            "cronjob_manage", proposal("every 24h", name="renamed-daily"), tool_call_id="tc-2")
        self.assertIsNotNone(directive)
        self.assertIn("you denied a similar job on", directive["message"])
        self.assertEqual(normalize.canonical_schedule("every 1d"), "interval:1440")
        self.assertEqual(normalize.canonical_schedule("every 24h"), "interval:1440")
        self.assertEqual(
            normalize.build_key(proposal("every 1d", "nightly")),
            normalize.build_key(proposal("every 24h", "renamed-daily")),
        )
        self.assertNotEqual(normalize.build_key(proposal("every 1d")), normalize.build_key(proposal("every 2h")))

    def test_2_genuinely_new_job_passes_clean(self):
        deny_one("every 1d", "tc-3")
        before = len(record.read_records())
        directive = check.pre_tool_call("cronjob_manage", proposal("every 2h", "midday"), tool_call_id="tc-4")
        self.assertIsNotNone(directive)  # gate exists, but no prior-denial context
        self.assertNotIn("denied", directive["message"])
        self.assertEqual(len(record.read_records()), before)

    def test_3_direct_cli_cron_add_untouched(self):
        """`hermes cron add` is not an agent tool call; no hook fires for it."""
        args = proposal("every 1d")
        self.assertIsNone(check.match_context("cronjob_manage", args, source="cli"))
        self.assertIsNone(check.pre_tool_call("cronjob_manage", args, tool_call_id="tc-cli", source="cli"))
        observe.post_approval_response(
            command="hermes cron add", description="direct CLI",
            pattern_key="plugin_rule:some-other-rule", choice="deny",
            tool_call_id="tc-cli", surface="cli")
        self.assertEqual(record.read_records(), [])
        self.assertFalse(record.events_path().exists())

    def test_4_reask_carries_denial_date(self):
        deny_one("0 9 * * *", "tc-5", name="morning-report")
        denied = record.read_records()[0]
        directive = check.pre_tool_call(
            "cronjob_manage", proposal("0 9 * * *", name="morning-report"), tool_call_id="tc-6")
        self.assertIn("you denied a similar job on " + denied["ts"][:10], directive["message"])

    def test_privacy_permissions_and_record_shape(self):
        deny_one("every 1d", "tc-7")
        path = record.events_path()
        raw = path.read_text(encoding="utf-8")
        self.assertNotIn(PROMPT, raw)
        self.assertNotIn("summarize", raw)
        self.assertNotIn("session", raw)
        entry = record.read_records()[0]
        self.assertEqual(set(entry), {"ts", "profile", "key", "tool"})
        self.assertEqual(entry["tool"], "cronjob_manage")
        for value in entry.values():
            self.assertRegex(str(value), ID_SHAPED)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)

    def test_smart_or_timeout_denial_not_recorded(self):
        directive = check.pre_tool_call("cronjob_manage", proposal("every 1d"), tool_call_id="tc-8")
        observe.post_approval_response(
            pattern_key=RULE, choice="deny", decided_by="aux_llm", tool_call_id="tc-8")
        observe.post_approval_response(
            pattern_key=RULE, choice="timeout", tool_call_id="tc-9")
        self.assertEqual(record.read_records(), [])
        self.assertIsNotNone(directive)

    def test_unrelated_denial_does_not_consume_pending(self):
        directive = check.pre_tool_call("cronjob_manage", proposal("every 1d"), tool_call_id="tc-10")
        observe.post_approval_response(
            pattern_key="plugin_rule:other:rule", choice="deny", tool_call_id="tc-10")
        self.assertEqual(record.read_records(), [])
        self.assertIsNotNone(record.take("tc-10"))  # still pending for our own approval
        self.assertIsNotNone(directive)

    def test_fail_open_when_store_unwritable(self):
        blocker = Path(tempfile.mkdtemp(prefix="deny-record-block-", dir="/tmp")) / "not-a-dir"
        blocker.write_text("x", encoding="utf-8")
        os.environ["DENY_RECORD_DATA_DIR"] = str(blocker)
        self.assertIsNone(record.append_record("dr_test"))
        self.assertIsNotNone(check.pre_tool_call("cronjob_manage", proposal("every 1d"), tool_call_id="tc-11"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
