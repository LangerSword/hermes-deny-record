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
        pattern_key="plugin_rule:" + directive["rule_key"],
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

    def test_adversarial_rule_key_is_per_call(self):
        """A stable grain would let [a]lways permanently bypass the annotation."""
        first = check.pre_tool_call(
            "cronjob_manage", proposal("every 1d"), tool_call_id="adv-a")
        second = check.pre_tool_call(
            "cronjob_manage", proposal("every 1d"), tool_call_id="adv-b")
        self.assertNotEqual(first["rule_key"], second["rule_key"])
        self.assertIn("adv-a", first["rule_key"])

    def test_adversarial_only_exact_rule_key_attributed(self):
        directive = check.pre_tool_call(
            "cronjob_manage", proposal("every 1d"), tool_call_id="adv-rule")
        exact = "plugin_rule:" + directive["rule_key"]
        for key, keys in (
            ("plugin_rule:unrelated", ["plugin_rule:unrelated", exact + "-impostor"]),
            ("", None),
            (exact + "-impostor", None),
        ):
            with self.subTest(key=key):
                self.setUp()
                check.pre_tool_call("cronjob_manage", proposal("every 1d"), tool_call_id="adv-rule")
                observe.post_approval_response(
                    choice="deny", tool_call_id="adv-rule", pattern_key=key, pattern_keys=keys)
                self.assertEqual(record.read_records(), [])

    def test_adversarial_long_values_do_not_collide(self):
        first = proposal("every 1d")
        second = proposal("every 1d")
        first["prompt"] = "A" * 512 + "delete production"
        second["prompt"] = "A" * 512 + "send flowers"
        self.assertNotEqual(normalize.build_key(first), normalize.build_key(second))

    def test_non_create_actions_not_annotated(self):
        for action in ("list", "run", "pause", "remove", "update"):
            with self.subTest(action=action):
                args = proposal("every 1d")
                args["action"] = action
                self.assertIsNone(check.pre_tool_call(
                    "cronjob_manage", args, tool_call_id=f"tc-{action}"))
                self.assertIsNone(check.match_context("cronjob_manage", args))

    def test_material_fields_change_key(self):
        base = proposal("every 1d")
        for field, value in (("deliver", "all"), ("script", "/bin/other.sh"),
                             ("workdir", "/tmp/other"), ("action", "list")):
            with self.subTest(field=field):
                variant = dict(base)
                variant[field] = value
                self.assertNotEqual(normalize.build_key(base), normalize.build_key(variant))

    def test_core_schedule_equivalence(self):
        self.assertEqual(
            normalize.canonical_schedule("weekdays at noon"),
            normalize.canonical_schedule("every weekdays at noon"))
        self.assertEqual(
            normalize.canonical_schedule("every monday, wednesday at 9am"),
            normalize.canonical_schedule("every mon and wed at 9am"))
        self.assertEqual(
            normalize.canonical_schedule("2026-06-01T09:00:00Z"),
            normalize.canonical_schedule("2026-06-01T14:30:00+05:30"))

    def test_core_parser_mapping(self):
        """When main's parser is importable, its three kinds become stable keys."""
        import sys
        import types

        fake = types.ModuleType("cron")
        jobs = types.ModuleType("cron.jobs")

        def fake_parse(schedule):
            return {
                "every 1d": {"kind": "interval", "minutes": 1440},
                "weekdays at noon": {"kind": "cron", "expr": "0 12 * * 1-5"},
                "0 9 * * *": {"kind": "cron", "expr": "0  9  *  *  *"},
                "0 9 * * mon": {"kind": "cron", "expr": "0 9 * * mon"},
                "2026-06-01T09:00:00Z": {"kind": "once", "run_at": "2026-06-01T09:00:00+00:00"},
            }[schedule]

        jobs.parse_schedule = fake_parse
        fake.jobs = jobs
        saved = sys.modules.get("cron"), sys.modules.get("cron.jobs")
        sys.modules["cron"], sys.modules["cron.jobs"] = fake, jobs
        try:
            self.assertEqual(normalize.canonical_schedule("every 1d"), "interval:1440")
            self.assertEqual(normalize.canonical_schedule("weekdays at noon"), "cron:0 12 * * 1-5")
            self.assertEqual(normalize.canonical_schedule("0 9 * * *"), "cron:0 9 * * *")
            self.assertEqual(normalize.canonical_schedule("0 9 * * mon"), "cron:0 9 * * 1")
            first = {"action": "create", "schedule": "0 9 * * *", "prompt": "report"}
            second = dict(first, schedule="0  9  *  *  *")
            self.assertEqual(normalize.build_key(first), normalize.build_key(second))
            self.assertEqual(
                normalize.canonical_schedule("2026-06-01T09:00:00Z"),
                "once:2026-06-01T09:00:00+00:00")
        finally:
            for name, module in zip(("cron", "cron.jobs"), saved):
                if module is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = module

    def test_symlinked_store_refused_without_chmod(self):
        outside = Path(tempfile.mkdtemp(prefix="deny-record-outside-", dir="/tmp"))
        os.chmod(outside, 0o755)
        link = Path(tempfile.mkdtemp(prefix="deny-record-link-", dir="/tmp")) / "store"
        link.symlink_to(outside, target_is_directory=True)
        os.environ["DENY_RECORD_DATA_DIR"] = str(link)
        self.assertIsNone(record.append_record("dr_symlink"))
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o755)

    def test_fail_open_when_store_unwritable(self):
        blocker = Path(tempfile.mkdtemp(prefix="deny-record-block-", dir="/tmp")) / "not-a-dir"
        blocker.write_text("x", encoding="utf-8")
        os.environ["DENY_RECORD_DATA_DIR"] = str(blocker)
        self.assertIsNone(record.append_record("dr_test"))
        self.assertIsNotNone(check.pre_tool_call("cronjob_manage", proposal("every 1d"), tool_call_id="tc-11"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
