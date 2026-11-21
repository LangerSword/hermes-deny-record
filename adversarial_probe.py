#!/usr/bin/env python3
"""Adversarial probes for deny-record phase 1. Run from the repo root.

Each probe prints PROBE <name> OK or FINDING <name> <detail>. A FINDING is a
behavior a hostile reviewer could reproduce against the PR, not necessarily a
vulnerability in the safety sense.
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys
import tempfile
import threading
from pathlib import Path

REPO = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO))

os.environ["DENY_RECORD_DATA_DIR"] = tempfile.mkdtemp(prefix="deny-adv-", dir="/tmp")
os.environ["HERMES_PROFILE"] = "adversarial"

import check  # noqa: E402
import normalize  # noqa: E402
import observe  # noqa: E402
import record  # noqa: E402

RULE = "plugin_rule:deny-record:cronjob_manage"
ID_SHAPED = re.compile(r"^[A-Za-z0-9_.:/-]{1,80}$")
PROMPT = {"action": "create", "schedule": "every 1d", "name": "nightly",
          "prompt": "summarize the inbox and post to discord"}


def reset():
    os.environ["DENY_RECORD_DATA_DIR"] = tempfile.mkdtemp(prefix="deny-adv-case-", dir="/tmp")
    record._PENDING.clear()


def say(ok, name, detail=""):
    print(("PROBE " if ok else "FINDING ") + name + (" " + detail if detail else ""))


def probe_constant_rule_key():
    d = check.pre_tool_call("cronjob_manage", dict(PROMPT), tool_call_id="adv-const")
    rule = d.get("rule_key") if d else None
    say(rule is None or rule != "deny-record:cronjob_manage",
        "rule_key_not_constant", f"rule_key={rule!r}; a stable plugin_rule key makes [a]lways permanently bypass the annotation")


def probe_mixed_pattern_keys():
    reset()
    check.pre_tool_call("cronjob_manage", dict(PROMPT), tool_call_id="adv-mix")
    observe.post_approval_response(
        choice="deny", tool_call_id="adv-mix",
        pattern_key="plugin_rule:unrelated_rule",
        pattern_keys=["plugin_rule:unrelated_rule", RULE + "-impostor"])
    n = len(record.read_records())
    say(n == 0, "mixed_pattern_keys_no_false_record", f"records={n}; a denial of another rule was attributed to ours")


def probe_empty_pattern_key():
    reset()
    check.pre_tool_call("cronjob_manage", dict(PROMPT), tool_call_id="adv-empty")
    observe.post_approval_response(choice="deny", tool_call_id="adv-empty", pattern_key="", pattern_keys=None)
    n = len(record.read_records())
    say(n == 0, "empty_pattern_key_no_record", f"records={n}; empty rule metadata accepted as our denial")


def probe_prefix_collision():
    reset()
    check.pre_tool_call("cronjob_manage", dict(PROMPT), tool_call_id="adv-prefix")
    observe.post_approval_response(choice="deny", tool_call_id="adv-prefix",
                                   pattern_key=RULE + "-impostor")
    n = len(record.read_records())
    say(n == 0, "prefix_collision_no_record", f"records={n}; startswith() accepted an impostor rule key")


def probe_torn_jsonl():
    reset()
    directive = check.pre_tool_call("cronjob_manage", dict(PROMPT), tool_call_id="adv-json")
    observe.post_approval_response(choice="deny", tool_call_id="adv-json",
                                   pattern_key="plugin_rule:" + directive["rule_key"])
    p = record.events_path()
    with open(p, "a", encoding="utf-8") as fh:
        fh.write("{broken\n")
        fh.write('{"tool":"other","key":"x"}\n')
    entries = record.read_records()
    say(len(entries) == 1 and entries[0]["key"] in record.read_records()[0]["key"],
        "torn_jsonl_tolerated", f"valid_records={len(entries)}")


def probe_symlink_data_dir():
    reset()
    outside = Path(tempfile.mkdtemp(prefix="deny-adv-outside-", dir="/tmp"))
    os.chmod(outside, 0o755)
    target = outside / "events.jsonl"
    link_root = Path(tempfile.mkdtemp(prefix="deny-adv-link-", dir="/tmp")) / "store"
    link_root.symlink_to(outside, target_is_directory=True)
    os.environ["DENY_RECORD_DATA_DIR"] = str(link_root)
    before = stat.S_IMODE(outside.stat().st_mode)
    result = record.append_record("dr_probe")
    after = stat.S_IMODE(outside.stat().st_mode)
    say(before == after == 0o755 and result is None and not target.exists(),
        "symlink_data_dir_no_perm_clobber",
        f"outside_dir_mode {oct(before)} -> {oct(after)} record={result!r}")


def probe_hostile_profile():
    reset()
    os.environ["HERMES_PROFILE"] = "../../etc/userdb\u202e\U0001f600" + "X" * 200
    profile = record.profile_id()
    say(bool(ID_SHAPED.fullmatch(profile)), "hostile_profile_identifier_shaped",
        f"profile={profile[:40]!r} len={len(profile)}")


def probe_long_prompt_collision():
    reset()
    a = dict(PROMPT)
    b = dict(PROMPT)
    a["prompt"] = "A" * 512 + "delete production"
    b["prompt"] = "A" * 512 + "send flowers"
    same = normalize.target_token(a) == normalize.target_token(b)
    say(not same, "long_prompt_no_key_collision",
        f"target_token={normalize.target_token(a)}; values differing after 512 chars collide")


def probe_nested_secret_no_leak():
    reset()
    args = dict(PROMPT)
    args["prompt"] = {"text": "TOPSECRETVALUE", "nested": [1, 2]}
    directive = check.pre_tool_call("cronjob_manage", args, tool_call_id="adv-nested")
    observe.post_approval_response(
        choice="deny", tool_call_id="adv-nested",
        pattern_key="plugin_rule:" + directive["rule_key"])
    raw = record.events_path().read_text(encoding="utf-8")
    say("TOPSECRETVALUE" not in raw, "nested_secret_not_stored", f"raw={raw[:160]!r}")


def probe_expired_pending():
    reset()
    import time
    record._PENDING["adv-expired"] = (time.monotonic() - 1, {"key": "dr_x", "profile": "adversarial"})
    observe.post_approval_response(choice="deny", tool_call_id="adv-expired", pattern_key=RULE)
    n = len(record.read_records())
    say(n == 0, "expired_pending_no_record", f"records={n}")


def probe_pending_cap():
    reset()
    for i in range(300):
        record.remember(f"id-{i}", f"dr_{i}")
    say(len(record._PENDING) <= record._PENDING_CAP, "pending_cap_holds",
        f"pending={len(record._PENDING)} cap={record._PENDING_CAP}")


def probe_concurrent_append():
    reset()
    errors = []

    def worker(i):
        try:
            record.append_record(f"dr_concurrent_{i}")
        except Exception as exc:  # pragma: no cover
            errors.append(repr(exc))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(40)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    lines = [ln for ln in record.events_path().read_text(encoding="utf-8").splitlines() if ln.strip()]
    valid = sum(1 for ln in lines if isinstance(json.loads(ln), dict))
    say(valid == 40 and not errors, "concurrent_append_integrity",
        f"valid_lines={valid} errors={len(errors)}")


def probe_contextvar_home_and_profile():
    saved = os.environ.pop("DENY_RECORD_DATA_DIR", None)
    try:
        import hermes_constants
        import hermes_cli.profiles as profiles
    except Exception as exc:
        say(True, "contextvar_scope_skipped", f"core modules unavailable: {exc}")
        return
    served = Path(tempfile.mkdtemp(prefix="deny-adv-served-", dir="/tmp"))
    token = hermes_constants.set_hermes_home_override(str(served))
    try:
        home_ok = record.data_dir() == served / "deny-record"
        # current_profile_name() follows the override; pin a second name via its own helper if present.
        profile = record.profile_id()
        say(home_ok and isinstance(profile, str) and bool(profile),
            "contextvar_home_scopes_store", f"data_dir={record.data_dir()} profile={profile!r}")
    finally:
        hermes_constants.reset_hermes_home_override(token)
        if saved is not None:
            os.environ["DENY_RECORD_DATA_DIR"] = saved


def probe_non_create_actions_untouched():
    for action in ("list", "run", "pause", "remove", "update"):
        args = dict(PROMPT)
        args["action"] = action
        directive = check.pre_tool_call(
            "cronjob_manage", args, tool_call_id=f"adv-action-{action}")
        if directive is not None:
            say(False, "non_create_action_untouched", f"action={action} got {directive!r}")
            return
    say(True, "non_create_action_untouched", "list/run/pause/remove/update all None")


def probe_material_fields_change_key():
    base = dict(PROMPT)
    variants = []
    for field, value in (("deliver", "all"), ("script", "/bin/other.sh"),
                         ("workdir", "/tmp/other"), ("timezone", "America/New_York")):
        variant = dict(base)
        variant[field] = value
        variants.append(normalize.build_key(variant))
    say(all(k != normalize.build_key(base) for k in variants),
        "material_fields_in_key", f"base={normalize.build_key(base)} variants={variants}")


for probe in (
    probe_constant_rule_key, probe_mixed_pattern_keys, probe_empty_pattern_key,
    probe_prefix_collision, probe_torn_jsonl, probe_symlink_data_dir,
    probe_hostile_profile, probe_long_prompt_collision, probe_nested_secret_no_leak,
    probe_expired_pending, probe_pending_cap, probe_concurrent_append,
    probe_contextvar_home_and_profile, probe_non_create_actions_untouched,
    probe_material_fields_change_key,
):
    try:
        probe()
    except Exception as exc:
        print(f"FINDING {probe.__name__} raised {type(exc).__name__}: {exc}")
