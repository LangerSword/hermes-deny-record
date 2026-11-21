# Status — deny-record phase 1

- [x] Read handoff; grounded hook seam against installed Hermes v0.23.1 source:
      `pre_tool_call` (args visible, approve directive shown on the standard
      approval card) and `post_approval_response` (`choice`, `tool_call_id`).
- [x] Repo scaffolded at `/home/lakshaya/projects/hermes-deny-record/`.
- [x] `plugin.yaml` — declares exactly `pre_tool_call`, `post_approval_response`.
- [x] `__init__.py` — guarded imports, `register(ctx)` with no ctx.state access.
- [x] `record.py` — fail-open JSONL store, 0700/0600, profile scope, pending map.
- [x] `normalize.py` — canonical schedule (1d == 24h == interval:1440), hashed target.
- [x] `observe.py` — explicit user-deny only, pending map, fail open.
- [x] `check.py` — annotate approval card, CLI source gate, fail open.
- [x] tests + smoke harness + README — written and passing.
- [x] Fresh verification captured in `validation/`:
      unittest 8/8 exit 0; smoke_load exit 0; `hermes plugins validate` exit 0
      ("Validation passed.", security scan safe, hooks match);
      `hermes plugins doctor` exit 0 (0 tools, 2 hooks).
- [ ] NOT observed: live gateway/model turn with a real approval card; install
      or enable in this profile; PR / issue comment / catalog submission.
- [ ] Phase 2 (schedule / schedule_edit hold after #158289 merges) — out of scope.
- Scope guard honored: no PR, no issue comment, no config edits, no other plugin touched.

## Adversarial hardening (post-baseline, uncommitted at time of writing)

Four bypasses were reproduced against the baseline and fixed:
1. A stable `rule_key` let one `[a]lways` click write a permanent allowlist entry
   and hide every future denial note. `pre_tool_call` now scopes the rule grain
   to the `tool_call_id`; the expected key is stored with the pending call.
2. `post_approval_response` attributed a denial when another rule's key appeared
   in `pattern_keys`, when the key was empty, or when an impostor key merely
   shared the prefix. Only the exact key stored for that call is accepted now.
3. `target_token` truncated values to 512 chars; two jobs differing only after
   that point collided into a false "you denied a similar job" note. Full values
   are now digested; raw text was never stored before or after.
4. `adversarial_probe.py` adds 12 hostile-input probes (torn JSONL, symlinked
   data dir, hostile profile id, nested secret, TTL, cap, concurrent append).

Fresh evidence after fixes: `adversarial_probe.py` 12/12 PROBE, unittest 11/11 OK,
`smoke_load.py` SMOKE_OK, `hermes plugins validate` passed (security scan safe),
`hermes plugins doctor` OK (0 tools, 2 hooks).

Still unobserved: a live gateway/model turn with a real approval card; no PR or issue comment.

## Independent hostile review — round 2 (post-baseline, uncommitted)

An independent reviewer returned fail-closed with 4 security + 3 logic findings;
all were reproduced and fixed:
- Store/profile identity read raw `os.environ`; under multiplex main binds the
  served profile via a contextvar. `record.py` now resolves `get_hermes_home()`
  and `current_profile_name()` lazily, with env fallback only outside Hermes.
- A symlinked data dir was chmod-clobbered. Store creation now refuses symlinks
  and non-private modes instead of changing them, uses `O_NOFOLLOW`, and handles
  the concurrent create race.
- Every `cronjob_manage` action was annotated and could block unattended cron.
  Only `action == "create"` now gets a directive; the unattended fail-closed
  limit of the approve directive remains documented in README.
- `source` was never passed by main, so that gate is now documented as
  compatibility-only, not a boundary.
- Schedule keys now prefer `cron.jobs.parse_schedule`, normalize one-shot
  instants to UTC, and the standalone fallback handles weekday lists/noon.
- Target digest now covers every material argument (deliver, script, workdir,
  timezone, action, ...), excluding only display fields and raw schedule text.

Fresh evidence: 16/16 unittest, 15/15 adversarial probes, SMOKE_OK,
`hermes plugins validate` passed (security scan safe), `hermes plugins doctor` OK.

## Independent hostile review — round 3 (post-baseline, uncommitted)

All seven round-2 reproers were re-run by the reviewer and confirmed fixed.
One new logic error was found and fixed: the deployed `cron.jobs` path returned
raw cron text, so `0 9 * * *` and `0  9  *  *  *` produced different keys and a
denial note disappeared. `_cron_expr` now collapses whitespace and maps named
weekdays on both paths; the standalone ISO fallback also normalizes to UTC.
Validation artifacts in `validation/` were regenerated (16 tests, 15 probes,
smoke/validate/doctor green). No third reviewer cycle was run (two-cycle cap).
