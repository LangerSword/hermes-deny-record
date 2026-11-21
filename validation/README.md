# Captured verification evidence

Fresh runs on 2026-11-22 (IST), Hermes Agent v0.23.1 / Python 3.14.9.
Commands were run from `/home/lakshaya/projects/hermes-deny-record`.

| Check | Command | Exit | Result |
|---|---|---|---|
| Unit tests | `python3 -m unittest discover -s tests -v` | 0 | 16 tests, OK (handoff scenarios 1–4 plus adversarial regressions) |
| Adversarial probes | `python3 adversarial_probe.py` | 0 | 15 probes, 0 findings (torn JSONL, symlinks, profile scope, non-create actions, material fields, concurrency) |
| Standalone hook smoke | `python3 smoke_load.py` | 0 | `SMOKE_OK: register + both hooks dispatched; 1 record; renamed/24h match; CLI untouched` |
| Plugin validation | `hermes plugins validate /home/lakshaya/projects/hermes-deny-record` | 0 | `Validation passed.` — security scan safe, declared hooks match registrations |
| Plugin doctor | `hermes plugins doctor /home/lakshaya/projects/hermes-deny-record` | 0 | `OK: runtime discovery, manifest parsing, import, and registration passed`; 0 tools, 2 hooks |

Raw output: `tests.txt`, `probes.txt`, `smoke.txt`, `validate.txt`, `doctor.txt`.

## Not observed (do not read as verified)

- No live gateway/model turn driven through a real Hermes approval card — the
  smoke test invokes the real registered callbacks with representative
  payloads, not the full agent loop.
- No install into `~/.hermes/plugins/`, no config edit, no plugin enable.
- No PR opened, no comment posted on issue #158538, no catalog PR.
- Phase 2 (schedule / schedule_edit hold from PR #158289) is not implemented.
