# ClaimCheck — claimed, never answered

**Discipline: Sprint** (300 lines, standard library only — `sprint_count.py`
reports **288 / 300**).

Every team running AI agents or background workers has seen it: a task is
*claimed*, the dashboard looks busy, and then nothing ever comes back. No
error, no reply, no expiry anyone notices. ClaimCheck audits the event log
you already have and names the work that silently died.

## Run it (30 seconds, no install)

```bash
python3 claimcheck.py sample | python3 claimcheck.py - --now 2026-12-21T12:00:00Z
```

```
tasks 5  events 11  finished 3  open 2
claim wait min: median 1.0  p90 1.0
reply wait min: median 10.0  p90 19.0
actor bot-a: claimed 2  replied 2  stale 0
actor bot-b: claimed 1  replied 0  stale 1
[high] [claimed_no_reply] a2: claimed by bot-b, no reply/failure/expiry since  age 174.0m
[high] [duplicate_dispatch] a1,a3: idempotency key 'k1' dispatched as 2 tasks
[high] [empty_reply] a5: reply by bot-a has an empty body
[medium] [dispatched_unclaimed] a3: nobody has claimed it  age 170.0m
[medium] [expired_unclaimed] a4: expired without anyone claiming it
findings: 5
```

On your own log:

```bash
python3 claimcheck.py events.jsonl --stale-minutes 30          # human report
python3 claimcheck.py events.jsonl --json                      # for tooling
python3 claimcheck.py events.jsonl --fail-on high              # CI / cron gate
python3 -m unittest discover -s tests                          # test suite
```

Exit code is `1` when findings exist (`--no-fail` to disable) and `2` on
usage or input errors, so a cron job or CI step fails loudly instead of work
dying quietly.

## Input

One JSON object per line (a JSON array file also works; UTF-8 BOM is
stripped). Field names are forgiving, because every queue logs differently:

| Meaning | Accepted fields |
|---|---|
| task id | `id`, `task_id`, `request_id`, `rid` |
| event | `type`, `event`, `status` — `dispatched`/`sent`/`queued`/`created`, `claimed`/`started`/`picked_up`/`in_progress`, `replied`/`answered`/`completed`/`done`, `failed`/`error`, `expired`/`timeout`/`timed_out` |
| time | `ts`, `time`, `timestamp`, `at`, `created_at` — ISO-8601, epoch s or ms |
| actor | `actor`, `agent`, `from`, `worker` |
| idempotency | `key`, `idempotency_key`, `dedupe_key` |
| reply body | `body`, `text`, `reply`, `result` |

Malformed lines are reported as `malformed_line` findings, never crash the
audit — a log you cannot parse is itself a finding.

## What it catches

- **claimed_no_reply** (high) — claimed, then silence past the threshold
  (reports every stale claimant if multiple actors claimed the task).
  The classic: a worker took the task and vanished.
- **duplicate_dispatch** (high) — one idempotency key became two tasks, or a
  task was dispatched more than once in the same attempt without an
  idempotency key (unkeyed retries after failure/expiry are allowed). Double
  work, double cost.
- **empty_reply** (high) — a "reply" with no body. Marked done, said nothing.
- **dispatched_unclaimed / expired_unclaimed** (medium) — nobody ever
  picked it up; in the second case it already expired that way.
- **multiple_replies, impossible_timeline** (medium) — replied twice, or
  events out of causal order (claimed before dispatched, replied before
  claimed or dispatched): your ledger is lying somewhere.
- **malformed_line** (low) — unparseable JSON, missing required fields, or
  invalid timestamps.
- Plus per-actor claimed/replied/stale counts and median/p90 claim and
  reply waits (`n/a` when empty), so "which worker keeps going quiet" is one
  glance.

## Decisions

- **Audit the log, not the workers.** No agents, no SDK, no schema migration:
  if your queue can dump JSONL, ClaimCheck works today. That constraint is
  what makes 288 lines enough.
- **Findings, not a dashboard.** A report you can paste into an incident
  thread and an exit code a cron job can gate on beat another graph.
- **Tolerant parsing, strict conclusions.** Aliases and mixed timestamp
  formats are absorbed; anything unparseable is surfaced, never skipped.
- **Staleness is explicit.** `--stale-minutes` and `--now` make every run
  reproducible — the same log always gives the same verdict.

## AI use

Built during the Winter Championship window with an AI coding assistant
(Muse) pair-programming: the human picked the problem (silently-dead agent
work, from running a multi-agent team), the failure-mode list and the
acceptance checks; the assistant drafted code and tests, which were run,
read and trimmed by hand. Every line is explainable by the entrant.
 A later hardening round was reviewed by a multi-agent Antigravity Remote (Gemini) swarm and the remaining fixes were applied and committed by Antigravity Remote under human approval; all tests and the line counter were re-run before each commit.
