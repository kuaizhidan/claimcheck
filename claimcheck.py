#!/usr/bin/env python3
"""ClaimCheck: audit task/agent event logs for work that silently died.

Reads JSONL events (dispatched / claimed / replied / failed / expired) and
reports the failure modes that dashboards miss: claimed but never answered,
dispatched but never claimed, empty replies, duplicate dispatch under one
idempotency key, expiries nobody picked up, and impossible timelines.
Standard library only. Exit code 1 when findings exist, so it works as a
CI / cron gate. Run `python3 claimcheck.py sample` for demo input.
"""
import argparse
import json
import math
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timezone

ALIASES = {
    "sent": "dispatched", "queued": "dispatched", "created": "dispatched",
    "started": "claimed", "picked_up": "claimed", "in_progress": "claimed",
    "answered": "replied", "completed": "replied", "done": "replied",
    "error": "failed", "timeout": "expired", "timed_out": "expired",
}
KINDS = {"dispatched", "claimed", "replied", "failed", "expired"}
TERMINAL = {"replied", "failed", "expired"}


def parse_ts(value):
    """Accept epoch seconds, epoch milliseconds, or ISO-8601. Return epoch s."""
    if isinstance(value, bool):
        raise ValueError("boolean timestamp")
    if isinstance(value, (int, float)):
        result = value / 1000 if value > 1e11 else float(value)
        if not math.isfinite(result):
            raise ValueError("non-finite timestamp")
        return result
    text = str(value).strip()
    if text[-1:] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    try:
        number = float(text)
    except ValueError:
        pass
    else:
        if not math.isfinite(number):
            raise ValueError("non-finite timestamp")
        return number / 1000 if number > 1e11 else number
    moment = datetime.fromisoformat(text)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.timestamp()


def first(row, *names):
    for name in names:
        if row.get(name) not in (None, ""):
            return row[name]
    return None


def load(lines):
    """Parse JSONL tolerantly; malformed lines become findings, not crashes."""
    events, findings = [], []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            kind = str(first(row, "type", "event", "status") or "").lower()
            kind = ALIASES.get(kind, kind)
            task = first(row, "id", "task_id", "request_id", "rid")
            stamp = first(row, "ts", "time", "timestamp", "at", "created_at")
            if kind not in KINDS or task is None or stamp is None:
                raise ValueError("missing id/type/ts")
            body_keys = ("body", "text", "reply", "result")
            body = first(row, *body_keys)
            has_body = any(k in row for k in body_keys)
            events.append({
                "id": str(task), "kind": kind, "ts": parse_ts(stamp),
                "actor": str(first(row, "actor", "agent", "from", "worker") or "?"),
                "key": first(row, "key", "idempotency_key", "dedupe_key"),
                "body_len": (len(str(body).strip()) if body is not None
                             else 0 if has_body else None),
                "line": number,
            })
        except (ValueError, TypeError, AttributeError, OverflowError) as error:
            findings.append(finding("malformed_line", f"line {number}", str(error)))
    return events, findings


SEVERITY = {"claimed_no_reply": "high", "duplicate_dispatch": "high",
            "empty_reply": "high", "expired_unclaimed": "medium",
            "dispatched_unclaimed": "medium", "multiple_replies": "medium",
            "impossible_timeline": "medium", "malformed_line": "low"}


def finding(kind, task, detail, age_min=None):
    item = {"kind": kind, "id": task, "detail": detail,
            "severity": SEVERITY.get(kind, "medium")}
    if age_min is not None:
        item["age_minutes"] = round(age_min, 1)
    return item


def percentile(values, pct):
    if not values:
        return None
    ordered = sorted(values)
    if pct == 50:
        return round(statistics.median(ordered), 1)
    index = min(len(ordered) - 1, math.ceil(pct / 100 * len(ordered)) - 1)
    return round(ordered[max(index, 0)], 1)


def audit(events, now, stale_minutes):
    by_task = defaultdict(list)
    for event in events:
        by_task[event["id"]].append(event)
    findings, claim_waits, reply_waits, finished = [], [], [], 0
    actors = defaultdict(lambda: {"claimed": 0, "replied": 0, "stale": 0})
    for event in events:
        if event["kind"] in ("claimed", "replied"):
            actors[event["actor"]][event["kind"]] += 1
    keys = defaultdict(set)
    for event in events:
        if event["kind"] == "dispatched" and event["key"] is not None:
            keys[str(event["key"])].add(event["id"])
    for key, ids in sorted(keys.items()):
        if len(ids) > 1:
            findings.append(finding(
                "duplicate_dispatch", ",".join(sorted(ids)),
                f"idempotency key {key!r} dispatched as {len(ids)} tasks"))
    for task, rows in sorted(by_task.items()):
        rank = {"dispatched": 0, "claimed": 1, "expired": 2,
                "failed": 3, "replied": 4}
        rows.sort(key=lambda e: (e["ts"], rank[e["kind"]]))
        kinds = [e["kind"] for e in rows]
        first_at = {k: min(e["ts"] for e in rows if e["kind"] == k)
                    for k in set(kinds)}
        last = rows[-1]
        age = (now - last["ts"]) / 60
        if "dispatched" in first_at and "claimed" in first_at:
            wait = (first_at["claimed"] - first_at["dispatched"]) / 60
            if wait >= 0:
                claim_waits.append(wait)
        if "claimed" in first_at and "replied" in first_at:
            wait = (first_at["replied"] - first_at["claimed"]) / 60
            if wait >= 0:
                reply_waits.append(wait)
        if kinds.count("dispatched") > 1 and not any(
                e["key"] is not None for e in rows if e["kind"] == "dispatched"):
            findings.append(finding("duplicate_dispatch", task,
                                    "dispatched more than once, no idempotency key"))
        if kinds.count("replied") > 1:
            findings.append(finding("multiple_replies", task,
                                    f"{kinds.count('replied')} replies recorded"))
        for event in rows:
            if event["kind"] == "replied" and event["body_len"] == 0:
                findings.append(finding("empty_reply", task,
                                        f"reply by {event['actor']} has an empty body"))
        if "replied" in first_at and "claimed" in first_at \
                and first_at["replied"] < first_at["claimed"]:
            findings.append(finding("impossible_timeline", task,
                                    "replied before it was claimed"))
        if "expired" in kinds and "claimed" not in kinds:
            findings.append(finding("expired_unclaimed", task,
                                    "expired without anyone claiming it"))
        if "replied" in kinds or "failed" in kinds or last["kind"] in TERMINAL:
            finished += 1
        elif last["kind"] == "claimed" and age > stale_minutes:
            actors[last["actor"]]["stale"] += 1
            findings.append(finding(
                "claimed_no_reply", task,
                f"claimed by {last['actor']}, no reply/failure/expiry since", age))
        elif last["kind"] == "dispatched" and age > stale_minutes:
            findings.append(finding(
                "dispatched_unclaimed", task, "nobody has claimed it", age))
    stats = {
        "tasks": len(by_task), "events": len(events), "finished": finished,
        "open": len(by_task) - finished,
        "claim_wait_min": {"median": percentile(claim_waits, 50),
                           "p90": percentile(claim_waits, 90)},
        "reply_wait_min": {"median": percentile(reply_waits, 50),
                           "p90": percentile(reply_waits, 90)},
        "actors": {name: dict(row) for name, row in sorted(actors.items())},
    }
    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (order[f["severity"]], f["kind"], f["id"]))
    return findings, stats


def render(findings, stats):
    lines = [
        f"tasks {stats['tasks']}  events {stats['events']}  "
        f"finished {stats['finished']}  open {stats['open']}",
        f"claim wait min: median {stats['claim_wait_min']['median']}  "
        f"p90 {stats['claim_wait_min']['p90']}",
        f"reply wait min: median {stats['reply_wait_min']['median']}  "
        f"p90 {stats['reply_wait_min']['p90']}",
    ]
    for name, row in stats["actors"].items():
        lines.append(f"actor {name}: claimed {row['claimed']}  "
                     f"replied {row['replied']}  stale {row['stale']}")
    if not findings:
        lines.append("OK: no silently-dead work found")
    for item in findings:
        age = f"  age {item['age_minutes']}m" if "age_minutes" in item else ""
        lines.append(f"[{item['severity']}] [{item['kind']}] "
                     f"{item['id']}: {item['detail']}{age}")
    lines.append(f"findings: {len(findings)}")
    return "\n".join(lines)


SAMPLE = [
    {"ts": "2026-12-21T09:00:00Z", "id": "a1", "type": "dispatched", "key": "k1"},
    {"ts": "2026-12-21T09:01:00Z", "id": "a1", "type": "claimed", "actor": "bot-a"},
    {"ts": "2026-12-21T09:20:00Z", "id": "a1", "type": "replied", "actor": "bot-a",
     "body": "done, see report"},
    {"ts": "2026-12-21T09:05:00Z", "id": "a2", "type": "dispatched", "key": "k2"},
    {"ts": "2026-12-21T09:06:00Z", "id": "a2", "type": "claimed", "actor": "bot-b"},
    {"ts": "2026-12-21T09:10:00Z", "id": "a3", "type": "dispatched", "key": "k1"},
    {"ts": "2026-12-21T09:12:00Z", "id": "a4", "type": "dispatched"},
    {"ts": "2026-12-21T10:12:00Z", "id": "a4", "type": "expired"},
    {"ts": "2026-12-21T09:15:00Z", "id": "a5", "type": "dispatched"},
    {"ts": "2026-12-21T09:16:00Z", "id": "a5", "type": "claimed", "actor": "bot-a"},
    {"ts": "2026-12-21T09:17:00Z", "id": "a5", "type": "replied", "actor": "bot-a",
     "body": "  "},
]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("input", help="JSONL file, '-' for stdin, or 'sample'")
    parser.add_argument("--stale-minutes", type=float, default=30,
                        help="open longer than this counts as silently dead")
    parser.add_argument("--now", help="override 'now' (ISO-8601 or epoch)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--no-fail", action="store_true",
                        help="always exit 0, even with findings")
    parser.add_argument("--fail-on", choices=("any", "high"), default="any",
                        help="which severity makes the exit code 1")
    args = parser.parse_args(argv)
    if args.input == "sample":
        print("\n".join(json.dumps(row) for row in SAMPLE))
        return 0
    if not math.isfinite(args.stale_minutes) or args.stale_minutes < 0:
        parser.error("--stale-minutes must be a finite number >= 0")
    try:
        if args.input == "-":
            lines = sys.stdin.read().splitlines()
        else:
            with open(args.input, encoding="utf-8-sig") as handle:
                lines = handle.read().splitlines()
        text = "\n".join(lines).strip().lstrip("\ufeff")
        if text.startswith("["):
            try:
                rows = json.loads(text)
            except ValueError:
                rows = None
            if isinstance(rows, list):
                lines = [json.dumps(row) for row in rows]
        now = (parse_ts(args.now) if args.now
               else datetime.now(timezone.utc).timestamp())
    except (OSError, UnicodeDecodeError, ValueError, OverflowError) as error:
        parser.error(str(error))
    events, findings = load(lines)
    found, stats = audit(events, now, args.stale_minutes)
    findings.extend(found)
    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (order[f["severity"]], f["kind"], f["id"]))
    if args.json:
        print(json.dumps({"stats": stats, "findings": findings}, indent=2))
    else:
        print(render(findings, stats))
    bad = [f for f in findings
           if args.fail_on == "any" or f["severity"] == "high"]
    return 0 if args.no_fail or not bad else 1


if __name__ == "__main__":
    sys.exit(main())
