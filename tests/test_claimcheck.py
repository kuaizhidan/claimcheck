import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import claimcheck

NOW = claimcheck.parse_ts("2026-12-21T12:00:00Z")


def run(rows, stale=30):
    events, bad = claimcheck.load([json.dumps(r) for r in rows])
    findings, stats = claimcheck.audit(events, NOW, stale)
    return bad + findings, stats


def kinds(findings):
    return sorted(f["kind"] for f in findings)


class ClaimCheckTest(unittest.TestCase):
    def test_healthy_task_has_no_findings(self):
        findings, stats = run([
            {"ts": "2026-12-21T09:00:00Z", "id": "a", "type": "dispatched"},
            {"ts": "2026-12-21T09:02:00Z", "id": "a", "type": "claimed", "actor": "x"},
            {"ts": "2026-12-21T09:30:00Z", "id": "a", "type": "replied", "body": "ok"},
        ])
        self.assertEqual(findings, [])
        self.assertEqual(stats["finished"], 1)
        self.assertEqual(stats["claim_wait_min"]["median"], 2.0)

    def test_claimed_no_reply_and_unclaimed(self):
        findings, _ = run([
            {"ts": "2026-12-21T09:00:00Z", "id": "a", "type": "dispatched"},
            {"ts": "2026-12-21T09:01:00Z", "id": "a", "type": "claimed", "actor": "x"},
            {"ts": "2026-12-21T09:00:00Z", "id": "b", "type": "dispatched"},
        ])
        self.assertEqual(kinds(findings),
                         ["claimed_no_reply", "dispatched_unclaimed"])

    def test_fresh_open_task_is_not_stale(self):
        findings, _ = run([
            {"ts": "2026-12-21T11:55:00Z", "id": "a", "type": "dispatched"},
            {"ts": "2026-12-21T11:56:00Z", "id": "a", "type": "claimed"},
        ])
        self.assertEqual(findings, [])

    def test_duplicate_key_empty_reply_expired(self):
        findings, _ = run([
            {"ts": 1797811200, "id": "a", "type": "sent", "key": "k"},
            {"ts": 1797811260, "id": "b", "type": "sent", "key": "k"},
            {"ts": 1797811200, "id": "c", "type": "dispatched"},
            {"ts": 1797811260, "id": "c", "type": "claimed"},
            {"ts": 1797811320, "id": "c", "type": "answered", "body": " "},
            {"ts": 1797811200, "id": "d", "type": "dispatched"},
            {"ts": 1797814800, "id": "d", "type": "expired"},
        ])
        self.assertIn("duplicate_dispatch", kinds(findings))
        self.assertIn("empty_reply", kinds(findings))
        self.assertIn("expired_unclaimed", kinds(findings))

    def test_malformed_and_impossible(self):
        events, bad = claimcheck.load(["not json", '{"id": "x"}'])
        self.assertEqual(kinds(bad), ["malformed_line", "malformed_line"])
        findings, _ = run([
            {"ts": "2026-12-21T09:10:00Z", "id": "a", "type": "claimed"},
            {"ts": "2026-12-21T09:05:00Z", "id": "a", "type": "replied", "body": "hi"},
            {"ts": "2026-12-21T09:20:00Z", "id": "a", "type": "replied", "body": "again"},
        ])
        self.assertIn("impossible_timeline", kinds(findings))
        self.assertIn("multiple_replies", kinds(findings))

    def test_sample_cli_exit_code(self):
        root = Path(__file__).resolve().parent.parent
        sample = subprocess.run([sys.executable, "claimcheck.py", "sample"],
                                cwd=root, capture_output=True, text=True)
        audit = subprocess.run(
            [sys.executable, "claimcheck.py", "-", "--now", "2026-12-21T12:00:00Z"],
            cwd=root, input=sample.stdout, capture_output=True, text=True)
        self.assertEqual(audit.returncode, 1)
        self.assertIn("claimed_no_reply", audit.stdout)


if __name__ == "__main__":
    unittest.main()


class RegressionTests(unittest.TestCase):
    def test_empty_string_body_is_empty_reply(self):
        events, _ = claimcheck.load([
            '{"ts": 0, "id": "e1", "type": "claimed", "actor": "bot"}',
            '{"ts": 60, "id": "e1", "type": "replied", "actor": "bot", "body": ""}',
        ])
        findings, _ = claimcheck.audit(events, now=3600, stale_minutes=30)
        self.assertEqual([f["kind"] for f in findings], ["empty_reply"])

    def test_string_epoch_ms(self):
        self.assertEqual(claimcheck.parse_ts("1797843600000"), 1797843600.0)

    def test_even_median(self):
        self.assertEqual(claimcheck.percentile([1.0, 19.0], 50), 10.0)
