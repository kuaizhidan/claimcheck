import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import claimcheck

ROOT = Path(__file__).resolve().parent.parent
NOW = claimcheck.parse_ts("2026-12-21T12:00:00Z")


def run(rows, stale=30):
    events, bad = claimcheck.load([json.dumps(r) for r in rows])
    findings, stats = claimcheck.audit(events, NOW, stale)
    return bad + findings, stats


def kinds(findings):
    return sorted(f["kind"] for f in findings)


def cli(*args, stdin=None):
    return subprocess.run(
        [sys.executable, "claimcheck.py", *args],
        cwd=ROOT, input=stdin, capture_output=True, text=True,
    )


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
        sample = cli("sample")
        self.assertEqual(sample.returncode, 0)
        audit = cli("-", "--now", "2026-12-21T12:00:00Z", stdin=sample.stdout)
        self.assertEqual(audit.returncode, 1)
        self.assertIn("claimed_no_reply", audit.stdout)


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

    def test_impossible_timeline_claimed_before_dispatched_and_no_negative_wait(self):
        findings, stats = run([
            {"ts": "2026-12-21T09:10:00Z", "id": "t1", "type": "dispatched"},
            {"ts": "2026-12-21T09:05:00Z", "id": "t1", "type": "claimed", "actor": "a"},
            {"ts": "2026-12-21T09:02:00Z", "id": "t1", "type": "replied", "actor": "a", "body": "ok"},
            {"ts": "2026-12-21T09:00:00Z", "id": "t2", "type": "dispatched"},
            {"ts": "2026-12-21T09:04:00Z", "id": "t2", "type": "claimed", "actor": "a"},
            {"ts": "2026-12-21T09:10:00Z", "id": "t2", "type": "replied", "actor": "a", "body": "ok"},
        ])
        impossibles = [f for f in findings if f["kind"] == "impossible_timeline"]
        self.assertEqual(len(impossibles), 2)
        self.assertTrue(any("claimed before" in f["detail"] for f in impossibles))
        self.assertTrue(any("replied before" in f["detail"] for f in impossibles))
        self.assertEqual(stats["claim_wait_min"]["median"], 4.0)
        self.assertEqual(stats["reply_wait_min"]["median"], 6.0)

        only_neg_findings, only_neg_stats = run([
            {"ts": "2026-12-21T09:10:00Z", "id": "t3", "type": "dispatched"},
            {"ts": "2026-12-21T09:05:00Z", "id": "t3", "type": "claimed", "actor": "a"},
            {"ts": "2026-12-21T09:01:00Z", "id": "t3", "type": "replied", "actor": "a", "body": "ok"},
            {"ts": "2026-12-21T09:10:00Z", "id": "t4", "type": "dispatched"},
            {"ts": "2026-12-21T09:05:00Z", "id": "t4", "type": "replied", "actor": "a", "body": "ok"},
        ])
        self.assertEqual(len(only_neg_findings), 3)
        self.assertTrue(any(f["id"] == "t4" and "dispatched" in f["detail"]
                            for f in only_neg_findings))
        self.assertIsNone(only_neg_stats["claim_wait_min"]["median"])
        self.assertIsNone(only_neg_stats["reply_wait_min"]["median"])

    def test_duplicate_dispatch_mixed_keyed_and_unkeyed(self):
        findings, _ = run([
            {"ts": "2026-12-21T09:00:00Z", "id": "m1", "type": "dispatched", "key": "k1"},
            {"ts": "2026-12-21T09:01:00Z", "id": "m1", "type": "dispatched"},
            {"ts": "2026-12-21T09:02:00Z", "id": "m1", "type": "replied", "body": "ok"},
            {"ts": "2026-12-21T09:00:00Z", "id": "m2", "type": "dispatched"},
            {"ts": "2026-12-21T09:01:00Z", "id": "m2", "type": "dispatched", "key": "k2"},
            {"ts": "2026-12-21T09:02:00Z", "id": "m2", "type": "replied", "body": "ok"},
            {"ts": "2026-12-21T09:00:00Z", "id": "ok1", "type": "dispatched", "key": "k3"},
            {"ts": "2026-12-21T09:01:00Z", "id": "ok1", "type": "dispatched", "key": "k3"},
            {"ts": "2026-12-21T09:02:00Z", "id": "ok1", "type": "replied", "body": "ok"},
        ])
        dups = [f["id"] for f in findings if f["kind"] == "duplicate_dispatch"]
        self.assertEqual(dups, ["m1", "m2"])

    def test_unkeyed_retry_after_failed_not_duplicate(self):
        findings, stats = run([
            {"ts": "2026-12-21T09:00:00Z", "id": "r1", "type": "dispatched"},
            {"ts": "2026-12-21T09:01:00Z", "id": "r1", "type": "claimed", "actor": "a"},
            {"ts": "2026-12-21T09:02:00Z", "id": "r1", "type": "failed", "actor": "a"},
            {"ts": "2026-12-21T09:03:00Z", "id": "r1", "type": "dispatched"},
            {"ts": "2026-12-21T09:04:00Z", "id": "r1", "type": "claimed", "actor": "b"},
            {"ts": "2026-12-21T09:05:00Z", "id": "r1", "type": "replied", "actor": "b", "body": "ok"},
        ])
        self.assertEqual(findings, [])
        self.assertEqual(stats["finished"], 1)

        stale_retry, retry_stats = run([
            {"ts": "2026-12-21T09:00:00Z", "id": "r2", "type": "dispatched"},
            {"ts": "2026-12-21T09:01:00Z", "id": "r2", "type": "claimed", "actor": "a"},
            {"ts": "2026-12-21T09:02:00Z", "id": "r2", "type": "failed", "actor": "a"},
            {"ts": "2026-12-21T09:03:00Z", "id": "r2", "type": "dispatched"},
            {"ts": "2026-12-21T09:04:00Z", "id": "r2", "type": "claimed", "actor": "b"},
        ])
        self.assertEqual([f["kind"] for f in stale_retry], ["claimed_no_reply"])
        self.assertIn("claimed by b", stale_retry[0]["detail"])
        self.assertEqual(retry_stats["actors"]["a"]["stale"], 0)
        self.assertEqual(retry_stats["actors"]["b"]["stale"], 1)

        dup_after_fail, _ = run([
            {"ts": "2026-12-21T09:00:00Z", "id": "r3", "type": "dispatched"},
            {"ts": "2026-12-21T09:01:00Z", "id": "r3", "type": "failed"},
            {"ts": "2026-12-21T09:02:00Z", "id": "r3", "type": "dispatched"},
            {"ts": "2026-12-21T09:03:00Z", "id": "r3", "type": "dispatched"},
            {"ts": "2026-12-21T09:04:00Z", "id": "r3", "type": "replied", "body": "ok"},
        ])
        self.assertEqual(kinds(dup_after_fail), ["duplicate_dispatch"])

    def test_multiple_stale_claimants_all_reported(self):
        findings, stats = run([
            {"ts": "2026-12-21T09:00:00Z", "id": "c1", "type": "dispatched"},
            {"ts": "2026-12-21T09:01:00Z", "id": "c1", "type": "claimed", "actor": "bot-a"},
            {"ts": "2026-12-21T09:05:00Z", "id": "c1", "type": "claimed", "actor": "bot-b"},
            {"ts": "2026-12-21T09:06:00Z", "id": "c1", "type": "claimed", "actor": "bot-b"},
            {"ts": "2026-12-21T09:00:00Z", "id": "c2", "type": "dispatched"},
            {"ts": "2026-12-21T09:01:00Z", "id": "c2", "type": "claimed", "actor": "bot-c"},
            {"ts": "2026-12-21T11:55:00Z", "id": "c2", "type": "claimed", "actor": "bot-d"},
        ])
        c1_findings = [f for f in findings if f["id"] == "c1"]
        self.assertEqual(len(c1_findings), 2)
        self.assertIn("bot-a", c1_findings[0]["detail"])
        self.assertEqual(c1_findings[0]["age_minutes"], 179.0)
        self.assertIn("bot-b", c1_findings[1]["detail"])
        self.assertEqual(c1_findings[1]["age_minutes"], 174.0)
        self.assertEqual(stats["actors"]["bot-a"]["stale"], 1)
        self.assertEqual(stats["actors"]["bot-b"]["stale"], 1)

        c2_findings = [f for f in findings if f["id"] == "c2"]
        self.assertEqual(len(c2_findings), 1)
        self.assertIn("bot-c", c2_findings[0]["detail"])
        self.assertEqual(stats["actors"]["bot-c"]["stale"], 1)
        self.assertEqual(stats["actors"]["bot-d"]["stale"], 0)

    def test_validate_stale_minutes_and_now(self):
        for bad_stale in ("-1", "nan", "inf", "-inf"):
            res = cli("-", "--stale-minutes", bad_stale, stdin="")
            self.assertEqual(res.returncode, 2, bad_stale)
        for bad_now in ("", "   ", "not-a-date", "nan", "inf"):
            res = cli("-", "--now", bad_now, stdin="")
            self.assertEqual(res.returncode, 2, repr(bad_now))

    def test_utf8_bom_input_file_and_stdin(self):
        rows = [
            {"ts": "2026-12-21T09:00:00Z", "id": "b1", "type": "dispatched"},
            {"ts": "2026-12-21T09:01:00Z", "id": "b1", "type": "claimed", "actor": "x"},
            {"ts": "2026-12-21T09:02:00Z", "id": "b1", "type": "replied", "body": "ok"},
        ]
        jsonl = "\n".join(json.dumps(r) for r in rows) + "\n"
        arr = json.dumps(rows)
        with tempfile.TemporaryDirectory() as tmp:
            p_jsonl = Path(tmp) / "bom.jsonl"
            p_arr = Path(tmp) / "bom.json"
            p_jsonl.write_bytes(b"\xef\xbb\xbf" + jsonl.encode("utf-8"))
            p_arr.write_bytes(b"\xef\xbb\xbf" + arr.encode("utf-8"))
            for path in (p_jsonl, p_arr):
                res = cli(str(path), "--now", "2026-12-21T12:00:00Z")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertNotIn("malformed_line", res.stdout)
        for payload in ("\ufeff" + jsonl, "\ufeff" + arr):
            res = cli("-", "--now", "2026-12-21T12:00:00Z", stdin=payload)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertNotIn("malformed_line", res.stdout)
        events, bad = claimcheck.load(["\ufeff" + json.dumps(rows[0])])
        self.assertEqual(len(events), 1)
        self.assertEqual(bad, [])

    def test_sample_rejects_flags_and_help_has_defaults_and_exit_codes(self):
        for flag_args in (
            ("sample", "--json"),
            ("sample", "--stale-minutes", "30"),
            ("sample", "--now", "2026-12-21T12:00:00Z"),
            ("sample", "--no-fail"),
            ("sample", "--fail-on", "any"),
        ):
            res = cli(*flag_args)
            self.assertEqual(res.returncode, 2, flag_args)
        help_res = cli("--help")
        self.assertEqual(help_res.returncode, 0)
        help_text = " ".join(help_res.stdout.split())
        self.assertIn("default: 30", help_text)
        self.assertIn("default: any", help_text)
        self.assertIn("default: UTC now", help_text)
        self.assertIn("exit codes:", help_text)

    def test_human_report_prints_na_for_empty_latencies(self):
        res = cli("-", "--now", "2026-12-21T12:00:00Z", stdin="")
        self.assertEqual(res.returncode, 0)
        self.assertIn("claim wait min: median n/a  p90 n/a", res.stdout)
        self.assertIn("reply wait min: median n/a  p90 n/a", res.stdout)
        self.assertNotIn("None", res.stdout)

        json_res = cli("-", "--json", "--now", "2026-12-21T12:00:00Z", stdin="")
        data = json.loads(json_res.stdout)
        self.assertIsNone(data["stats"]["claim_wait_min"]["median"])

        findings, stats = run([
            {"ts": "2026-12-21T09:00:00Z", "id": "z", "type": "dispatched"},
            {"ts": "2026-12-21T09:00:00Z", "id": "z", "type": "claimed"},
            {"ts": "2026-12-21T09:00:00Z", "id": "z", "type": "replied", "body": "ok"},
        ])
        text = claimcheck.render(findings, stats)
        self.assertIn("claim wait min: median 0.0  p90 0.0", text)
        self.assertIn("reply wait min: median 0.0  p90 0.0", text)


if __name__ == "__main__":
    unittest.main()
