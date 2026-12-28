import json
import tempfile
import unittest
from pathlib import Path

from epodoctor.engine import analyze, load_rules

TCP = {"checks": [{"name": "sql_connectivity", "status": "fail", "detail": "Timeout"}]}


class EngineTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.logs = Path(temp.name)

    def write(self, name, payload, encoding="utf-8"):
        file = self.logs / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(payload, encoding=encoding)

    def test_all_rules_have_positive_and_excluded_samples(self):
        for rule in load_rules():
            with self.subTest(rule=rule["id"]):
                text = " ".join([rule["any"][0], *rule["requires"]])
                self.write("Orion.log", text + "\nresolved: " + text)
                matched = {f["id"]: f["count"] for f in analyze(self.logs)["findings"]}
                self.assertEqual(matched.get(rule["id"]), 1)

    def test_correlate_across_offsets(self):
        self.write(
            "old/Orion_LAB.LOG.1",
            "2026-01-01T08:45:00+02:00 ERROR SQL connection timeout",
            "utf-16",
        )
        self.write("Eventparser_lab.log", "2026-01-01T06:40:00Z ERROR SQL connection timeout")
        self.assertEqual(analyze(self.logs)["roots"][0]["confidence"], "Medium")
        self.assertEqual(analyze(self.logs, TCP)["roots"][0]["confidence"], "Medium")
        dated = {**TCP, "inventory": {"observedUtc": "2026-01-01T06:43:00Z"}}
        self.assertEqual(analyze(self.logs, dated)["roots"][0]["confidence"], "High")
        stale = {**TCP, "inventory": {"observedUtc": "2026-02-01T06:43:00Z"}}
        self.assertEqual(analyze(self.logs, stale)["roots"][0]["confidence"], "Medium")
        skew = {**dated, "checks": TCP["checks"] + [{"name": "time", "status": "fail"}]}
        self.assertEqual(analyze(self.logs, skew)["roots"][0]["confidence"], "Medium")

    def test_no_cross_time_correlation(self):
        self.write("Orion.log", "2026-01-01 08:45:00 ERROR SQL connection timeout")
        self.write("Eventparser_lab.log", "2026-01-01 08:55:01 ERROR SQL connection timeout")
        self.assertEqual(analyze(self.logs, TCP)["roots"][0]["confidence"], "Medium")
        self.assertEqual(analyze(self.logs)["roots"][0]["confidence"], "Low")

    def test_secrets_redacted_and_exception_attached(self):
        self.write(
            "Orion.log",
            "2026-01-01 08:45:00 ERROR Problem\n"
            "Caused by: Login failed for user 'MYACCOUNT'\n"
            "    password = 'sensitive secret'\n"
            'unknown {"token":"MYTOKEN"}\n'
            "Authorization: Bearer PRIVATE\nhttps://secret:123@demo.invalid",
        )
        data = analyze(self.logs)
        for secret in ("MYACCOUNT", "sensitive", "MYTOKEN", "PRIVATE", "secret:123"):
            self.assertNotIn(secret, json.dumps(data))
        self.assertEqual(data["findings"][0]["id"], "SQL-AUTH")
        self.assertEqual(data["events"][0]["source"], "Orion.log:1")

    def test_filters_and_malformed_time(self):
        self.write(
            "Other.log",
            "2026-13-01 12:00:00 bad timestamp\n"
            "2026-01-01 08:45:00,333 café\n2026-01-01 08:45:01 end",
            "cp1252",
        )
        data = analyze(self.logs, start="2026-01-01", end="2026-01-01T08:45:00.5")
        self.assertEqual(len(data["events"]), 1)
        self.assertIn("café", data["events"][0]["message"])
        self.assertEqual(data["stats"]["undated"], 1)
        with self.assertRaises(ValueError):
            analyze(self.logs, start="2026-01-02", end="2026-01-01")

    def test_preview_limit_does_not_hide_findings(self):
        self.write("Server_lab.log", "ok\nDisk full\nDisk full")
        data = analyze(self.logs, max_events=1)
        self.assertEqual(len(data["events"]), 1)
        self.assertEqual(data["findings"][0]["count"], 2)
        self.assertEqual(data["stats"]["duplicates"], 1)
        self.assertEqual(analyze(self.logs, max_bytes=3)["stats"]["skipped"], 1)

    def test_reject_bad_health_and_rule(self):
        with self.assertRaises(ValueError):
            analyze(self.logs, {"checks": [{"name": "dns", "status": "typo"}]})
        self.write("unsafe.yaml", "!!python/object:example")
        with self.assertRaises(ValueError):
            load_rules(self.logs)

    def test_unreadable_formats_and_unknown_check(self):
        self.write("bad.log", "\x00binary")
        self.write("old.log.1", "unrecognized line")
        result = analyze(self.logs, {"checks": [{"name": "dns", "status": "unknown"}]})
        self.assertFalse(result["findings"])
        self.assertEqual(result["stats"]["skipped"], 1)
        self.assertEqual(result["stats"]["unmatched"], 1)
