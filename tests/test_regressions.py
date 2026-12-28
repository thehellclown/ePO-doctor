"""Offline regressions. These examples describe behavior, not vendor signatures."""

import json
import tempfile
import unittest
from pathlib import Path

from epodoctor.engine import analyze


class RegressionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.case = Path(tmp.name)

    def write(self, name, content):
        (self.case / name).write_text(content, encoding="utf-8")

    def test_benign_messages(self):
        for line in (
            "INFO SQL connection timeout = 30 seconds",
            "INFO Database connection timeout configured to 30s",
            "INFO TCP/IP connection to the host db.example succeeded",
            "INFO No event backlog detected",
            "INFO Event backlog: 0",
            "INFO Transaction log for database test backed up successfully",
            "INFO Full recovery model for transaction log for database test",
            "INFO Clock skew is within tolerance",
            "ERROR Failed to communicate with printer",
            "INFO TLS handshake failed count: 0",
        ):
            with self.subTest(line=line):
                self.write("Orion.log", line)
                self.assertFalse(analyze(self.case)["findings"])

    def test_failure_phrases_remain_visible(self):
        for line, expected in (
            ("The TCP/IP connection to the host db.example, port 1433 has failed.", "SQL-TCP"),
            ("Event backlog: 012", "BACKLOG"),
            ("SQL connection timeout after 30 seconds", "SQL-TCP"),
            ("The transaction log for database 'sample' is full due to log backup", "SQL-LOG"),
            ("Failed to communicate with Agent Handler", "AGENT"),
        ):
            with self.subTest(line=line):
                self.write("Orion.log", line)
                self.assertIn(expected, [f["id"] for f in analyze(self.case)["findings"]])

    def test_later_failure_near_probe_takes_priority(self):
        health = {
            "checks": [{"name": "sql_connectivity", "status": "fail", "detail": "TCP refused"}],
            "inventory": {"observedUtc": "2026-01-01T12:00:00Z"},
        }
        for file, seconds in [("Orion.log", "01"), ("Eventparser_lab.log", "08")]:
            self.write(
                file,
                "".join(
                    f"2026-01-01T{hour}:00:{seconds}Z ERROR SQL connection timeout\n"
                    for hour in ("08", "12")
                ),
            )
        cause = analyze(self.case, health)["roots"][0]
        self.assertEqual(cause["confidence"], "High")
        self.assertIn("7 seconds apart", cause["reason"])
        self.assertIn("T12:00", cause["evidence"][0])
        self.assertIn("health:sql_connectivity", cause["evidence"][-1])

    def test_closest_distinct_components(self):
        for file, seconds in [
            ("Orion.log", "01"),
            ("Eventparser_lab.log", "08"),
            ("Server_lab.log", "09"),
        ]:
            self.write(file, f"2026-01-01T12:00:{seconds}Z ERROR SQL connection timeout")
        cause = analyze(self.case)["roots"][0]
        self.assertIn("1 second apart", cause["reason"])
        self.assertIn("Server_lab.log", cause["evidence"][1])

    def test_additional_credentials_suppressed(self):
        for key in (
            "refresh_token",
            "client_secret",
            "accessToken",
            "id_token",
            "sessionid",
            "sql_password",
        ):
            with self.subTest(key=key):
                self.write("Orion.log", f"SQL connection timeout {key}=NeverPublishThis")
                result = analyze(
                    self.case,
                    {
                        "checks": [
                            {
                                "name": "dns",
                                "status": "unknown",
                                "detail": f"{key}: NeverPublishThis",
                            }
                        ]
                    },
                )
                self.assertNotIn("NeverPublishThis", json.dumps(result))

    def test_split_utf8_character_at_detection_boundary(self):
        self.write("Orion.log", "x" * 8190 + "\n" + "échec")
        self.assertEqual(analyze(self.case)["events"][1]["message"], "échec")
