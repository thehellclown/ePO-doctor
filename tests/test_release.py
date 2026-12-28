import contextlib
import io
import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from epodoctor.__main__ import compare, main, snapshot
from epodoctor.migration import assess
from epodoctor.report import render


class ReleaseTests(unittest.TestCase):
    def test_missing_evidence(self):
        result = assess({"checks": []})
        self.assertIn("sql_auth", result["unverified"])
        self.assertIn("Manual", result["decision"])

    def test_diff(self):
        a = {"checks": [dict(name="disk", status="pass", detail="ok")]}
        b = {"checks": []}
        self.assertEqual(compare(a, a), {})
        self.assertIsNone(compare(a, b)["check.disk"]["after"])

    def test_malformed_health(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "health.json"
            path.write_text('{"checks":[{"name":"dns","status":"yes"}]}')
            with self.assertRaises(ValueError):
                snapshot(path)

    def test_local_report(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(socket, "socket", side_effect=AssertionError("network")),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            main(["demo", "--out", d])
            path = Path(d) / "findings.json"
            data = json.loads(path.read_text(encoding="utf8"))
            self.assertTrue(data["synthetic"])
            self.assertTrue(data["events"])
            main(["report", "--input", str(path), "--out", d + "/rebuild"])
            with (
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit),
            ):
                main(["demo", "--out", d])
            attack = "</script><script>alert(99)</script>"
            data["events"][0]["message"] = attack
            self.assertNotIn(attack, render(data))
