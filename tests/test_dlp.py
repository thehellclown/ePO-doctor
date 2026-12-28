import contextlib
import io
import json
import tempfile
import unittest
from itertools import product
from pathlib import Path
from unittest.mock import patch

from epodoctor import dlp
from epodoctor.__main__ import main


class DlpTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.file = self.dir / "dlp.json"
        self.valid = {
            "checks": [
                {"name": "dlp_install", "status": "pass"},
                {"name": "dlp_service", "status": "pass"},
            ]
        }
        self.file.write_text(json.dumps(self.valid), encoding="utf-8-sig")

    def test_no_assurance_from_service(self):
        with (
            patch("socket.socket", side_effect=AssertionError("network")),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            main(["dlp", "--input", str(self.file), "--out", str(self.dir)])
        data = json.loads((self.dir / "findings.json").read_text())
        self.assertFalse(data["synthetic"])
        self.assertIn("unverified", data["summary"])
        self.assertEqual([c["status"] for c in data["checks"]][2:], ["unknown"] * 3)
        self.assertNotIn("<script", (self.dir / "report.html").read_text(encoding="utf8"))

    def test_no_private_fields_or_duplicate_json(self):
        secret = "SENSITIVE_MARKER"
        a, b = self.valid["checks"]
        for obj in [
            {"checks": [a, a]},
            {"checks": [a]},
            {"checks": [a, b], "incident": secret},
            {"checks": [a, dict(b, detail=secret)]},
            {"checks": [a, dict(b, status=secret)]},
            {"checks": [dict(a, status="unknown"), b]},
            {"checks": [dict(a, status="fail"), b]},
            {"checks": [a, dict(b, name=secret)]},
        ]:
            with self.subTest(obj=obj):
                self.file.write_text(json.dumps(obj))
                err = io.StringIO()
                with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
                    main(["dlp", "--input", str(self.file), "--out", str(self.dir)])
                self.assertNotIn(secret, err.getvalue())
                self.assertFalse((self.dir / "report.html").exists())
        for bad in [
            json.dumps(self.valid).replace('"checks":', '"checks":[],"checks":'),
            " " * 8193,
            "{}",
            "bad",
        ]:
            self.file.write_text(bad)
            with self.assertRaises(ValueError):
                dlp.local(self.file)

    def test_only_full_match_can_report_all_checks(self):
        for local in [
            ("pass", "pass"),
            ("pass", "fail"),
            ("pass", "unknown"),
            ("unknown", "unknown"),
        ]:
            for manual in product(dlp.STATES, repeat=3):
                values = local + manual
                self.assertEqual(
                    dlp.assess(values)["summary"].startswith("All five"),
                    values == ("pass",) * 5,
                )

    def test_demo_independent_of_manual_inputs(self):
        for name, values in dlp.CASES.items():
            data = dlp.assess(values, True)
            self.assertIn("Synthetic demo", dlp.render_dlp(data, name))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(["dlp", "--demo", "--action", "pass", "--out", str(self.dir)])

    def test_reported_action_does_not_prove_receipt(self):
        with contextlib.redirect_stdout(io.StringIO()):
            main(
                [
                    "dlp",
                    "--input",
                    str(self.file),
                    "--revision",
                    "pass",
                    "--action",
                    "pass",
                    "--receipt",
                    "fail",
                    "--out",
                    str(self.dir),
                ]
            )
        page = (self.dir / "report.html").read_text(encoding="utf8")
        self.assertIn("Incident in ePO needs investigation", page)
        self.assertNotIn("Synthetic demo", page)

    def test_network_path_rejected_before_access(self):
        with patch.object(Path, "lstat", side_effect=AssertionError("filesystem access")):
            with self.assertRaises(ValueError):
                dlp.check_path(Path(r"\\example.invalid\share\dlp.json"))
