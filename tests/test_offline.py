import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from epodoctor.__main__ import main, snapshot
from epodoctor.selftest import run


class OfflineTests(unittest.TestCase):
    def test_checks_cannot_silently_overwrite_another_result(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "snapshot.json"
            for obj in [
                {
                    "checks": [
                        {"name": "disk", "status": "fail"},
                        {"name": "DISK", "status": "pass"},
                    ]
                },
                {"checks": [], "inventory": []},
                {"checks": [{"name": " ", "status": "pass"}]},
            ]:
                f.write_text(json.dumps(obj))
                with self.assertRaises(ValueError):
                    snapshot(f)

    def test_examples_without_network(self):
        with (
            patch("socket.socket", side_effect=AssertionError("Network access")),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            main(["selftest"])
            self.assertIn("10/10", output.getvalue())

    def test_missing_examples_fail(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run(Path(d)), 10)
