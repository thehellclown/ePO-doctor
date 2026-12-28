import json
import unittest
from pathlib import Path

from epodoctor.engine import analyze


class Scenarios(unittest.TestCase):
    def test_training_cases(self):
        cases = [
            p.parent
            for p in (Path(__file__).resolve().parents[1] / "examples").glob("*/expected.json")
        ]
        self.assertEqual(len(cases), 10)
        for d in cases:
            with self.subTest(name=d.name):
                expected = json.loads((d / "expected.json").read_text())
                health = json.loads((d / "health.json").read_text())
                self.assertEqual(set(expected), {f["id"] for f in analyze(d)["findings"]})
                result = analyze(d, health)
                observed = {f["id"] for f in result["findings"]}
                self.assertEqual(set(expected), observed)
                if d.name == "multi":
                    root = next(r for r in result["roots"] if r["id"] == "SQL-TCP")
                    self.assertEqual(root["confidence"], "High")
                    self.assertIn("shared SQL", root["title"])
                    self.assertIn("20 seconds apart", root["reason"])
                if not expected:
                    self.assertFalse(result["roots"])
