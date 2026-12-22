import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from analyzer import analyze, analyze_file

ROOT = Path(__file__).resolve().parents[1]


def event(minute, ip="192.0.2.10", outcome="failure"):
    return {
        "timestamp": f"2026-01-01T00:{minute:02}:00Z",
        "source_ip": ip,
        "outcome": outcome,
    }


class AnalyzerTests(unittest.TestCase):
    def test_threshold(self):
        alerts = analyze([event(i) for i in range(6)])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failed_attempts"], 5)
        self.assertEqual(alerts[0]["source_ip"], "192.0.2.10")

    def test_inclusive_window_boundary(self):
        self.assertEqual(len(analyze([event(i) for i in [0, 1, 2, 3, 5]])), 1)

    def test_outside_window(self):
        self.assertEqual(analyze([event(i) for i in [0, 1, 2, 3, 6]]), [])

    def test_success_ignored(self):
        self.assertEqual(analyze([event(i, outcome="success") for i in range(5)]), [])

    def test_separate_sources(self):
        self.assertEqual(analyze([event(i, ip=f"192.0.2.{i+1}") for i in range(5)]), [])

    def test_unsorted(self):
        self.assertEqual(analyze([event(i) for i in reversed(range(5))]),
                         analyze([event(i) for i in range(5)]))

    def test_invalid_ip(self):
        with self.assertRaisesRegex(ValueError, "CSV row 2"):
            analyze([event(0, ip="invalid")])

    def test_invalid_parameters(self):
        for options in ({"threshold": 0}, {"minutes": -1}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                analyze([], **options)

    def test_realert_after_window_expires(self):
        self.assertEqual(len(analyze([event(i) for i in [0,1,2,3,4,10,11,12,13,14]])), 2)

    def test_timezone_normalization(self):
        rows = [event(0), dict(event(1), timestamp="2026-01-01T11:01:00+11:00")]
        alert = analyze(rows, threshold=2)[0]
        self.assertEqual(alert["timestamp"], "2026-01-01T00:01:00+00:00")

    def test_ipv6_normalization(self):
        rows = [event(0, "2001:db8::1"), event(1, "2001:0db8:0:0:0:0:0:1")]
        self.assertEqual(analyze(rows, threshold=2)[0]["source_ip"], "2001:db8::1")

    def test_timezone_required(self):
        with self.assertRaisesRegex(ValueError, "timezone"):
            analyze([dict(event(0), timestamp="2026-01-01T00:00:00")])

    def test_invalid_outcome(self):
        with self.assertRaisesRegex(ValueError, "outcome"):
            analyze([event(0, outcome="unknown")])

    def test_missing_column_value(self):
        with self.assertRaisesRegex(ValueError, "missing"):
            analyze([{"timestamp": event(0)["timestamp"], "outcome": "failure"}])

    def test_invalid_header(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.csv"
            path.write_text("wrong,header\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "CSV header"):
                analyze_file(path)

    def test_empty_valid_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.csv"
            path.write_text("timestamp,source_ip,outcome\n", encoding="utf-8")
            self.assertEqual(analyze_file(path), [])

    def test_cli_sample(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "analyzer.py"), str(ROOT / "data/sample.csv")],
            capture_output=True, text=True, check=True,
        )
        expected = json.loads((ROOT / "data/expected-alerts.json").read_text())
        self.assertEqual(json.loads(result.stdout), expected)

    def test_cli_bad_parameter_exit(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "analyzer.py"), str(ROOT / "data/sample.csv"), "--threshold", "0"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("Invalid input", result.stderr)


if __name__ == "__main__":
    unittest.main()
