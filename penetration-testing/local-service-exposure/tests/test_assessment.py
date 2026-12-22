import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from assessment import fixture, observe, evaluate, run, POLICY

ROOT = Path(__file__).resolve().parents[1]


class ExposureAssessmentTests(unittest.TestCase):
    def test_local_listening_and_closed_ports(self):
        with fixture(False) as ports:
            self.assertEqual(observe(ports["approved-service"]), "open")
            self.assertEqual(observe(ports["admin-service"]), "open")
            self.assertEqual(observe(ports["legacy-service"]), "closed")

    def test_remediation(self):
        with fixture(True) as ports:
            self.assertEqual(observe(ports["approved-service"]), "open")
            self.assertEqual(observe(ports["admin-service"]), "closed")

    def test_original_finding(self):
        r = run()
        self.assertEqual(r["original"]["findings"], 1)
        self.assertEqual(r["revised"]["findings"], 0)
        self.assertEqual(r["revised"]["inconclusive"], 0)

    def test_unknown_is_not_clean(self):
        result = evaluate({**POLICY, "admin-service": "unknown"})
        self.assertEqual(result["inconclusive"], 1)
        self.assertEqual(result["services"][1]["outcome"], "inconclusive")

    def test_missing_expected_service(self):
        result = evaluate({**POLICY, "approved-service": "closed"})
        self.assertEqual(result["findings"], 1)

    def test_incomplete_inventory_rejected(self):
        with self.assertRaises(ValueError):
            evaluate({"approved-service": "open"})

    def test_invalid_state_rejected(self):
        with self.assertRaises(ValueError):
            evaluate({**POLICY, "admin-service": "filtered"})

    def test_network_error_inconclusive(self):
        with patch("assessment.socket.socket", side_effect=OSError("fixture error")):
            self.assertEqual(observe(1), "unknown")

    def test_report_matches_expected(self):
        self.assertEqual(run(), json.loads((ROOT / "evidence/result.json").read_text()))

    def test_cli(self):
        p = subprocess.run([sys.executable, str(ROOT / "assessment.py")], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(p.stdout), run())
