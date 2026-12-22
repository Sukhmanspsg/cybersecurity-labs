import json
import subprocess
import sys
import unittest
from pathlib import Path
from assessment import assess, run, fixture, get_response, HARDENED_HEADERS

ROOT = Path(__file__).resolve().parents[1]


class AssessmentTests(unittest.TestCase):
    def test_loopback_original(self):
        with fixture(False) as port:
            self.assertEqual(assess(get_response(port))["passed"], 0)

    def test_loopback_revised(self):
        with fixture(True) as port:
            self.assertEqual(assess(get_response(port))["passed"], 7)

    def test_missing_cookie_not_pass(self):
        result = assess([(k, v) for k, v in HARDENED_HEADERS.items() if k != "Set-Cookie"])
        self.assertFalse(result["checks"]["session-secure-attribute"])
        self.assertFalse(result["checks"]["session-httponly"])

    def test_duplicate_cookie_not_pass(self):
        result = assess([*HARDENED_HEADERS.items(), ("Set-Cookie", "session=x; Path=/")])
        self.assertFalse(result["checks"]["session-httponly"])

    def test_unrelated_cookie_not_pass(self):
        result = assess([("Set-Cookie", "other=x; Secure; HttpOnly; SameSite=Strict")])
        self.assertFalse(result["checks"]["session-samesite"])

    def test_case_insensitive_names(self):
        self.assertEqual(assess([(k.lower(), v) for k, v in HARDENED_HEADERS.items()])["passed"], 7)

    def test_duplicate_headers_not_pass(self):
        self.assertFalse(assess([*HARDENED_HEADERS.items(), ("X-Content-Type-Options", "invalid")])["checks"]["nosniff"])

    def test_weak_csp_not_pass(self):
        self.assertFalse(assess([("Content-Security-Policy", "default-src *")])["checks"]["strict-csp"])

    def test_conflicting_csp_not_pass(self):
        self.assertFalse(assess([("Content-Security-Policy", "default-src *; default-src 'none'")])["checks"]["strict-csp"])

    def test_fixture_not_external_target(self):
        import assessment
        self.assertEqual(assessment.HOST, "127.0.0.1")

    def test_report_matches_evidence(self):
        expected = json.loads((ROOT / "evidence/result.json").read_text())
        self.assertEqual(run(), expected)

    def test_cli(self):
        p = subprocess.run([sys.executable, str(ROOT / "assessment.py")], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(p.stdout), run())
