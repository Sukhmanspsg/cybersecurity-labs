import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from assessment import CASES, run_assessment
from policy import assess_request

ROOT = Path(__file__).resolve().parents[1]


class AuthorizationTests(unittest.TestCase):
    def test_each_revised_case_matches_policy(self):
        for case, actor, resource, action, expected in CASES:
            with self.subTest(case=case):
                self.assertEqual(assess_request(actor, resource, action, repaired=True), expected)

    def test_original_has_evidenced_access_failures(self):
        report = run_assessment()
        self.assertEqual(report["total_cases"], 16)
        self.assertEqual(report["original_failed"], 7)
        self.assertEqual(report["revised_failed"], 0)

    def test_same_tenant_is_not_ownership(self):
        self.assertEqual(assess_request("alice", "doc-b", "read", repaired=True), 404)

    def test_tenant_admin_cannot_cross_boundary(self):
        self.assertEqual(assess_request("north-admin", "doc-c", "read", repaired=True), 404)

    def test_tenant_admin_can_update_own_tenant(self):
        self.assertEqual(assess_request("north-admin", "doc-b", "update", repaired=True), 200)

    def test_viewer_cannot_update_own_record(self):
        self.assertEqual(assess_request("bob", "doc-b", "update", repaired=True), 403)

    def test_missing_and_unauthorized_are_indistinguishable(self):
        self.assertEqual(assess_request("alice", "missing", "read", repaired=True),
                         assess_request("alice", "doc-c", "read", repaired=True))

    def test_invalid_types_are_denied(self):
        for args in (([], "doc-a", "read"), ("alice", {}, "read"), ("alice", "doc-a", [])):
            with self.subTest(args=args):
                self.assertNotEqual(assess_request(*args, repaired=True), 200)

    def test_report_is_reproducible(self):
        expected = json.loads((ROOT / "evidence/assessment.json").read_text())
        self.assertEqual(run_assessment(), expected)

    def test_cli_report_matches_expected(self):
        result = subprocess.run([sys.executable, str(ROOT / "assessment.py")],
                                capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout), run_assessment())

    def test_output_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "evidence.json"
            dest.write_text("preserve")
            result = subprocess.run([sys.executable, str(ROOT / "assessment.py"),
                                     "--output", str(dest)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(dest.read_text(), "preserve")

    def test_create_report(self):
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "evidence.json"
            result = subprocess.run([sys.executable, str(ROOT / "assessment.py"),
                                     "--output", str(dest)], capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(dest.read_text()), json.loads(result.stdout))


if __name__ == "__main__":
    unittest.main()
