import json
import subprocess
import sys
import unittest
from pathlib import Path

from monitor import detect

SAMPLE = Path("sample.jsonl").read_text().splitlines()


class MonitorTests(unittest.TestCase):
    def test_cli(self):
        run = subprocess.run([sys.executable, "monitor.py", "sample.jsonl"],
                             capture_output=True, text=True, check=True)
        self.assertEqual(run.stdout.splitlines(), Path("expected.json").read_text().splitlines())

    def test_context(self):
        release, rotation = detect(SAMPLE)[3::4]
        self.assertEqual((release["calls"], release["usd_cents"]), (12000, 120000))
        self.assertEqual(release["deployment_context"], ["app"])
        self.assertEqual(release["score"], 60)
        self.assertEqual(rotation["score"], 100)
        self.assertEqual(rotation["rotated"], ["svc-a", "svc-b"])

    def test_replay(self):
        self.assertEqual(detect(SAMPLE), detect(reversed(SAMPLE * 2)))

    def test_collision(self):
        with self.assertRaisesRegex(ValueError, "conflicting"):
            detect(SAMPLE + [SAMPLE[0].replace('"app"', '"other"')])

    def test_gap_is_not_zero(self):
        self.assertEqual(detect(SAMPLE[1:])[2]["priority"], "insufficient_history")

    def test_one_identity(self):
        self.assertEqual(detect(SAMPLE[:-1])[-1]["score"], 60)

    def test_different_projects(self):
        rows = [s.replace('"rotation"', '"other"') if 'svc-b' in s else s for s in SAMPLE]
        self.assertFalse(any(r["score"] >= 70 for r in detect(rows)))

    def test_lifetime_boundary(self):
        for minute, score in [(25, 100), (26, 60)]:
            rows = SAMPLE[:-1] + [SAMPLE[-1].replace("03:12", f"03:{minute}")]
            self.assertEqual(detect(rows)[-1]["score"], score)

    def test_bad_inputs(self):
        for bad in ["[]", "{}", "x"*4097, '{"id":"a","id":"b"}',
                    SAMPLE[0].replace("1000", "-1"), SAMPLE[0].replace("1000", "true"),
                    SAMPLE[0].replace("00:15", "29:15"), SAMPLE[0][:-1]+',"secret":"x"}']:
            with self.subTest(bad=bad[:10]), self.assertRaises(ValueError):
                detect([bad])

    def test_normal(self):
        self.assertEqual(detect(SAMPLE[:3]+[SAMPLE[0].replace("00", "03", 1)
                         .replace("00:15", "03:15")])[-1]["priority"], "normal")

    def test_no_data(self):
        with self.assertRaises(ValueError):
            detect([])
