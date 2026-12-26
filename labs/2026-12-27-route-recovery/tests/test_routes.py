import json
import subprocess
import sys
import unittest
from pathlib import Path
from routes import compare

sample = Path("sample.json").read_bytes()

class Routes(unittest.TestCase):
    def test_cases(self):
        doc = json.loads(sample)
        a,b = doc["expected"]
        c = doc["observed"][0]
        for observed, missing, extra, equal in [
            ([a,b],[],[],True),([b,a],[],[],True),
            ([b],[a],[],False),([],sorted([a,b]),[],False),
            ([b,c],[a],[c],True),([a,b,c],[],[c],False)]:
            r = compare(json.dumps(dict(doc, observed=observed)))
            self.assertEqual((r["missing"],r["extra"],r["count_equal"]),(missing,extra,equal))
            self.assertEqual(len(r["review"]),2 if a in missing else 0)
            self.assertEqual(r["decision"],"HOLD" if missing or extra else "MATCH")

    def test_bad(self):
        for bad in [b"{" , b"x"*65537, b'{"a":1,"a":2}', b'[]',
                    sample.replace(b"203.0.113.0",b"203.0.113.1"),
                    sample.replace(b"203.0.113.0",b"198.51.100.0"),
                    sample.replace(b"192.0.2.0",b"203.0.113.0",1)]:
            with self.assertRaises(ValueError):
                compare(bad)

    def test_cli(self):
        for raw, code in [(sample,2),(b"null",1),(sample.replace(b"203.0.113",b"192.0.2"),0)]:
            run = subprocess.run([sys.executable,"routes.py"],input=raw,capture_output=True)
            self.assertEqual(run.returncode,code)
