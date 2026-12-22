"""Generate a disposable configuration directory and demonstrate integrity drift."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

MONITOR = Path(__file__).resolve().parents[1] / "monitor.py"


def run(*args, expected=0):
    result = subprocess.run([sys.executable, str(MONITOR), *map(str, args)],
                            capture_output=True, text=True)
    if result.returncode != expected:
        raise RuntimeError(f"unexpected exit {result.returncode}: {result.stderr}")
    return json.loads(result.stdout) if result.stdout else None


with tempfile.TemporaryDirectory() as location:
    directory = Path(location)
    root = directory / "config"
    root.mkdir()
    (root / "service.conf").write_text("debug=false\n", encoding="utf-8")
    (root / "legacy.conf").write_text("enabled=true\n", encoding="utf-8")
    key = directory / "secret.key"
    baseline = directory / "baseline.json"
    args = ("--root", root, "--key", key, "--baseline", baseline)
    run("init-key", "--key", key)
    run("baseline", *args)
    clean = run("audit", *args)
    assert clean["status"] == "clean"
    (root / "service.conf").write_text("debug=true\n", encoding="utf-8")
    (root / "legacy.conf").unlink()
    (root / "unexpected.conf").write_text("example=true\n", encoding="utf-8")
    print(json.dumps(run("audit", *args, expected=1), indent=2))
