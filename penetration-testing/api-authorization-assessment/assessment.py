"""Run a fixed, offline authorization assessment and compare policy behavior."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from policy import assess_request

CASES = (
    ("owner-read", "alice", "doc-a", "read", 200),
    ("owner-update", "alice", "doc-a", "update", 200),
    ("viewer-own-read", "bob", "doc-b", "read", 200),
    ("viewer-own-update", "bob", "doc-b", "update", 403),
    ("peer-read", "alice", "doc-b", "read", 404),
    ("peer-update", "alice", "doc-b", "update", 404),
    ("cross-tenant-read", "alice", "doc-c", "read", 404),
    ("cross-tenant-update", "chris", "doc-a", "update", 404),
    ("admin-same-tenant-read", "north-admin", "doc-b", "read", 200),
    ("admin-same-tenant-update", "north-admin", "doc-b", "update", 200),
    ("admin-cross-tenant-read", "north-admin", "doc-c", "read", 404),
    ("admin-cross-tenant-update", "north-admin", "doc-c", "update", 404),
    ("unknown-object", "alice", "doc-missing", "read", 404),
    ("unknown-identity", "unknown", "doc-a", "read", 401),
    ("invalid-action", "alice", "doc-a", "delete", 400),
    ("anonymous", None, "doc-a", "read", 401),
)


def run_assessment() -> dict:
    rows = []
    for name, actor, resource, action, expected in CASES:
        original = assess_request(actor, resource, action, repaired=False)
        revised = assess_request(actor, resource, action, repaired=True)
        rows.append({
            "case": name, "actor": actor, "object": resource, "operation": action,
            "expected": expected, "original": original, "revised": revised,
            "original_pass": original == expected, "revised_pass": revised == expected,
        })
    return {
        "scope": "synthetic-in-process-only",
        "total_cases": len(rows),
        "original_passed": sum(row["original_pass"] for row in rows),
        "original_failed": sum(not row["original_pass"] for row in rows),
        "revised_passed": sum(row["revised_pass"] for row in rows),
        "revised_failed": sum(not row["revised_pass"] for row in rows),
        "cases": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Optional new JSON evidence file")
    args = parser.parse_args()
    report = run_assessment()
    output = json.dumps(report, indent=2) + "\n"
    if args.output is not None:
        try:
            with args.output.open("x", encoding="utf-8") as handle:
                handle.write(output)
        except OSError as exc:
            parser.exit(2, f"Cannot create report: {exc}\n")
    print(output, end="")
    return 1 if report["revised_failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
