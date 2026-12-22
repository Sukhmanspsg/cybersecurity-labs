"""Offline triage of normalised, closed hourly AI usage windows."""
import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from statistics import median_low

LIMIT = 50000
FIELDS = {
    "usage": {"calls", "usd_cents"},
    "create": set(), "delete": set(), "deploy": set()
}


def unique(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate field")
    return record


def parse(line):
    row = json.loads(line, object_pairs_hook=unique)
    base = {"id", "project", "principal", "time", "kind"}
    kind = row["kind"]
    if set(row) != base | FIELDS[kind]:
        raise ValueError
    for key in ("id", "project", "principal"):
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", row[key]):
            raise ValueError
    for key in FIELDS[kind]:
        if type(row[key]) is not int or not 0 <= row[key] <= 10**12:
            raise ValueError
    row["time"] = datetime.strptime(row["time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return row


def detect(lines):
    seen = {}
    groups = defaultdict(list)
    for i, line in enumerate(lines, 1):
        if i > LIMIT or len(line) > 4096:
            raise ValueError("input limit exceeded")
        try:
            row = parse(line)
        except (ValueError, TypeError, KeyError, RecursionError) as exc:
            raise ValueError(f"invalid event on line {i}") from exc
        if row["id"] in seen:
            if seen[row["id"]] != row:
                raise ValueError(f"conflicting event on line {i}")
            continue
        seen[row["id"]] = row
        hour = int(row["time"].timestamp()) // 3600
        groups[row["project"], hour].append(row)
    if not seen:
        raise ValueError("empty input")
    history = {}
    results = []
    for (project, hour), rows in sorted(groups.items()):
        usage = [r for r in rows if r["kind"] == "usage"]
        if not usage:
            continue
        calls = sum(r["calls"] for r in usage)
        cost = sum(r["usd_cents"] for r in usage)
        prior = [history.get((project, h)) for h in range(hour-3, hour)]
        history[project, hour] = calls, cost
        signals = {}
        baseline = None
        if None not in prior:
            baseline = [median_low(series) for series in zip(*prior)]
            if calls >= max(1000, 5 * baseline[0]):
                signals["call_spike"] = 30
            if cost >= max(5000, 5 * baseline[1]):
                signals["cost_spike"] = 30
        activity = defaultdict(list)
        for r in sorted(rows, key=lambda item: item["time"]):
            activity[r["principal"]].append(r)
        rotated = []
        deployed = []
        for name, events in activity.items():
            created = used = None
            release = None
            for event in events:
                time = event["time"]
                if event["kind"] == "deploy":
                    release = time
                elif event["kind"] == "create":
                    created, used = time, None
                elif event["kind"] == "usage" and event["calls"]:
                    if release and release <= time:
                        deployed.append(name)
                    if created and created < time:
                        used = time
                elif event["kind"] == "delete":
                    if used and used < time and (time-created).total_seconds() <= 900:
                        rotated.append(name)
                    created = used = None
        if len(set(rotated)) >= 2:
            signals["identity_churn"] = 40
        score = sum(signals.values())
        results.append(dict(project=project, utc_hour=rows[0]["time"].strftime("%Y-%m-%dT%HZ"),
                            baseline_calls_cents=baseline, calls=calls, usd_cents=cost,
                            signals=signals, score=score, rotated=sorted(set(rotated)),
                            deployment_context=sorted(set(deployed)),
                            priority="high" if score >= 70 else "review" if score else
                            "insufficient_history" if baseline is None else "normal",
                            evidence=sorted(r["id"] for r in rows) if score else []))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events")
    args = parser.parse_args()
    try:
        with open(args.events, encoding="utf-8") as stream:
            report = detect(stream)
    except (OSError, ValueError) as exc:
        print(str(exc) if type(exc) is ValueError else "cannot read input", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
