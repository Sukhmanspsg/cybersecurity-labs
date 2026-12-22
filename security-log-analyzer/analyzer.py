"""Detect repeated authentication failures in an inclusive rolling time window."""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Mapping

COLUMNS = {"timestamp", "source_ip", "outcome"}


def analyze(
    rows: Iterable[Mapping[str, str]], threshold: int = 5, minutes: int = 5
) -> list[dict[str, object]]:
    """Return one alert per threshold crossing for each source IP."""
    if threshold < 1 or minutes < 1:
        raise ValueError("threshold and minutes must be positive")

    events: list[tuple[datetime, str]] = []
    for number, row in enumerate(rows, start=2):
        try:
            if None in row or any(not row.get(key) for key in COLUMNS):
                raise ValueError("missing or extra CSV fields")
            raw_time = row["timestamp"].strip()
            if raw_time.endswith("Z"):
                raw_time = raw_time[:-1] + "+00:00"
            timestamp = datetime.fromisoformat(raw_time)
            if timestamp.utcoffset() is None:
                raise ValueError("timestamp must include a timezone")
            timestamp = timestamp.astimezone(timezone.utc)
            source = str(ipaddress.ip_address(row["source_ip"].strip()))
            outcome = row["outcome"].strip().lower()
            if outcome not in {"success", "failure"}:
                raise ValueError("outcome must be success or failure")
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"CSV row {number}: {exc}") from exc
        if outcome == "failure":
            events.append((timestamp, source))

    duration = timedelta(minutes=minutes)
    windows: dict[str, deque[datetime]] = defaultdict(deque)
    alerts: list[dict[str, object]] = []
    for timestamp, source in sorted(events):
        window = windows[source]
        while window and timestamp - window[0] > duration:
            window.popleft()
        window.append(timestamp)
        if len(window) == threshold:
            alerts.append(
                {
                    "rule": "repeated_authentication_failure",
                    "source_ip": source,
                    "timestamp": timestamp.isoformat(),
                    "window_start": window[0].isoformat(),
                    "failed_attempts": len(window),
                    "window_minutes": minutes,
                }
            )
    return alerts


def analyze_file(path: Path, threshold: int = 5, minutes: int = 5):
    """Validate a CSV header and parse the file without modifying it."""
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle, strict=True)
        if (
            reader.fieldnames is None
            or set(reader.fieldnames) != COLUMNS
            or len(reader.fieldnames) != len(COLUMNS)
        ):
            raise ValueError("CSV header must contain timestamp, source_ip, outcome")
        return analyze(reader, threshold, minutes)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", type=Path)
    parser.add_argument("--threshold", type=int, default=5, help="failed attempts (default: 5)")
    parser.add_argument("--minutes", type=int, default=5, help="window length (default: 5)")
    args = parser.parse_args()
    try:
        alerts = analyze_file(args.csv_file, args.threshold, args.minutes)
    except (ValueError, OSError, csv.Error, OverflowError) as exc:
        parser.exit(2, f"Invalid input: {exc}\n")
    print(json.dumps(alerts, indent=2))


if __name__ == "__main__":
    main()
