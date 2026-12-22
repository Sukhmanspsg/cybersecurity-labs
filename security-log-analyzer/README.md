# 01 — Security Log Analyzer

A dependency-free Python training lab demonstrating the detection of repeated failed authentication attempts from a single source IP. It models a simple SOC detection workflow without connecting to real systems.

## What you will learn

- Parse and validate structured authentication logs.
- Detect bursts of failures with a configurable rolling window.
- Normalize timestamps and IP addresses for reliable correlation.
- Generate machine-readable alerts and investigate possible false positives.

## Run the lab

Python 3.10 or newer is recommended. No package installation is needed.

From the repository root:

```bash
cd security-log-analyzer
python analyzer.py data/sample.csv --threshold 5 --minutes 5
python -m unittest discover -s tests -v
```

Run with different thresholds by changing the two options; both must be positive integers.

### Verified sample output

```json
[
  {
    "rule": "repeated_authentication_failure",
    "source_ip": "192.0.2.10",
    "timestamp": "2026-01-01T00:04:00+00:00",
    "window_start": "2026-01-01T00:00:00+00:00",
    "failed_attempts": 5,
    "window_minutes": 5
  }
]
```

The included sample yields this one alert. The sixth consecutive failure does not add another alert because the rolling count remains above the threshold at that point. The bundled example uses fictional, documentation-only IPv4 and IPv6 addresses.

## Detection design

```mermaid
flowchart LR
    A[CSV logs] --> B[Validate and normalize]
    B --> C[Keep failed events and sort]
    C --> D[Rolling time window per source IP]
    D --> E{Threshold reached?}
    E -->|Yes| F[JSON alert]
    E -->|No| G[Continue]
```

Input is an exact three-column CSV: `timestamp` (ISO 8601 with a time zone), `source_ip` (IPv4 or IPv6), and `outcome` (success or failure). Rows are validated before detection begins. Timestamps are normalized to UTC.

The window is inclusive: failures exactly five minutes apart count inside the same default window. An alert is emitted when the rolling count equals the threshold after a new failure is added. If older entries expire and the count reaches the threshold again, a new alert can be emitted.

Sorting costs O(n log n); rolling queue maintenance is O(n) after sorting. Memory use is O(n). The analyzer is offline, read-only, and uses JSON on stdout; invalid input exits with code 2.

## Analyst exercise

1. Re-run the sample using a larger threshold and observe the output.
2. Compare alerts with events from unrelated source IPs and successful logins.
3. Consider contextual evidence needed before escalating: account identity, MFA records, successful login history, shared IPs, and approved activity.
4. Describe a likely false-positive scenario and a change to reduce it.

Repeated failures suggest a potential brute-force pattern, not proof of compromise. Never block an IP or take incident response action based solely on this lab output.

## Validation

18 local tests passed using Python 3.12. They cover the detection threshold, time boundary, IP separation and normalization, UTC conversion, out-of-order records, malformed data, repeat alerts, and the command-line interface. The expected JSON is generated from the sample and checked by an integration test. A GitHub Actions workflow is included for repeatable testing across Python 3.10–3.13.

## Limitations

- Offline educational prototype, not a production SIEM or an intrusion prevention system.
- Loads the dataset into memory and does not deduplicate events.
- IP-only correlation cannot reliably detect distributed password spraying or distinguish users behind a shared address.
- No account-level correlation, streaming ingest, persistent state, escalation policy, or cooldown beyond threshold-crossing behavior.
- Real-world authentication log formats require adapters and authorized handling.

This lab uses synthetic data and AI-assisted code and documentation. It demonstrates a reproducible educational workflow, not personally conducted incident response or real-world detection effectiveness.
