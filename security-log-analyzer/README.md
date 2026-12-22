# Security Log Analyzer

A lightweight, dependency-free Python application that analyzes authentication logs and generates structured security alerts when it detects repeated failed login attempts from the same source IP address.

## What it does

- Processes authentication records from a CSV file.
- Validates and normalizes IPv4/IPv6 addresses and time-zone-aware timestamps.
- Correlates failed login events by source IP in a configurable rolling time window.
- Emits JSON alerts identifying the source IP, number of failures and time of detection.
- Runs locally without internet access or third-party dependencies.

## Real-world applications

| Scenario | How the tool helps |
| --- | --- |
| SOC monitoring | Prioritizes authentication events that merit analyst review instead of requiring manual inspection of every log entry. |
| Network and systems administration | Helps identify unusual login failures in exported SSH, VPN or server authentication records after converting them to the supported CSV format. |
| Incident response | Provides a structured starting point for investigating suspected credential attacks and correlating alerts with other evidence. |
| Security automation | Produces machine-readable JSON that could be integrated into reporting workflows or imported into a monitoring platform. |

For example, an IT team reviewing an authorized VPN authentication export could use the analyzer to identify sources associated with repeated failures, then verify whether the pattern reflects a compromised account, a misconfigured service, or legitimate activity. It provides a triage signal, not proof of an attack.

## Quick start

Python 3.10 or newer is recommended. No package installation is needed.

From the repository root:

```bash
cd security-log-analyzer
python analyzer.py data/sample.csv --threshold 5 --minutes 5
python -m unittest discover -s tests -v
```

Both options must be positive integers. Change them to configure the number of failed attempts and the rolling analysis window.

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

This alert indicates five failed login attempts from the source IP during the configured window. The sample uses synthetic records and documentation-only addresses.

## How it works

```mermaid
flowchart LR
    A[CSV authentication records] --> B[Validate and normalize]
    B --> C[Keep failed events and sort]
    C --> D[Rolling window per source IP]
    D --> E{Threshold reached?}
    E -->|Yes| F[JSON alert]
    E -->|No| G[Continue]
```

Input is an exact three-column CSV: `timestamp` (ISO 8601 with a time zone), `source_ip` (IPv4 or IPv6), and `outcome` (success or failure). Rows are validated before detection begins. Timestamps are normalized to UTC.

The window is inclusive. An alert is emitted when the rolling count equals the threshold after a failed event is added. When old entries expire and the count reaches the threshold again, a new alert can be emitted.

Sorting costs O(n log n); rolling queue maintenance is O(n) after sorting. Memory use is O(n). The analyzer is offline and read-only, writes JSON to stdout, and exits with code 2 on invalid input.

## Interpreting alerts

Investigate the associated account, successful logins, MFA events, shared addressing and approved maintenance activity before escalating. Repeated failures can indicate brute-force activity but can also have benign causes. Do not automatically block an IP or take incident response action based on this output alone.

## Testing and reliability

All 18 unit and CLI tests passed locally on Python 3.12. The GitHub Actions workflow also passed on Python 3.10, 3.11, 3.12 and 3.13. Tests cover rolling-window boundaries, unsorted input, malformed records, IPv6 normalization, time-zone handling, repeat alerts and expected CLI output.

## Limitations and future extensions

- Processes files offline, not live event streams; no persistent correlation state or event deduplication.
- IP-only correlation cannot reliably detect distributed password spraying or distinguish users sharing an address.
- Account-level correlation, source-specific adapters, alert suppression and SIEM integration are potential future extensions.
- Real environments require authorization, secure log handling, appropriate thresholds and operational validation before relying on alerts.

This is an AI-assisted, tested security utility with synthetic demonstration data, not a production-validated monitoring service.
