# Local TCP Service Exposure Assessment

I wanted to demonstrate the difference between an approved network service inventory and observed TCP exposure. An unexpected listening service can expand a system's attack surface even when its software is not demonstrably vulnerable.

## Scope and technical approach

The application creates three disposable TCP socket endpoints on 127.0.0.1 with operating-system-assigned ports. It compares a known expected inventory with observed connection states. It performs one bounded connection attempt per owned fixture endpoint and accepts no target or port arguments.

| Service | Intended state | Original | Revised |
| --- | --- | --- | --- |
| Approved service | Open | Open | Open |
| Admin service | Closed | Open | Closed |
| Legacy service | Closed | Closed | Closed |

A successful TCP connection indicates a listening endpoint. Connection refusal is classified as closed; other errors or timeouts are inconclusive, not a clean result. The fixture's names are labels, not identified network protocols. Each fixture is created and shut down automatically.

## Reproduce

Requires Python 3.10+. No additional packages.

```bash
cd penetration-testing/local-service-exposure
python3 assessment.py
python3 -m unittest discover -s tests -v
```

## Observed results

The original fixture showed one unexpected listening endpoint; the revised fixture showed zero deviations and zero inconclusive checks. 10 automated unit and CLI tests passed locally on Python 3.12. [Recorded evidence](evidence/result.json) and the [assessment report](REPORT.md) are included.

## Operational context

For an authorised infrastructure assessment, I would compare observed services with an agreed inventory and firewall policy, validate owner and business purpose, and report unauthorised exposure as a risk requiring further investigation. NIST's [technical guide to information security testing](https://csrc.nist.gov/pubs/sp/800/115/final) provides assessment and mitigation context.

This project does not scan other systems, identify service versions, fingerprint operating systems, assess vulnerabilities, test firewall filtering, or prove real network segmentation. Loopback TCP reachability does not establish external reachability. The correct outcome for an inconclusive probe is additional authorised verification, not an assumption of safety.
