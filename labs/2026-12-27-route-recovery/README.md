# Route recovery check · v0.1.0

I wanted to know whether the exact routes a service depends on are back after a rollback. A total alone can't answer that.

[Cloudflare's 20 February 2026 report](https://blog.cloudflare.com/cloudflare-outage-february-20-2026/) attributes about 1,100 unintended BYOIP route withdrawals to an internal change and rules out malicious activity. Reverting stopped further withdrawals. Roughly 300 prefixes needed manual restoration. The report doesn't establish an equal-count swap or the impact on any particular Australian service. My example is fictional. [RoST, NSDI 2025](https://www.usenix.org/conference/nsdi25/presentation/anahory) discusses stale routes, another reason a single view can't prove reachability.

## Offline demo

Run from this directory with standard Python 3.10–3.13. No network access, third-party dependencies or router credentials required.

```sh
python -m unittest discover -s tests -v
python routes.py < sample.json
# Expected exit 2 for review
python bench.py
```

```mermaid
flowchart LR
 A[Approved routes] --> C[Validate snapshot]
 B[One peer export] --> C
 C --> D[Compare exact sets]
 D --> E[Map missing routes to services]
 E --> F[Human review]
```

### Synthetic investigation report

| Stage | Count | Evidence | Decision |
|---|---|---|---|
| Approved | 2 | 192.0.2.0/24 and 198.51.100.0/24 | Reference |
| After change | 2 | 203.0.113.0/24 replaces 192.0.2.0/24 | HOLD |
| Corrected fixture | 2 | Original pair restored | MATCH |

[Input](sample.json) · [CLI output](report.json). Pump telemetry and operator view share the missing route. I'd hold incident closure, check change approval and compare another peer and authorised service health evidence before escalating restoration to the network owner. Re-export after remediation. No proof of downtime or attack, cause unknown, no justified ATT&CK mapping. No changes or approvals are executed. Record reviewer, evidence, rationale and any override in the incident ticket.

### Contract and failure modes

Supply a trusted same-peer baseline and synchronised observation as a single JSON object. Each dependency lists required prefixes. Use canonical IPv4 or IPv6 CIDRs and unique entries. Read at most 65,537 bytes, reject over 64 KiB, unknown dependency routes, duplicate keys and malformed records (exit 1). MATCH exits 0, any set difference exits 2. Preserve these distinctions in pipelines. Use approved exports with independent integrity and freshness checks. A forged or stale baseline can hide drift. Exact equality catches swaps but flags legitimate aggregation. No path, redundancy or packet delivery analysis. Expected linear work plus sorting for deterministic evidence.

### Evidence and change log

Initial release adds comparison, dependency review and CLI checks. Local Linux x86-64 Python 3.12.16 passed three tests covering six labelled snapshots, seven invalid inputs and three CLI exits. Positive means any exact set drift, including extra routes.

| Rule | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|
| Count differs | 3 | 0 | 1 | 2 | 3/3 | 3/4 |
| Set differs | 4 | 0 | 0 | 2 | 4/4 | 4/4 |

One local sample run took 0.052 s for 1,000 in-process comparisons and peaked at 3,640 traced bytes for one warmed comparison excluding input and interpreter. Tiny fixtures test logic only. No production performance or accuracy inference.
