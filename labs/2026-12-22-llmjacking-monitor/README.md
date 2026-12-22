# LLMjacking triage | AI usage, cost and service account activity

Which project should an analyst investigate first when both show the same billing spike? This offline Python monitor joins usage and cost observations with identity lifecycle and deployment events. It makes no network requests and never changes permissions.

## Incident evidence

[Google Threat Intelligence Group, 2 November 2026](https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models) described one actor using stolen keys for over 500,000 model calls in under eight hours. A separate observation involved short-lived service accounts and billing checks. The report does not establish that every surge involves key theft. This exercise combines signals in a fictional environment, without victim data or claims about attribution.

[MITRE ATT&CK T1496, Resource Hijacking](https://attack.mitre.org/techniques/T1496/) describes the abuse objective. A score alone does not establish that technique occurred.

## Reproduce locally

From this folder, Python 3.10+ with no dependencies:

~~~sh
python monitor.py sample.jsonl
python -m unittest discover -s tests -v
~~~

[Input](sample.jsonl) · [Complete JSON report](expected.json) · [Tests](tests/test_monitor.py)

Both projects normally record 100 calls and US$10 per hour. During the 03:00 UTC hour both reach 12,000 calls and US$1,200.

| Project | Additional evidence | Score | Queue |
| --- | --- | ---: | --- |
| release | Deployment before app usage | 60 | Review |
| rotation | Two service identities each created, used and deleted in two minutes | 100 | High |

The release still needs validation. Compare the deployment identity, approved change window and expected volume with the release owner. For rotation, pivot from the evidence IDs to the creation actor and authorisation records. Check whether a scheduled batch job explains both lifetimes. Preserve audit records and confirm service dependencies before considering containment.

## Input contract

Supply a trusted, sanitised UTF-8 JSON Lines export of closed hours. Use unique event IDs across the file. All records require id, project, principal, time (UTC YYYY-MM-DDTHH:MM:SSZ) and kind. Use pseudonymous stable identity IDs, never keys or prompt contents. IDs accept 1–80 ASCII letters, digits, dots, underscores or hyphens.

- usage adds calls and usd_cents, non-negative integers up to 10^12. Use non-overlapping deltas attributed to the principal at usage time. Join billing upstream and reconcile late charges before analysing.
- create and delete identify the affected service principal. deploy represents an independently sourced release for that principal.
- Provide explicit zero-usage observations for confirmed idle hours. Missing hours are unknown. Identical event replays count once. Conflicting IDs and malformed input abort with exit 2. Exit 0 means processing succeeded, including reports with alerts.

## Reasoning and limitations

For each project, compare each UTC hour with the median of the preceding three consecutive observed hours. Calls and cost each add 30 points at five times baseline or higher, with floors of 1,000 calls and 5,000 cents respectively. Two distinct principals with strictly ordered creation, positive usage and deletion within 15 minutes in that hour add 40. A matching deployment supplies context only. At 70 or above prioritise investigation, below that review positive scores. Missing history disables volume rules but leaves churn visible. Scores are heuristics, not probabilities.

This bounded batch implementation sorts events in O(n log n) time and holds O(n) records in memory. Limit inputs to 50,000 lines of up to 4,096 characters each. Enforce file size upstream. Audit-only hours produce no report. A lifecycle spanning an hour boundary can be missed. Shared keys, incomplete telemetry, delayed billing and rapid legitimate CI jobs can distort results. A production integration needs rolling windows, completeness checks, workload-specific thresholds, access-controlled evidence and longer seasonal baselines. Do not use this lab to automatically revoke credentials.

## Practice exercise

Remove the last deletion from a copy of the input and rerun. The rotation score should fall to 60 despite identical spend. Check which evidence disappeared before deciding if the activity actually became safer.
