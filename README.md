# Cybersecurity Tools & Projects

I use this portfolio to explore practical cybersecurity engineering, penetration-testing methodology, security monitoring, incident response, digital forensics and infrastructure automation.

Each project explains what it does, where it is useful, how to run it, and what its limitations are. Source code, sample data, expected results and automated tests make each tool reproducible.

## Penetration testing

From March to June 2026, I worked on practical cybersecurity implementations and automated testing as part of my studies, covering ethical assessment, network service discovery, vulnerability analysis, web security and access-control concepts. I revisited and extended this earlier work for the **22 December 2026** GitHub publication, with updated, independently reproducible implementations and automated tests.

[Explore my Penetration Testing Portfolio](penetration-testing/) — my assessment methodology, junior-tester skills roadmap, verified evidence and remediation reports.

## Browse by focus

- SOC/IR and forensics — [Route recovery check](labs/2026-12-27-route-recovery/), [log analysis](security-log-analyzer/), [file integrity](file-integrity-monitor/)
- Cloud and AI security — [LLM usage monitoring](labs/2026-12-22-llmjacking-monitor/)
- Authorised defensive assessments and DevSecOps — [HTTP controls](penetration-testing/http-security-assessment/) and [API access checks](penetration-testing/api-authorization-assessment/)
- GRC — [Change review evidence](labs/2026-12-27-route-recovery/#synthetic-investigation-report)

## Projects

| Project | What it does | Real-world application |
| --- | --- | --- |
| [Security Log Analyzer](security-log-analyzer/) | Detects bursts of failed authentication attempts and produces structured alerts. | Helps security teams prioritize suspicious login activity, investigate possible brute-force attempts and reduce manual log review. |
| [File Integrity Monitor](file-integrity-monitor/) | Authenticates a baseline and detects added, missing, modified and permission-changed files. | Supports configuration assurance, post-change verification, SOC triage and offline critical infrastructure configuration checks. |
| [LLMjacking Triage Monitor](labs/2026-12-22-llmjacking-monitor/) | Correlates AI usage, spend and identity churn. | Prioritises cloud incident investigations using synthetic audit events. |
| [API Object-Level Authorisation Assessment](penetration-testing/api-authorization-assessment/) | Compares expected and observed permissions across 16 fictional cases, then retests remediated policy. | Demonstrates access-control assessment, evidence-based reporting and remediation verification. |
| [HTTP Security Configuration Assessment](penetration-testing/http-security-assessment/) | Inspects real loopback HTTP responses against seven security requirements. | Web security configuration assessment and evidence-based retesting. |
| [Local TCP Service Exposure Assessment](penetration-testing/local-service-exposure/) | Compares three owned local TCP endpoints with an approved service inventory. | Network exposure assessment and remediation verification. |

## Working with the tools

Run the Security Log Analyzer from the repository root:

```bash
python security-log-analyzer/analyzer.py security-log-analyzer/data/sample.csv
```

Run the File Integrity Monitor using a disposable synthetic directory:

```bash
python file-integrity-monitor/examples/demo.py
```

The project-specific READMEs include usage instructions, example output, technical design and testing details.

## Engineering practices

- Local, reproducible execution with synthetic sample data.
- Automated tests and documented input requirements.
- Responsible handling of authorized security data.
- Clear limitations and recommendations for operational deployment.

The examples use synthetic data; they do not claim live incident investigations or production deployments.
