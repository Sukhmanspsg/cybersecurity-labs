# Cybersecurity Tools & Projects

A collection of practical Python security tools and cybersecurity projects designed to solve real-world problems in security monitoring, incident response, digital forensics and infrastructure automation.

Each project explains what it does, where it is useful, how to run it, and what its limitations are. Source code, sample data, expected results and automated tests make each tool reproducible.

## Projects

| Project | What it does | Real-world application |
| --- | --- | --- |
| [Security Log Analyzer](security-log-analyzer/) | Detects bursts of failed authentication attempts and produces structured alerts. | Helps security teams prioritize suspicious login activity, investigate possible brute-force attempts and reduce manual log review. |

## Working with the tools

Run the Security Log Analyzer from the repository root:

```bash
python security-log-analyzer/analyzer.py security-log-analyzer/data/sample.csv
```

The project-specific README includes usage instructions, example output, technical design and testing details.

## Engineering practices

- Local, reproducible execution with synthetic sample data.
- Automated tests and documented input requirements.
- Responsible handling of authorized security data.
- Clear limitations and recommendations for operational deployment.

Projects are developed with AI assistance. The examples use synthetic data; they do not claim live incident investigations or production deployments.
