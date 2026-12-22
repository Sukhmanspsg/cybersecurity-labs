# Penetration Testing Portfolio | Sukhmanpreet Singh

I am building a practical security assessment portfolio focused on junior penetration testing, with an emphasis on understanding how weaknesses arise, validating them safely, documenting evidence, and testing the effectiveness of remediation.

My approach is grounded in authorised testing, reproducible evidence and clear communication. I am particularly interested in application and API security, infrastructure assessment and the connection between defensive engineering and offensive security methodology.

## Demonstrated projects

| Project | Security competency | Verified evidence |
| --- | --- | --- |
| [API Object-Level Authorisation Assessment](api-authorization-assessment/) | Access control, role and tenant isolation, assessment methodology, remediation and retesting | [16 scenario results](api-authorization-assessment/evidence/assessment.json), [assessment report](api-authorization-assessment/REPORT.md), 12 automated tests |

## Skills roadmap

This roadmap distinguishes current evidence from future development; planned work is not a claim of completed experience.

| Area | What I want to demonstrate | Planned evidence |
| --- | --- | --- |
| Networking and reconnaissance | TCP/IP, subnetting, DNS, HTTP/TLS, service inventory and scoped discovery | Authorised local service inventory and exposure report |
| Linux and Windows security | Permissions, identity, configuration, processes, logs and hardening | Local configuration assessment and remediation verification |
| Web application security | Authentication, session management, access control and input validation | Isolated applications, reproducible test matrices and secure fixes |
| API security | Object/role/tenant authorisation, abuse cases, schema and rate-limit design | API authorisation assessment (completed project above); further safe test projects |
| Vulnerability assessment | Distinguish scanner leads from verified findings; understand CVE/CVSS and context | Synthetic inventory prioritisation and evidence-backed findings |
| Tooling | Familiarity with Burp Suite Community, Wireshark, Nmap and Python in explicitly authorised environments | Local-only methodology, packet analysis and test evidence |
| Reporting and retesting | Scope, risk, reproducibility, evidence, severity, recommendations, reassessment | Findings and remediation reports for each completed project |
| Professional practice | Rules of engagement, least privilege, sensitive-data handling, clear communication | Written scope and limitations for each project |

## Assessment methodology

1. Establish written scope, authorisation, exclusions, impact limits and stop conditions.
2. Understand the system's intended behaviour and define expected security requirements.
3. Gather authorised evidence using the least disruptive technique.
4. Validate findings against a known expectation. Record false positives, uncertainty and reproducible conditions.
5. Explain business impact and recommend practical remediation.
6. Retest the fix and record remaining limitations.

I use [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) as assessment methodology context and the [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) as a web security reference.

All examples are fictional and isolated. Nothing in this portfolio grants permission to assess third-party systems.
