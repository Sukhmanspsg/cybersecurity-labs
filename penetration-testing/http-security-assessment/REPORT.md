# Assessment Report — HTTP Security Controls

**Scope:** Two locally created HTML endpoints, HTTP response-header and synthetic session-cookie inspection only. No external systems or real accounts.

## Findings

| ID | Observation | Potential impact in an equivalent real app | Remediation and retest |
| --- | --- | --- | --- |
| WEB-01 | Strict fixture CSP and anti-framing directive absent | Fewer browser restrictions on resource loading and framing | Define a suitable CSP; both fixture checks passed after revision |
| WEB-02 | MIME-sniffing and referrer-policy requirements absent | Reduced content-type and referrer protections | Set correct MIME type, nosniff and context-appropriate referrer policy; both checks passed |
| WEB-03 | Session cookie lacked the three required attributes | Potentially weaker browser protections around session data | Apply context-appropriate HttpOnly, SameSite and Secure attributes; all three checks passed |

**Evidence:** [Machine-readable report](evidence/result.json). Original 0/7; revised 7/7. No payloads, browser exploitation, credential exposure or TLS validation were performed.

**Risk:** Configuration observations only. Production severity depends on actual functionality, browser behaviour, transport and compensating controls; no CVSS score is assigned.

**Retest conclusion:** All defined fixture requirements passed after configuration changes. Future assessment should confirm real browser behaviour and HTTPS before closing a production finding.
