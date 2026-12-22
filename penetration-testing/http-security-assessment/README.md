# HTTP Security Configuration Assessment

I wanted to understand the evidence a penetration tester can obtain from HTTP response headers and session-cookie attributes, and how to verify a configuration fix without confusing a missing security control with a confirmed exploit.

## Scope and design

This project starts two disposable fictional web servers on 127.0.0.1, each on an operating-system-assigned port. A bounded HTTP client requests the HTML endpoint and evaluates seven explicit requirements. No external target, URL, credentials, real user data or exploit payload is accepted. Both servers shut down automatically.

- Original fixture: intentionally lacks the seven selected controls.
- Revised fixture: sends the required headers and cookie attributes.
- Assessment: compares actual HTTP response headers with a fixed policy, emits JSON evidence, and returns a nonzero exit if the revised configuration fails.

| Requirement | Security purpose |
| --- | --- |
| Strict default CSP | Restrict resource loading for this fictional static page |
| CSP frame-ancestors | Prevent this page from being framed |
| X-Content-Type-Options | Discourage MIME sniffing |
| Referrer-Policy | Limit referrer disclosure |
| HttpOnly session cookie | Restrict access through browser scripts |
| SameSite=Strict session cookie | Limit cross-site cookie transmission |
| Secure session cookie attribute | Indicate that the cookie is intended for secure transport |

These strict requirements fit this particular static fixture; real applications may legitimately need different CSP, referrer or SameSite policies. I use the [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) and [OWASP cookie-attribute testing guide](https://wstg.owasp.org/stable/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes/) as assessment references.

## Reproduce

Python 3.10+ with standard-library dependencies only.

```bash
cd penetration-testing/http-security-assessment
python3 assessment.py
python3 -m unittest discover -s tests -v
```

## Observed results

| | Original | Revised |
| --- | ---: | ---: |
| Requirements satisfied | 0/7 | 7/7 |
| Requirements not satisfied | 7/7 | 0/7 |

12 automated tests passed locally using Python 3.12, including live loopback response checks, duplicate headers and cookies, missing cookie, weak/conflicting policy, and reproducible JSON evidence. See the [recorded results](evidence/result.json) and [assessment report](REPORT.md).

## Limitations

This is a configuration assessment, not a full web application penetration test. The parser only checks the explicitly defined fixture requirements, not arbitrary CSP validity, browser enforcement, application behaviour, TLS, XSS, CSRF, or cookie replay. In particular, observing the Secure cookie attribute over loopback HTTP does not demonstrate HTTPS transport or browser enforcement. The results identify configuration gaps in the original fixture, not verified production vulnerabilities. Real tests require written scope, context-specific requirements, and manual verification.
