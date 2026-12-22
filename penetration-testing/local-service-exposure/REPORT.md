# Assessment Report — Unapproved TCP Service Exposure

**Scope:** Three self-created loopback socket endpoints; no third-party network or external address permitted.

## Finding NET-01 — Unexpected listening administrative endpoint

- **Expected:** The fixture's administrative service does not listen.
- **Observed:** A TCP connection to the original fixture's administrative endpoint succeeded.
- **Potential business impact:** An equivalent unauthorised service on a real system can increase attack surface and may breach approved configuration.
- **Risk confidence:** High confidence in the synthetic observation; no claim of a vulnerable service or remote exploitability.
- **Remediation:** Remove or restrict the unintended listener in accordance with the approved service policy. The controlled revised fixture removes the listener.
- **Retest:** The approved endpoint remained open, the admin and legacy endpoints were closed, and no observations were inconclusive.

See [recorded evidence](evidence/result.json). For operational testing, assess network vantage points, traffic filtering, asset ownership and service configuration under written authorisation.
