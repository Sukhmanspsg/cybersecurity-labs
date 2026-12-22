# Assessment Report — Object-Level Authorisation

## Executive summary

My assessment compares two implementations of a fictional document-access policy against 16 predefined requirements. The original policy failed seven requirements. The revised policy passed all 16. No real system or data was tested.

## Scope and rules of engagement

- Target: in-process fictional policy in this project only.
- Identities: four predefined fictional identities and one unauthenticated or unknown identity case.
- Data: three synthetic document references across two tenants.
- Operations: read/update and a negative unsupported-operation case.
- Exclusions: network testing, production systems, real credentials, real data, and destructive actions.

## Finding PT-001 — Missing object and role authorisation

**Severity:** Potentially high in a production application containing sensitive records; no CVSS score is assigned to this synthetic model.

**Observed evidence:** The original policy returned an allowed status for seven cases whose requirements specified denied access. See the [recorded assessment](evidence/assessment.json).

| Evidence case | Expected | Original | Revised |
| --- | ---: | ---: | ---: |
| Same-tenant peer read | 404 | 200 | 404 |
| Same-tenant peer update | 404 | 200 | 404 |
| Cross-tenant read | 404 | 200 | 404 |
| Cross-tenant update | 404 | 200 | 404 |
| Viewer own update | 403 | 200 | 403 |
| Tenant-admin cross-tenant read | 404 | 200 | 404 |
| Tenant-admin cross-tenant update | 404 | 200 | 404 |

**Root cause:** The original synthetic implementation validates identity, operation and object existence but does not enforce object ownership, tenant isolation or write permissions.

**Potential business impact:** If the same design flaw existed in a real service, unauthorised disclosure or data manipulation could result. Actual impact would depend on exposed data, user permissions, isolation boundaries and the operation's behaviour.

**Remediation:** Add server-side object-level and action-level authorisation, default-deny policies, tenant restrictions and regression tests. Verify every API operation rather than relying on the client to enforce access.

**Retest:** 16/16 selected expected decisions matched the revised policy. 12 automated tests passed locally. The finding is resolved within the fictional policy and test scope only; no production assertion is made.

**Reference:** [OWASP API1:2023](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/), [OWASP WSTG-ATHZ-04](https://wstg.owasp.org/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References/).
