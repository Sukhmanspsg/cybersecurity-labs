# API Object-Level Authorisation Assessment

I wanted to understand how an API can authenticate a legitimate user and still incorrectly expose resources that belong to someone else. This project compares an intentionally incomplete authorisation policy with a revised policy that enforces ownership, roles and tenant boundaries.

The assessment is completely offline: it calls an in-process fictional policy with predefined synthetic identities and documents. It does not contact, scan or attempt to access any real API.

## Why this matters

In multi-tenant applications, an authenticated user should not be able to view or change another user's resources simply because the resource exists. OWASP describes this class of weakness as [API1:2023 Broken Object Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/). The [OWASP WSTG-ATHZ-04](https://wstg.owasp.org/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References/) provides testing context for insecure direct object references.

If I encountered an authorised API assessment, I would begin by agreeing the intended permissions for each identity and resource, then compare actual responses with that approved permission matrix. An HTTP success response alone is not proof of a vulnerability; the expected policy and resource exposure must be verified.

## Design

```mermaid
flowchart LR
    A[Fixed fictional test cases] --> B[Expected permission matrix]
    A --> C[Original policy]
    A --> D[Revised policy]
    C --> E[Compare observed status]
    D --> E
    B --> E
    E --> F[JSON evidence and assessment report]
```

- `policy.py`: two behaviours of a fictional policy, with the same input and status-code contract.
- `assessment.py`: deterministic assessment runner with predefined cases and JSON evidence.
- `evidence/assessment.json`: reproducible recorded result.
- `REPORT.md`: a professional sample finding with risk, remediation and retest.
- `tests/`: automated regression and CLI checks.

### Security expectations

The revised policy validates identity and supported operation, then checks object existence, tenant alignment and ownership or tenant-admin rights, followed by write permission. Cross-tenant or other-user access returns a generic 404 (the same as an unknown object), unauthenticated requests return 401, viewers cannot update (403), and allowed requests return 200. The original policy checks identity, action and existence but omits object and role checks.

This is a small policy model, not a real authentication service. No actual tokens, production identities or sensitive records are used.

## Run and reproduce

Python 3.10+; no external dependencies. From the repository root:

```bash
cd penetration-testing/api-authorization-assessment
python3 assessment.py
python3 -m unittest discover -s tests -v
```

To write a new local assessment report without overwriting an existing report:

```bash
python3 assessment.py --output my-assessment.json
```

## Verified results

| Metric | Original policy | Revised policy |
| --- | ---: | ---: |
| Expected decisions matched | 9/16 | 16/16 |
| Expected decisions failed | 7/16 | 0/16 |
| Pass rate in these predefined cases | 56.25% | 100% |

The failures covered a viewer updating their own record, peer access within a tenant, cross-tenant access and cross-tenant admin access. The revised policy matched all 16 intended decisions across the fixed cases.

12 automated unit and CLI tests passed locally on Python 3.12. The tests check every expected decision as subtests, role and tenant boundaries, invalid inputs, reproducibility and evidence overwrite protection. The repository CI runs these tests across Python versions.

## Operational considerations

For a real assessment, the scope, authorised test identities, expected policy, data-handling requirements and stop conditions must be approved before testing. Validate status codes alongside permitted response data and side effects. Centralise authorisation at the server/data-access boundary, deny by default, test every action, and add regression cases for newly introduced roles and resources.

## Limitations

The examples exercise a deterministic in-process policy only. They do not demonstrate real HTTP transport, token verification, database isolation, concurrent requests, timing side channels, every possible access-control failure, or production deployment. A 100% result on 16 selected cases is not proof of complete application security. The intended next step is a controlled local HTTP integration and a broader policy matrix.

My focus is on reproducible evidence, clear remediation and an explicit distinction between a demonstrated weakness and its potential real-world impact.
