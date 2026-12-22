# File Integrity Monitor

A read-only security monitoring utility that detects unexpected changes to a selected directory of application or server configuration files. It records content hashes, file sizes and permission modes in an authenticated baseline and reports deviations as structured JSON.

## Problem and real-world application

An unauthorized edit to a service configuration, script or other sensitive file can weaken security, cause downtime, or provide evidence of compromise. A file integrity check supports detection and investigation by comparing the current state against a known, approved configuration. If I encountered unexpected changes in an authorized server environment, I would use this tool to identify the affected files and prioritize verification against approved change records and other security evidence.

Potential applications include:

| Scenario | Operational value |
| --- | --- |
| Server or network service configuration | Identify changed, new or missing configuration files after a maintenance window. |
| SOC incident triage | Provide a structured inventory of deviations to correlate with authentication events, endpoint alerts and change records. |
| Critical infrastructure configuration assurance | Evaluate an exported or offline configuration directory without modifying the operational system. |
| DevSecOps | Check a known release artifact directory for unexpected changes before deployment. |

This implementation addresses the integrity-verification concept described in [NIST SP 800-53 Rev. 5, SI-7](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf#page=372). [CISA's discussion of security configuration management for OT environments](https://www.cisa.gov/sites/default/files/2022-02/The%20benefits%20of%20SCM%20for%20OT%20environments%20-%20ICSJWG%20newsletter%20Feb%202022.pdf#page=2) provides context for baseline monitoring. This project is not a certification of compliance or OT deployment readiness.

## Architecture

```mermaid
flowchart TD
    A[Approved file directory] --> B[Read regular files]
    B --> C[SHA-256, size, permission mode]
    C --> D[Canonical baseline manifest]
    K[Protected random 256-bit key] --> E[HMAC-SHA256]
    D --> E
    E --> F[Authenticated baseline]
    F --> G[Verify baseline before audit]
    K --> G
    H[Current directory snapshot] --> I[Compare file records]
    G --> I
    I --> J[JSON drift report and exit code]
```

### Security design and threat model

- **Content integrity:** SHA-256 is calculated over file contents in bounded chunks. Same-size changes are detectable; filenames, content hashes, byte counts and permission bits are compared.
- **Baseline authenticity:** HMAC-SHA256 authenticates canonical JSON with a randomly generated 32-byte key. Modifying the baseline or using the wrong key causes the audit to fail. This is symmetric authentication, not an asymmetric digital signature.
- **Key and baseline isolation:** Both files must be outside the monitored directory; the key must not be accessible to group/other users. Creation uses private temporary files and an exclusive hard-link publication step to avoid overwriting existing keys or baselines.
- **Safe traversal:** POSIX directory descriptors, no-follow file opens and regular-file validation reduce symlink risks. Symlinks and special files are rejected rather than inspected. Metadata is checked before and after reading; a detected mid-read change produces an error.
- **Fail-closed reporting:** Invalid manifests, malformed records, unreadable files and failed authentication return an error rather than a misleading clean result. The scanner never modifies monitored files.
- **Trust boundary:** The baseline must be created from a separately verified, known-good state. Keep the key and baseline in access-controlled locations, preferably separately from the monitored host. An attacker who can steal the key or compromise the monitoring host may defeat the control. HMAC does not encrypt the manifest or itself prevent replay of an older valid baseline.

## Run the tool

Requires Python 3.10+ on Linux or macOS with POSIX file-descriptor support. No third-party dependencies. CI targets Linux; macOS has not been separately validated.

From the repository root:

```bash
cd file-integrity-monitor
python examples/demo.py
python -m unittest discover -s tests -v
```

The demonstration creates a disposable synthetic directory, generates a random key, takes a baseline, verifies the clean state, introduces three harmless changes, reports them and removes the temporary data automatically.

For a controlled manual example (use a new temporary directory, not a live server):

```bash
STATE="$(mktemp -d)"
mkdir "$STATE/config"
printf 'debug=false\n' > "$STATE/config/service.conf"
python monitor.py init-key --key "$STATE/monitor.key"
python monitor.py baseline --root "$STATE/config" --key "$STATE/monitor.key" --baseline "$STATE/baseline.json"
python monitor.py audit --root "$STATE/config" --key "$STATE/monitor.key" --baseline "$STATE/baseline.json"
printf 'debug=true\n' > "$STATE/config/service.conf"
python monitor.py audit --root "$STATE/config" --key "$STATE/monitor.key" --baseline "$STATE/baseline.json"
```

Commands:

| Command | Purpose |
| --- | --- |
| `init-key` | Generate a new random key with owner-only access. |
| `baseline` | Write an authenticated record of the approved directory; refuses to overwrite an existing baseline. |
| `audit` | Verify the baseline's HMAC and compare it with a fresh snapshot. |

| Exit code | Interpretation |
| --- | --- |
| 0 | Operation successful; an audit found no drift. |
| 1 | Audit completed and drift was detected. |
| 2 | Operation failed; do not interpret as clean or as proof of compromise. |

### Verified sample output

```json
{
  "status": "drift",
  "added": ["unexpected.conf"],
  "removed": ["legacy.conf"],
  "changed": [
    {"path": "service.conf", "attributes": ["sha256", "size"]}
  ],
  "baseline_files": 2,
  "current_files": 2
}
```

The output indicates a newly created file, a missing file and an existing file with different contents and size. It does not identify who made the changes or determine whether they were malicious.

## Operating procedure

1. Establish a verified known-good state and record approval through change management.
2. Restrict the key, baseline and monitoring script to trusted operators.
3. Run audits against authorized file sets and route exit code 1 and exit code 2 to distinct review paths.
4. Before response or re-baselining, correlate changes with approved maintenance, identity logs and endpoint telemetry.
5. Preserve the old baseline and relevant evidence; generate a new version only after an authorized change is verified.

For critical infrastructure, use exported configurations or approved offline snapshots unless the asset owner has evaluated performance and operational safety. This utility is detection-only: it never automatically restores a file, changes permissions, quarantines a system or blocks an account.

## Validation

26 unit and CLI tests passed locally on Python 3.12, covering additions, removals, same-size content modifications, permissions, nested files, HMAC tampering and wrong keys, invalid schemas, duplicate properties, symlinks, special files, key permissions, overwrite protection, simulated mid-read changes and CLI exit codes. A reproducible integration example checks the report against a saved expected JSON result. GitHub Actions runs this project's tests alongside the existing security log analyzer.

## Limitations and further engineering

- A directory scan is not an atomic filesystem snapshot; concurrent directory changes and attacker-controlled privileged filesystems can undermine observation. Use approved consistent snapshots where possible.
- Content and permission modes are checked, not ownership, ACLs, extended attributes or empty-directory changes. Hard-linked files are hashed by path; files outside the directory are never traversed through symlinks.
- Scans may be expensive for large directories. Hashing is linear in bytes read, with memory for file metadata and the manifest. The manifest is limited to 32 MiB. No parallel or event-driven monitoring is implemented.
- No central deployment, remote collector, alert transport, automatic remediation or key rotation is implemented. Use a protected versioned baseline store to reduce replay risk and a managed key service for larger deployments.
- A clean report is limited to observed file attributes, does not imply absence of compromise, and cannot attest a compromised kernel. No real production deployment or live incident investigation is claimed; the demonstration and test data are synthetic.

Implementation and verification are AI-assisted, with reproducible code and test evidence.
