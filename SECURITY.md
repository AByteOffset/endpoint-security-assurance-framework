# Security policy

ESAF is an independent local assessor, not an endpoint protection agent, native Microsoft compliance system or cryptographic attestation service. It observes selected effective local state and writes its own evidence; it does not alter security-control configuration. The optional central policy reconciliation proof of concept uses delegated, read-only Microsoft Graph access.

## Safe use

- Begin in an approved Windows 11 lab using organizational script-signing and execution policies.
- Read the [security model](docs/SECURITY_MODEL.md), [control model](docs/CONTROL_MODEL.md) and [testing guidance](docs/TESTING.md). Scope any Intune integration to separately approved devices.
- Protect endpoint evidence, diagnostic exports, workbook-independent deployment artifacts and identities as appropriate. Local SYSTEM/Administrators are outside the evidence trust boundary.
- Do not treat a PASS as proof of native compliance, policy delivery, functional blocking, absence of hidden configuration or authenticity. No automatic remediation is included.
- Report any security-control mutation, credential exposure or evidence-handling issue.

## Responsible disclosure

Use GitHub private vulnerability reporting if available, or contact the maintainer privately before sharing exploit details. Provide the ESAF version, affected component, impact and a sanitized reproduction. Never attach actual device/tenant identifiers, credentials, raw registry dumps, production Intune or Defender evidence to public issues. General documentation and non-sensitive defects may be reported in ordinary issues.
