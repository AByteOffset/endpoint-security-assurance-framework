# Changelog

## 0.3.0 — community preview

- Fourteen read-only Windows verification probes with schema 1.0 and Corporate-W11 baseline 1.1.0.
- Version-aware local assessment, protected evidence and history, and an optional Intune deployment/Custom Compliance adapter.
- Milestone 4: read-only, narrowly scoped Microsoft Graph policy-intent reconciliation proof of concept.
- Milestone 5: sanitized support-evidence export (transport contract 0.1), source SHA-256 linkage and optional Intune Collect Diagnostics retrieval.
- Public release preparation: MIT licensing, contributor/security guidance, documentation-only anonymization of the lab hostname, and updated README.

The original 0.3.0 runtime, controls, deployment files and tests are unchanged by release preparation. Current CI is modeled/mocked; separate live results are scoped to the documented pilot and support-evidence workflow.

## Earlier milestones

- **0.2.0:** fourteen-control expansion and a completed one-device Intune recertification pilot; the assessment correctly reported failure when two required protections were off.
- **0.1.1:** initial five-control foundation and one-device Intune deployment pilot with version-aware installation and protected evidence.

See the [validation report](docs/VALIDATION_REPORT.md) and [milestone 2 report](docs/MILESTONE2_VALIDATION_REPORT.md) for historical validation boundaries.
