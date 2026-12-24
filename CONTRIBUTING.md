# Contributing to ESAF

Contributions are welcome under the [MIT License](LICENSE). Review [development rules](AGENTS.md), [control semantics](docs/CONTROL_MODEL.md), [security model](docs/SECURITY_MODEL.md) and [testing](docs/TESTING.md) before proposing changes.

Use Windows PowerShell 5.1-compatible code, stable control IDs and synthetic or mocked fixtures. Preserve existing evidence and verdict contracts unless a reviewed migration explicitly changes them. Include tests for positive, negative, unknown and error evidence.

```powershell
Install-Module Pester -RequiredVersion 5.6.1 -Scope CurrentUser -Force -SkipPublisherCheck
.\tools\Test-ESAF.ps1
```

Standard mode must remain read-only with respect to security-control settings; do not disable protection, add exclusions, automatically remediate, run malware or attack simulations, or introduce endpoint cloud credentials. Use authorized lab devices for any live validation. Do not commit actual device identifiers, tenant IDs, UPNs, audit exports, credentials or production evidence.

Submit focused pull requests and explain scope, evidence, security implications and test results. Check [third-party notices](third-party-notices/README.md) before reusing outside code.
