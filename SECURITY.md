# Security Policy

## Supported versions

Security fixes are provided for the latest major release.

| Version | Supported |
|---|---|
| 2.x | Yes |
| 1.x | No |

## Reporting a vulnerability

Do not open a public issue for a vulnerability in VulnScan Pro. Use GitHub's private vulnerability reporting feature on this repository and include:

- The affected version and component.
- Reproduction steps using a local fixture where possible.
- Impact and expected behavior.
- Any proposed remediation.

Do not include credentials, customer data, or scan results from third-party systems.

## Authorized-use model

VulnScan Pro is designed for defensive assessment of systems you own or are explicitly authorized to test. External tool execution is scope-gated, bounded, logged, and intentionally excludes stealth, credential attacks, persistence, and destructive behavior.

