# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `aegis-open` (such as command injection, privilege/permission issues, or false-negative security checks):

1. **Do NOT open a public GitHub issue** with exploit details or real institutional host snapshots.
2. Report it privately using GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) on this repository.
3. Provide a minimal **synthetic** JSON snapshot or reproduction steps (never real hostnames, internal IPs, or personal data).

## Security Design Principles

- **Strictly read-only audits:** `aegis-open` never modifies OS settings, registry keys, or firewall rules automatically.
- **Dry-run by default:** generated hardening scripts (`.ps1` / `.sh`) comment out every remediation command until reviewed and explicitly approved by a human administrator.
- **Zero-network core (`aegis_open/`):** enforced by automated static AST unit tests.
- **POSIX least privilege:** local SQLite storage uses `0o700` for directories and `0o600` for database files.

## Supported Versions

| Version | Supported |
|---|---|
| `0.2.x` | ✅ Yes |
