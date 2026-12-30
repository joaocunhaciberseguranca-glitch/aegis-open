# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.9.x` (v1.0 RC) | Yes |
| `< 0.9.0` | Security fixes applied on latest minor release only |

## Security Architecture & Guarantees
`aegis-open` is designed for high-trust, air-gapped, and privacy-sensitive environments:
- **Zero-Network Core (`aegis_open/`):** Strictly enforced by automated AST unit tests in CI (`tests/test_cli_and_security.py`). No network sockets, HTTP clients, or external telemetry exist inside `aegis_open/`.
- **Zero Third-Party Runtime Dependencies:** Runs exclusively on Python 3.11+ standard library.
- **Read-Only & Human-in-the-Loop:** Host audits, FIM checks, memory/persistence hunts, and white-box code audits never alter monitored systems. Generated hardening scripts are commented dry-runs by default, and firewall IoC blocking requires human review.
- **Privacy-Preserving Defensive MCP (`deploy/aegis_mcp_server.py`):** Exposes only strictly allowlisted read-only tools over local `stdio` (zero open ports) and redacts hostnames, OS usernames, private IPs, emails, IBANs, and tokens by default before data reaches any LLM.
- **Explicit Blind-Spot Disclosure:** Unprivileged or inaccessible checks are never reported as "PASS" or "clean"; they are explicitly listed as `SKIPPED` or `BLIND SPOTS`.

## Reporting a Vulnerability (Coordinated Vulnerability Disclosure)
If you discover a security vulnerability in `aegis-open`:
1. **Do NOT open a public GitHub issue** with exploit details.
2. Report privately via **GitHub Security Advisories** (`Security` tab -> `Report a vulnerability`) on this repository.
3. Include:
   - Affected file/module and version (`python -m aegis_open.cli --version`)
   - Clear reproduction steps or proof-of-concept
   - Potential security impact and suggested mitigation (if any)

### Response Targets
- **Initial acknowledgement:** within **72 hours**
- **Triage & severity assessment:** within **7 days**
- **Fix & coordinated disclosure:** prioritized by CVSS/exploitability (target `< 14 days` for Critical/High)

## Honest Compliance Disclaimer
`aegis-open` is a **compliance-enabling technical security tool** aligned with **ISO/IEC 27001:2022**, **NIS2 (Directive (EU) 2022/2555)**, **EU Cyber Resilience Act (CRA)**, **GDPR**, and **CIS Controls**. It does **not** by itself certify organizational compliance or replace formal accredited audits.
