# `aegis-open` — Lightweight, Offline-First Secure-by-Default Auditor (Windows, Linux & macOS)

**`aegis-open`** is a zero-dependency, read-only **Lynis-inspired security auditor for Windows, Linux, and macOS** (Phase 1 of an open-source, on-prem cyber defense platform).

> **Honest Disclaimer:** `aegis-open` performs read-only configuration and offline baseline audits with dry-run remediation guidance mapped to **CIS Controls**, **ISO/IEC 27001:2022**, and **NIS2**. It does not modify system settings automatically and does not by itself certify regulatory compliance.

## Quick Start (Python 3.11+, Zero External Dependencies)

```powershell
# Audit your local Windows, Linux, or macOS host (read-only)
python -m aegis_open.cli audit

# Generate prioritized hardening suggestions & a commented dry-run script (.ps1 / .sh)
python -m aegis_open.cli harden --out-script hardening_plan.ps1

# Audit an offline synthetic snapshot (Windows, Linux, or macOS) and export JSON + Markdown
python -m aegis_open.cli audit --snapshot samples/sample_windows_insecure.json --out-json report.json --out-md report.md

# View local audit history & compare posture changes between runs (diff)
python -m aegis_open.cli history
python -m aegis_open.cli diff

# Run automated unit tests (includes static zero-network AST enforcement)
python -m unittest discover -s tests -v
```

## Phase 1 Checks (`v0.2.0`)
- **Windows (20 OS checks + software baseline):** Defender Real-Time Protection, Defender ASR Rules, Windows Firewall (Domain/Private/Public), SMBv1 disabled, Non-Default SMB Shares, Exposed `0.0.0.0` TCP Listeners, RDP + NLA, UAC (`EnableLUA`), PowerShell ExecutionPolicy, PowerShell Script Block Logging (Event ID 4104), Command-Line Process Auditing (Event ID 4688), Sysmon telemetry, LLMNR disabled, WDigest cleartext disabled, LSA Protection (`RunAsPPL`), Built-in Guest disabled, Local Administrators count, Startup Persistence (`Run`/`RunOnce`) review, BitLocker, and Installed Software Inventory (`Uninstall` Registry).
- **Linux (5 checks):** SSH `PermitRootLogin`, SSH `PasswordAuthentication`, Host Firewall (`ufw`), `/etc/shadow` permissions, exposed `0.0.0.0` listeners.
- **macOS (5 checks):** FileVault disk encryption, Application Firewall (`socketfilterfw`), System Integrity Protection (`csrutil`), Gatekeeper (`spctl`), Remote Login (SSH).
- **Cross-Platform Offline Baseline + MITRE ATT&CK:** Maps findings to **CIS Controls**, **ISO/IEC 27001:2022**, **NIS2**, and **MITRE ATT&CK** without network access.

## License
Released under the [MIT License](./LICENSE).
