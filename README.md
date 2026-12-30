# `aegis-open` — Lightweight, Offline-First Security Auditor, RBVM & Behavioral NDR (`v0.4.0`)

> **Use only what you need:** Want to audit & harden a Windows, Linux, or macOS machine in 10 seconds? Run `audit` / `harden` — **zero dependencies, zero network, no SIEM or Suricata required**. Add **RBVM (`CVSS + EPSS + CISA KEV`)**, **MITRE ATT&CK Navigator export**, or **24/7 Behavioral NDR** whenever you are ready.

**`aegis-open`** is a **zero-dependency, offline-first, CPU-only (`< 256 MB` RAM)** open-source cyber defense platform combining:
1. **Module 1 — Secure-by-Default Auditor ("Lynis for Windows, Linux & macOS"):** read-only audits (21 Windows + 9 Linux + 7 macOS checks), 0–100 Hardening Index, prioritized dry-run hardening scripts (`.ps1`/`.sh`) with **estimated index gain (`+X pts`) & rollback commands**, posture `diff --fail-on-regression`, and **MITRE ATT&CK / DeTT&CT Navigator JSON export** (`--out-navigator`).
2. **RBVM Engine (`rbvm`):** combines **CVSS + FIRST.org EPSS + CISA KEV + Asset Context** (`workstation` / `server` / `tier0`, `--internet-facing`, `--handles-pii`) into transparent `P0–P3` SLAs from a local cache (with opt-in public feed sync via `deploy/sync_threat_intel.py`).
3. **Module 2 — Lightweight Behavioral NDR & Cross-Source Correlator:** ingests **Suricata (`eve.json`)**, **Wazuh (`alerts.json`)**, and **Endpoint USB DLP (`dlp_events.json`)**, learns per-host behavioral baselines in **SQLite WAL** (Welford online mean/stddev + known external destinations), detects C2 beaconing, anomalous outbound exfiltration, DNS tunneling/DGA (Shannon entropy), rare external destinations, internal port/host sweeps, and multi-source kill-chain correlation — with 24/7 `--watch` incremental mode, `logrotate` safety, and IoC export for `fortigate-ioc-portal`.

> **Honest Disclaimer:** `aegis-open` is a lightweight open-source defense tool. Audits are strictly read-only, hardening scripts are dry-run by default, NDR IoC blocking requires human approval, and the software does not by itself certify GDPR, NIS2, or ISO/IEC 27001 compliance.

## Quick Start (Python 3.11+, Zero External Dependencies)

### 1. Secure-by-Default Auditor (`audit`, `harden`, `diff`, `history`)
```powershell
# Audit your local Windows, Linux, or macOS host & export MITRE ATT&CK Navigator layer
python -m aegis_open.cli audit --out-navigator layer_audit.json

# Generate prioritized hardening plan (+X pts gain, rollback & commented dry-run script)
python -m aegis_open.cli harden --out-script hardening_plan.ps1

# Compare security posture changes & fail CI/monitoring if posture regressed (exit code 2)
python -m aegis_open.cli diff --fail-on-regression
python -m aegis_open.cli history
```

### 2. Risk-Based Vulnerability Management (`rbvm`)
```powershell
# Prioritize installed packages using CVSS + EPSS + CISA KEV + Asset Context (offline cache)
python -m aegis_open.cli rbvm --intel-cache samples/sample_intel_cache.json --asset-tier tier0 --internet-facing --handles-pii --fail-on-p0

# Optional (opt-in network): refresh local cache with public CISA KEV + FIRST.org EPSS feeds
python deploy/sync_threat_intel.py --base-cache samples/sample_intel_cache.json --out intel_cache.json
```

### 3. Lightweight Behavioral NDR (`ndr`)
```powershell
# 1. Learn normal host baseline into SQLite (destinations + Welford outbound volume)
python -m aegis_open.cli ndr --input samples/ndr_baseline_normal.jsonl --learn

# 2. Detect behavioral anomalies & correlate Suricata + Wazuh + USB DLP, exporting IoCs
python -m aegis_open.cli ndr --input samples/ndr_attack_suricata.jsonl samples/ndr_attack_wazuh_and_dlp.jsonl --out-md ndr_report.md --out-iocs iocs.txt

# 3. Production 24/7 incremental watch mode (tracks byte offsets in SQLite & survives logrotate)
python -m aegis_open.cli ndr --input /var/log/suricata/eve.json /var/ossec/logs/alerts/alerts.json --watch --interval 60 --out-iocs /var/lib/aegis-open/latest_iocs.txt
```

## Production 24/7 Deployment (On-Prem Network Monitoring)
Like commercial NDR appliances, connect a **Switch SPAN / Port Mirror** to a Linux host running **Suricata** (`eve.json`), and run `aegis-open ndr --watch` continuously:
- **systemd (hardened non-root, `MemoryMax=256M`):** see `deploy/aegis-ndr.service`, `deploy/aegis-audit.service`, and `deploy/aegis-audit.timer`.
- **Docker Compose (hardened `read_only: true`, `cap_drop: [ALL]`, `mem_limit: 256m`):**
  ```bash
  docker compose up -d --build
  ```

### Automated Test Suite
```powershell
# Run all unit tests (includes static zero-network AST enforcement)
python -m unittest discover -s tests -v
```

## Module 2 Behavioral NDR Detectors (`v0.3.0`)
| Rule ID | Detection | Technique |
|---|---|---|
| `NDR-BEACON-01` | Periodic C2 beaconing (low inter-arrival CV $\le 0.25$) | `T1071` |
| `NDR-EXFIL-01` | Outbound volume anomaly (Welford z-score $\ge 3.0$ or asymmetric upload) | `T1041` |
| `NDR-DNS-01` | DNS tunneling / DGA (Shannon entropy $\ge 3.8$ & high-cardinality labels) | `T1071.004` |
| `NDR-DEST-01` | First-time external destination outside learned host baseline | `T1102` |
| `NDR-SCAN-01` | Internal lateral port sweep ($\ge 8$ ports) or host sweep ($\ge 5$ hosts) in 300s | `T1046` |
| `NDR-CORR-01` | Cross-source kill-chain correlation (Suricata + Wazuh + DLP on same entity) | `T1041` |

## Module 1 Audit Checks (`v0.2.0+`)
- **Windows (20 OS checks + software baseline):** Defender Real-Time Protection, Defender ASR Rules, Windows Firewall (Domain/Private/Public), SMBv1 disabled, Non-Default SMB Shares, Exposed `0.0.0.0` TCP Listeners, RDP + NLA, UAC (`EnableLUA`), PowerShell ExecutionPolicy, PowerShell Script Block Logging (Event ID 4104), Command-Line Process Auditing (Event ID 4688), Sysmon telemetry, LLMNR disabled, WDigest cleartext disabled, LSA Protection (`RunAsPPL`), Built-in Guest disabled, Local Administrators count, Startup Persistence (`Run`/`RunOnce`) review, BitLocker, and Installed Software Inventory (`Uninstall` Registry).
- **Linux (5 checks):** SSH `PermitRootLogin`, SSH `PasswordAuthentication`, Host Firewall (`ufw`), `/etc/shadow` permissions, exposed `0.0.0.0` listeners.
- **macOS (5 checks):** FileVault disk encryption, Application Firewall (`socketfilterfw`), System Integrity Protection (`csrutil`), Gatekeeper (`spctl`), Remote Login (SSH).
- **Cross-Platform Offline Baseline + MITRE ATT&CK:** Maps findings to **CIS Controls**, **ISO/IEC 27001:2022**, **NIS2**, and **MITRE ATT&CK** without network access.

## License
Released under the [MIT License](./LICENSE).
