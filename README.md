<p align="center">
  <img src="https://raw.githubusercontent.com/joaocunhaciberseguranca-glitch/aegis-open/main/docs/assets/aegis-logo.jpg" alt="Aegis Open-Source Cyber Defense Suite Emblem" width="128" style="border-radius: 18px;" />
</p>

# `aegis-open` — Lightweight, Offline-First Security Auditor, RBVM, Anti-Ransomware FIM 2.0, Memory Hunter, Hybrid IDS/IPS, DFIR Triage, Dwell-Time Sentinel, AI-Guard, Fleet GRC Dossier & Defensive MCP (`v1.3.0`)

[![PyPI version](https://img.shields.io/pypi/v/aegis-open.svg)](https://pypi.org/project/aegis-open/)
[![Homebrew Tap](https://img.shields.io/badge/Homebrew-brew%20install-f59e0b.svg)](https://github.com/joaocunhaciberseguranca-glitch/homebrew-aegis)
[![Live Interactive Demos](https://img.shields.io/badge/Live%20Demos-GitHub%20Pages-0284c7.svg)](https://joaocunhaciberseguranca-glitch.github.io/aegis-open/)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19088/badge)](https://www.bestpractices.dev/projects/19088)
[![CI](https://github.com/joaocunhaciberseguranca-glitch/aegis-open/actions/workflows/ci.yml/badge.svg)](https://github.com/joaocunhaciberseguranca-glitch/aegis-open/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.9+ | Zero Dependencies](https://img.shields.io/badge/Python-3.9%2B%20%7C%20Zero%20Deps-brightgreen.svg)](#quick-start-python-39-zero-external-dependencies)

> **Use only what you need:** Want to audit & harden a Windows, Linux, or macOS machine in 10 seconds? Run `audit` / `harden` — **zero dependencies, zero network, no SIEM or Suricata required**. Add **RBVM (`CVSS + EPSS + CISA KEV`)**, **Cryptographic FIM (`SHA-256`)**, **Persistence & Live Memory Hunting (`hunt`)**, **White-Box Config/IaC Auditing (`code-audit`)**, **24/7 Behavioral NDR**, **Unified GRC Executive Dossier (`report` — ISO 27001 / NIS2 / MaGMa + Offline HTML + SARIF 2.1.0)**, or the **Read-Only Privacy-Preserving Defensive MCP Server** whenever you are ready.

**`aegis-open`** is a **zero-dependency, offline-first, CPU-only (`< 256 MB` RAM)** open-source cyber defense platform combining:
1. **Module 1 — Secure-by-Default Auditor ("Lynis for Windows, Linux & macOS"):** read-only audits (21 Windows + 9 Linux + 7 macOS checks), 0–100 Hardening Index, prioritized dry-run hardening scripts (`.ps1`/`.sh`) with **estimated index gain (`+X pts`) & rollback commands**, posture `diff --fail-on-regression`, and **MITRE ATT&CK / DeTT&CT Navigator JSON export** (`--out-navigator`).
2. **RBVM Engine (`rbvm`):** combines **CVSS + FIRST.org EPSS + CISA KEV + Asset Context** (`workstation` / `server` / `tier0`, `--internet-facing`, `--handles-pii`) into transparent `P0–P3` SLAs from a local cache (with opt-in public feed sync via `deploy/sync_threat_intel.py`).
3. **Cryptographic File Integrity Monitoring (`fim`):** streaming `SHA-256` baselines (64 KB chunked, $O(1)$ RAM) stored in SQLite WAL; detects `MODIFIED` (`T1554`), `ADDED` (`T1105`), `DELETED` (`T1070.004`), and `PERMISSIONS_CHANGED` (`T1222`) with `--fail-on-change` and Navigator export.
4. **Read-Only Persistence, Volatile Memory & Rootkit Anomaly Hunter (`hunt`):** inspects Windows (`Run`/`RunOnce`, Scheduled Tasks, permanent WMI EventConsumers, unsigned drivers, Win32 `VirtualQueryEx` private RWX memory, critical process masquerading, deleted/unbacked disk binaries, live suspicious commands/Office-to-shell spawns), Linux (`/etc/ld.so.preload`, writable-dir SUID binaries, malicious cron, `/proc/modules` vs `lsmod` cross-view, `/proc/<pid>/exe` `memfd`/deleted fileless execution, `/proc/<pid>/maps` anonymous `rwxp`, `/proc` vs `ps` hidden PIDs), macOS (`LaunchAgents`/`LaunchDaemons`, SUID, live commands), and offline snapshots. **Explicitly reports privilege blind spots** (`Access Denied` / protected PPL processes) and follows strict forensic principles: user-space scans cannot read Ring-0/PPL memory (use WinPmem/LiME + Volatility 3), and suspected kernel rootkits must be isolated and rebuilt cleanly.
5. **Module 2 — Lightweight Behavioral NDR & Cross-Source Correlator:** ingests **Suricata (`eve.json`)**, **Wazuh (`alerts.json`)**, and **Endpoint USB DLP (`dlp_events.json`)**, learns per-host behavioral baselines in **SQLite WAL** (Welford online mean/stddev + known external destinations), detects C2 beaconing, anomalous outbound exfiltration, DNS tunneling/DGA (Shannon entropy), rare external destinations, internal port/host sweeps, and multi-source kill-chain correlation — with 24/7 `--watch` incremental mode, `logrotate` safety, and IoC export for `aegis-ioc-portal`.
6. **Module 3 — Unified GRC Risk Assessment Dossier & SARIF 2.1.0 (`report`):** consolidates all 5 pillars into an **ISO/IEC 27001:2022 + NIS2 Art. 21(2) readiness matrix**, **MaGMa 4-layer use-case maturity table**, prioritized 72h/30d/90d remediation roadmap, **self-contained offline HTML executive report** (with auto-fit inline SVG defensive pivot graph, zero external JS/CSS), unified **MITRE ATT&CK Navigator** layer, and **OASIS SARIF 2.1.0** (`--out-sarif`, ready for GitHub Code Scanning).
7. **Module 4 — White-Box Config/IaC Auditor (`code-audit`) & Read-Only Privacy-Preserving Defensive MCP Server ("The Anti-HexStrike"):** audits local `Dockerfile`, `docker-compose.yml`, `nginx.conf`, `sshd_config`, `.env`/secrets, GitHub Actions CI workflows, and OWASP account-enumeration hygiene offline with line-level SARIF 2.1.0; plus `deploy/aegis_mcp_server.py` (pure-stdlib JSON-RPC 2.0 over `stdio`, zero open ports, strictly allowlisted read-only tools, automatic PII/hostname/IP/secret redaction enabled by default before data reaches any local or cloud LLM).

> **Honest Disclaimer:** `aegis-open` is a lightweight open-source defense tool. Audits and hunts are strictly read-only, hardening scripts are dry-run by default, NDR IoC blocking requires human approval, and the software does not by itself certify GDPR, NIS2, or ISO/IEC 27001 compliance.

## Quick Start (Python 3.9+, Zero External Dependencies)

### Install in 10 Seconds (PyPI, Homebrew Tap, `pipx`, or GHCR Container)
```bash
# Option A: macOS / Linux (Official Homebrew Tap)
brew install joaocunhaciberseguranca-glitch/aegis/aegis-open
aegis-open audit

# Option B: Linux (Ubuntu 24.04 / Debian 12+ / Kali / Fedora — PEP 668 clean)
pipx install aegis-open
aegis-open audit

# Option C: Windows 10/11 (PowerShell)
pip install aegis-open
aegis-open audit

# Option D: macOS without Homebrew (works out-of-the-box on stock Apple Python 3.9.6!)
python3 -m pip install --user aegis-open
export PATH="$HOME/Library/Python/3.9/bin:$PATH"
aegis-open audit

# Option E: Hardened non-root container (SLSA Sigstore attested)
docker run --rm ghcr.io/joaocunhaciberseguranca-glitch/aegis-open:v1.3.0 --help
```

### After Install: 24/7 Continuous Monitoring & Zero-Config Safety (Windows / Linux / macOS)

`aegis-open` is designed for **both everyday users (zero manual IP/CIDR configuration)** and **SOC / enterprise servers**:
- **Zero-Config Auto-Allowlist (`aegis-open allowlist show`):** automatically protects your router/gateway, OS DNS resolvers, public DNS (`1.1.1.1`/`8.8.8.8`), active SSH session, loopback, and everyday Office/browser temp files (`~$*`, `.tmp`, `.crdownload`). Add personal exclusions anytime with `aegis-open allowlist add --path ~/MyProjects` or `--ip 198.51.100.10`.
- **10 MB Hard-Capped Alert Logs:** `fim watch --alert-log` and `sentinel --alert-log` automatically rotate at 5 MB (max 10 MB total on disk forever) and deduplicate repeated signals in SQLite (zero alert fatigue).
- **One-Command 24/7 Background Service Generator (no git clone needed!):**
  ```bash
  # Generate ready-to-review Windows Task Scheduler / macOS launchd / Linux systemd setup
  aegis-open monitor-setup --profile personal --interval 300 --out-script setup_24x7.sh
  ```
- **Interactive HTML Reports:** `aegis-open report --out-html dossier.html` and `fleet-report --out-html fleet.html` automatically offer `[y/N]` to open the offline report in your default browser (or pass `--open` / `--no-open` for automation).

### New in `v1.3.0`: Hybrid IDS/IPS (`ndr --live` & `ips`), Auto-Allowlist, Web/Cookie Rules & Integrations
```bash
# 1. Zero-Suricata Live Host IDS (works out-of-the-box on Windows, Linux & macOS — 0 packet drivers)
aegis-open ndr --live --profile personal --no-save

# 2. Suricata Partnership + Offline Threat-Intel Feed (14 detectors: C2, Exfil, DDoS, Brute-Force, Lateral, Stealer, Typo, Crypto, Intel)
aegis-open ndr --input /var/log/suricata/eve.json --protected-domains example.org --ioc-feed ./feodo_ips.txt --out-json ndr.json

# 3. Guarded IPS (fail2ban-style dry-run + mandatory rollback + Suricata drop.rules, Auto-Allowlist protected!)
aegis-open ips --ndr-json ndr.json --target auto --ttl 60 --out-script ips_block.sh --out-rollback ips_rollback.sh --out-suricata aegis_drop.rules

# 4. Continuous Dwell-Time Sentinel (FIM 2.0 + Honeycreds + SSH/Admin deltas + AI-Guard + ISO 27037 auto-bundle)
aegis-open sentinel --fim-baseline docs-guard --ai-paths . --interval 300 --notify --alert-log ~/.aegis_open/alerts.jsonl --auto-bundle ./forensic_auto

# 5. Enterprise Multi-Host Fleet Dossier with Board Residual Risk Register + interactive [y/N] browser open
aegis-open fleet-report --inputs ./host_reports/ --org "Enterprise SOC" --out-html fleet_dossier.html
```

> **Integrations Guide:** See [docs/INTEGRATIONS.md](./docs/INTEGRATIONS.md) for copy-paste **OWASP DefectDojo (SARIF/SBOM)**, **Wazuh (`alerts.jsonl`)**, **Suricata IPS (`aegis_drop.rules`)**, and **`aegis-ioc-portal`** setup.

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

### 3. Cryptographic File Integrity Monitoring (`fim`)
```powershell
# 1. Create a named SHA-256 cryptographic baseline in SQLite WAL
python -m aegis_open.cli fim init --name critical-configs --paths C:\Windows\System32\drivers\etc

# 2. Verify integrity & fail with exit code 2 if any file was modified, added, or deleted
python -m aegis_open.cli fim check --name critical-configs --out-md fim_report.md --out-navigator fim_layer.json --fail-on-change

# 3. List stored baselines
python -m aegis_open.cli fim list
```

### 4. Persistence & Rootkit Anomaly Hunter (`hunt`)
```powershell
# Run read-only local persistence & rootkit hunt on Windows, Linux, or macOS
python -m aegis_open.cli hunt --out-md hunt_report.md --out-navigator hunt_layer.json

# Or evaluate an offline forensic snapshot (returns exit code 2 with --fail-on-finding)
python -m aegis_open.cli hunt --snapshot samples/sample_hunt_linux_rootkit.json --fail-on-finding
```

### 5. Lightweight Behavioral NDR (`ndr`)
```powershell
# 1. Learn normal host baseline into SQLite (destinations + Welford outbound volume)
python -m aegis_open.cli ndr --input samples/ndr_baseline_normal.jsonl --learn

# 2. Detect behavioral anomalies & correlate Suricata + Wazuh + USB DLP, exporting IoCs
python -m aegis_open.cli ndr --input samples/ndr_attack_suricata.jsonl samples/ndr_attack_wazuh_and_dlp.jsonl --out-md ndr_report.md --out-iocs iocs.txt

# 3. Production 24/7 incremental watch mode (tracks byte offsets in SQLite & survives logrotate)
python -m aegis_open.cli ndr --input /var/log/suricata/eve.json /var/ossec/logs/alerts/alerts.json --watch --interval 60 --out-iocs /var/lib/aegis-open/latest_iocs.txt
```

### 6. Unified GRC Executive Dossier & SARIF 2.1.0 (`report`)
```powershell
# Quick one-command live assessment (runs read-only audit + memory/persistence hunt -> offline HTML + SARIF)
python -m aegis_open.cli report --org "My Organization" --asset-tier server --handles-pii --out-html executive_dossier.html --out-sarif aegis.sarif

# Or consolidate saved JSON artifacts across all 5 pillars (audit + rbvm + fim + hunt + ndr)
python -m aegis_open.cli report --org "My Organization" --audit-json audit.json --rbvm-json rbvm.json --fim-json fim.json --hunt-json hunt.json --ndr-json ndr.json --out-html executive_dossier.html --out-md dossier.md --out-sarif aegis.sarif --out-navigator unified_layer.json --fail-on-critical
```

### 7. White-Box Config & IaC Auditor (`code-audit`)
```powershell
# Audit local project configs (Dockerfile, Compose, Nginx, SSH, CI, secrets, OWASP) with line-level SARIF
python -m aegis_open.cli code-audit --path . --out-sarif code_audit.sarif --fail-on-high
```

### 8. Read-Only Privacy-Preserving Defensive MCP Server ("The Anti-HexStrike")
Connect Claude Desktop, Cursor, Antigravity, or a local Ollama MCP client to `aegis-open` over local `stdio` (**zero open network ports, zero arbitrary shell execution, automatic PII/hostname/IP/secret redaction enabled by default**):
```powershell
# Standalone stdio JSON-RPC 2.0 MCP server (see deploy/mcp_config_example.json)
python deploy/aegis_mcp_server.py
```

### 9. Reusable GitHub Action (Drop-In DevSecOps CI Gate + SARIF 2.1.0)
Add `aegis-open` white-box security auditing (`Dockerfile`, `docker-compose`, `Nginx`, `SSH`, CI workflows, secrets & Python AST SAST) to **any GitHub repository** in 6 lines — zero `pip install`, zero external network calls:
```yaml
- name: Run aegis-open Security Audit
  uses: joaocunhaciberseguranca-glitch/aegis-open@main
  with:
    path: "."
    fail-on-high: "true"
    sarif-file: "aegis-code-audit.sarif"
```

### 10. CycloneDX 1.5 SBOM Generator (`sbom` — EU CRA & NIS2 Supply Chain)
```powershell
# Generate a CycloneDX 1.5 SBOM for a local project (zero third-party runtime deps for aegis-open!)
python -m aegis_open.cli sbom --project . --out-json aegis-open.cdx.json

# Or generate a host installed-software CycloneDX 1.5 SBOM
python -m aegis_open.cli sbom --out-json host_inventory.cdx.json
```

## Documentation & Governance
- **Board / CISO Executive Briefing & Regulatory Pathway (ISO 27001 / NIS2 / EU CRA / EUCC):** [docs/EXECUTIVE_ARCHITECTURE_CISO_BOARD.md](./docs/EXECUTIVE_ARCHITECTURE_CISO_BOARD.md)
- **Purple Team & Pentest Retest Workflow (SARIF / FlawTrail / DefectDojo / MITRE Navigator / MCP):** [docs/PURPLE_TEAM_AND_PENTEST_WORKFLOW.md](./docs/PURPLE_TEAM_AND_PENTEST_WORKFLOW.md)
- **Lab Validation & Benchmark Protocol:** [docs/LAB_VALIDATION_AND_BENCHMARK.md](./docs/LAB_VALIDATION_AND_BENCHMARK.md)
- **Security Policy (CVD) · Changelog · Contributing:** [SECURITY.md](./SECURITY.md) · [CHANGELOG.md](./CHANGELOG.md) · [CONTRIBUTING.md](./CONTRIBUTING.md)

## Open-Source Cyber Defense Ecosystem Architecture
```mermaid
flowchart LR
  SYS["sysmon-wazuh-lab (Endpoint Telemetry)"] --> AEGIS["aegis-open (Audit + RBVM + FIM + Memory Hunt + NDR + GRC/SARIF + MCP)"]
  DLP["endpoint-usb-dlp (USB DLP NDJSON)"] --> AEGIS
  SUR["Suricata eve.json (SPAN / Mirror)"] --> AEGIS
  AEGIS -->|"Privacy-Preserving Sanitization"| SHIELD["soc-shield (AES-GCM Vault & PII Masking for AI)"]
  AEGIS -->|"Extracted IoCs (Human-in-the-Loop)"| FGT["aegis-ioc-portal (Hardened Firewall Blocking)"]
```

See [docs/LAB_VALIDATION_AND_BENCHMARK.md](./docs/LAB_VALIDATION_AND_BENCHMARK.md) for the **low-footprint lab validation & benchmark protocol** (host-only + optional Ubuntu/Suricata + Kali VMs).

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

## Persistence, Volatile Memory & Rootkit Hunt Rules (`v0.5.0`)
| Rule ID | OS | Detection | MITRE |
|---|---|---|---|
| `PERS-WIN-RUN` | Windows | Suspicious `Run`/`RunOnce` startup commands | `T1547.001` |
| `PERS-WIN-TASK` | Windows | Non-Microsoft Scheduled Tasks invoking LOLBins/Temp paths | `T1053.005` |
| `PERS-WIN-WMI` | Windows | Permanent WMI `EventConsumer` fileless persistence | `T1546.003` |
| `PERS-WIN-DRV` | Windows | Unsigned kernel/system drivers (BYOVD / rootkit risk) | `T1014` |
| `MEM-WIN-RWX` | Windows | Unbacked private `PAGE_EXECUTE_READWRITE` memory via `VirtualQueryEx` | `T1055` |
| `MEM-WIN-MASQ` | Windows | Critical Windows system process masquerading outside `System32` | `T1036.005` |
| `MEM-WIN-UNBACKED` | Windows | Running process whose disk binary was deleted (process ghosting) | `T1055.012` |
| `MEM-WIN-CMD` | Windows | Suspicious live command lines & Office/PDF → shell spawns | `T1059` |
| `PERS-LNX-PRELOAD` | Linux | `/etc/ld.so.preload` user-space library hijacking | `T1574.006` |
| `PERS-LNX-SUID` | Linux | Anomalous SUID executables in `/tmp`, `/var/tmp`, `/dev/shm` | `T1548.001` |
| `PERS-LNX-CRON` | Linux | Suspicious remote download/exec patterns in `cron` | `T1053.003` |
| `PERS-LNX-LKM` | Linux | `/proc/modules` vs `lsmod` kernel module cross-view mismatch | `T1014` |
| `MEM-LNX-MEMFD` | Linux | Fileless `memfd_create` or `(deleted)` binary executing in RAM | `T1620` |
| `MEM-LNX-RWX` | Linux | Anonymous `rwxp` memory regions in `/proc/<pid>/maps` | `T1055` |
| `MEM-LNX-HIDDEN` | Linux | Hidden process cross-view mismatch (`/proc` vs `ps`) | `T1014` |
| `MEM-LNX-CMD` | Linux | Suspicious live in-memory command line | `T1059` |
| `PERS-MAC-LAUNCH` | macOS | Suspicious `LaunchAgents`/`LaunchDaemons` plists | `T1543.001` |
| `PERS-MAC-SUID` | macOS | Anomalous SUID executables in `/tmp` or `/var/tmp` | `T1548.001` |
| `MEM-MAC-CMD` | macOS | Suspicious live in-memory command line | `T1059` |

## Module 2 Behavioral NDR Detectors (`v0.3.0+`, expanded Anti-CaaS in `v1.1.0`)
| Rule ID | Detection | Technique |
|---|---|---|
| `NDR-BEACON-01` | Periodic C2 beaconing (low inter-arrival CV $\le 0.25$) | `T1071` |
| `NDR-EXFIL-01` | Outbound volume anomaly (Welford z-score $\ge 3.0$ or asymmetric upload) | `T1041` |
| `NDR-DNS-01` | DNS tunneling / DGA (Shannon entropy $\ge 3.8$ & high-cardinality labels) | `T1071.004` |
| `NDR-DEST-01` | First-time external destination outside learned host baseline | `T1102` |
| `NDR-SCAN-01` | Internal lateral port sweep ($\ge 8$ ports) or host sweep ($\ge 5$ hosts) in 300s | `T1046` |
| `NDR-STEALER-01` | Infostealer-as-a-Service C2/exfiltration channels (Telegram API, Discord webhooks, drop sites) | `T1567` |
| `NDR-TYPO-01` | Phishing-as-a-Service Punycode (`xn--`) & Levenshtein typosquatting (`--protected-domains`) | `T1583.001` |
| `NDR-CRYPTO-01` | Cryptojacking / Stratum mining pool traffic | `T1496` |
| `NDR-PROXY-01` | Botnet / residential proxy external fan-out ($\ge 25$ external destinations on non-standard ports) | `T1090` |
| `NDR-CORR-01` | Cross-source kill-chain correlation (Suricata + Wazuh + DLP on same entity) | `T1041` |

## Live DFIR Triage, Anti-Ransomware Canaries & ISO/IEC 27037 Bundle (`v1.1.0`)
```bash
# Deploy opt-in synthetic decoy canaries & initialize SHA-256 + Shannon entropy FIM baseline
aegis-open fim init --name critical-docs --paths ./docs --create-canaries
aegis-open fim check --name critical-docs --fail-on-change  # Detects T1486 zero-day ransomware entropy jump >= 7.5 bits/byte

# Run read-only DFIR triage (PE/ELF/Mach-O masquerading, Windows NTFS ADS, timestomping, anti-forensics & pre-ransomware)
aegis-open triage --paths ~/Downloads --out-json triage.json --fail-on-finding

# Seal evidence into an ISO/IEC 27037 .zip bundle (manifest.sha256 + chain_of_custody.json + autopsy_hashset.txt)
aegis-open forensic-bundle --case INC-2027-001 --artifacts audit.json hunt.json triage.json --out incident_bundle.zip
```

## Module 1 Audit Checks (`v0.4.0+`)
- **Windows (20 OS checks + software baseline):** Defender Real-Time Protection, Defender ASR Rules, Windows Firewall (Domain/Private/Public), SMBv1 disabled, Non-Default SMB Shares, Exposed `0.0.0.0` TCP Listeners, RDP + NLA, UAC (`EnableLUA`), PowerShell ExecutionPolicy, PowerShell Script Block Logging (Event ID 4104), Command-Line Process Auditing (Event ID 4688), Sysmon telemetry, LLMNR disabled, WDigest cleartext disabled, LSA Protection (`RunAsPPL`), Built-in Guest disabled, Local Administrators count, Startup Persistence (`Run`/`RunOnce`) review, BitLocker, and Installed Software Inventory (`Uninstall` Registry).
- **Linux (9 checks):** SSH `PermitRootLogin`, SSH `PasswordAuthentication`, Host Firewall (`ufw`), `/etc/shadow` permissions, exposed `0.0.0.0` listeners, ASLR (`randomize_va_space`), `ptrace_scope`, `unattended-upgrades`, and `auditd` status.
- **macOS (7 checks):** FileVault disk encryption, Application Firewall (`socketfilterfw`), System Integrity Protection (`csrutil`), Gatekeeper (`spctl`), Remote Login (SSH), Firewall Stealth Mode, and Automatic Software Updates.
- **Cross-Platform Offline Baseline + MITRE ATT&CK:** Maps findings to **CIS Controls**, **ISO/IEC 27001:2022**, **NIS2**, and **MITRE ATT&CK** without network access.

## License
Released under the [MIT License](./LICENSE).
