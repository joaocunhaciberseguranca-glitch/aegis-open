# `aegis-open` — Master Strategic Roadmap (Threat-Informed Open Cyber Defense)

**Vision:** Build an ambitious, modular, transparent, and free **on-prem cyber defense platform** that unifies posture hardening, risk-based vulnerability management, file/system integrity, behavioral NDR, deception, and GRC — powered by open global threat intelligence and verifiable human-in-the-loop engineering.

> **Honest Engineering Principle:** No single team should try to reinvent signed kernel AV drivers or packet capture engines from scratch. Instead, `aegis-open` achieves world-class defensive depth by **orchestrating proven open standards and engines** (`MITRE ATT&CK`, `DeTT&CT`, `CIS`, `OSV`, `EPSS`, `CISA KEV`, `Sigma`, `YARA`, `LOLBAS`, `GTFOBins`, `Suricata`, `Wazuh`, `Sysmon`) under one lightweight, privacy-preserving, auditable brain.

---

## Completed Foundation (`v0.1.0` – `v0.3.0`)
- **`v0.1.0` – `v0.2.0` (Module 1 — Secure-by-Default Auditor):** 21 Windows checks + Linux + macOS, Hardening Index (0–100), dry-run hardening scripts (`.ps1`/`.sh`), SQLite WAL history, posture `diff`, MITRE ATT&CK / CIS / ISO 27001 / NIS2 mapping.
- **`v0.3.0` (Module 2 — Lightweight Behavioral NDR):** Suricata `eve.json` + Wazuh + USB DLP parsers, SQLite Welford baselines, 6 explainable detectors (C2 beaconing, outbound exfiltration, DNS tunneling/DGA, rare destinations, internal scans, cross-source kill-chain correlation), 24/7 `--watch` incremental mode with `logrotate`, Docker & `systemd`.

---

## Ambitious Multi-Phase Roadmap (`v0.4.0` → `v1.0.0`)

### Phase A (`v0.4.0`) — Risk-Based Vulnerability Management (RBVM) & ATT&CK Navigator
- **Multi-Source Open Intel Sync (`aegis intel sync`, opt-in):** caches **CISA KEV**, **FIRST.org EPSS**, and **OSV.dev** locally (core remains zero-network by default).
- **Asset-Aware Risk Prioritization:** combines `CVSS + EPSS + CISA KEV + Asset Context (Tier 0 / Internet-Facing / Workstation)` into clear `P0–P3` SLAs.
- **Automatic DeTT&CT / MITRE ATT&CK Navigator Export (`--out-navigator layer.json`):** colors techniques green/yellow/red based on empirical audit + RBVM + NDR evidence.
- **Deep Linux & macOS Parity + `diff --fail-on-regression` + Rollback Commands** in `harden`.

### Phase B (`v0.5.0`) — File Integrity (`SHA-256`), Rootkit Hygiene & Persistence Hunting
- **Cryptographic File Integrity Baseline (`aegis fim`):** computes `SHA-256` hashes + file metadata + Authenticode/ELF signature status for critical OS binaries and directories, storing immutable baselines in SQLite and alerting on unexpected modification.
- **Persistence & Rootkit Anomaly Detection (User-Space Cross-View):**
  - Audits Windows scheduled tasks, services, WMI event subscriptions, unsigned kernel drivers (`driverquery` / `WinVerifyTrust`), and `Run`/`RunOnce` keys.
  - Audits Linux `ld.so.preload`, unexpected kernel modules (`/proc/modules` vs `lsmod`), SUID/SGID drift, and `systemd`/`cron` persistence.
  - **Safe Response Principle:** never attempts unsafe in-place kernel rootkit removal from user-space; instead triggers high-confidence alerts, forensic evidence capture, isolation playbooks, and clean-image rebuild guidance.

### Phase C (`v0.6.0`) — Threat-Informed Defense & Defensive Deception ("Using Attacker TTPs Against Attackers")
- **LOLBAS & GTFOBins Guardrails:** detects abuse patterns of dual-use binaries (`certutil`, `mshta`, `rundll32`, `bitsadmin`, `curl|sh`) across telemetry and recommends targeted application control / ASR rules.
- **Ransomware & Intrusion Canary Files (`aegis canary` — Defensive Deception):** places harmless decoy files in monitored paths (never interfering with real work); any read/modify/encrypt attempt triggers an instant `CRITICAL` alert (`0%` normal-user touch rate = near-zero false positives, effective even against unknown zero-day ransomware!).
- **Purple-Team Validation Harness (Safe Simulations Only):** benign, non-destructive verification tests (inspired by Atomic Red Team concepts) that confirm whether your own defenses (`Sysmon`, `Wazuh`, `aegis ndr`, `fim`) actually detect simulated TTPs.

### Phase D (`v0.7.0`) — Automated System Discovery & Risk-Driven GRC Engine
- **System Profiling & Risk Assessment:** combines live `audit` + `fim` inventory with business CID valuation (`ISO/IEC 27005` & `CNCS 5x5`) to auto-generate per-system Risk Registers, ISO/IEC 27001:2022 Annex A Statements of Applicability (SoA), and tailored control implementation plans.

### Phase E (`v1.0.0`) — Unified Local Web Console, Privacy Gateway & Ecosystem Integration
- **Hardened Local Web UI (`127.0.0.1` + Reverse Proxy TLS/SSO for teams):** unified dashboard for `audit`, `harden`, `diff`, `rbvm`, `fim`, `ndr`, and `grc`.
- **Native `soc-shield` Privacy Gateway:** guarantees zero sensitive data leakage before optional local LLM (Ollama) or anonymized cloud AI assistance.
- **Closed-Loop Human-in-the-Loop Connectors:** verified handoff to `fortigate-ioc-portal`, Wazuh XML / Sigma rules, and TheHive/MISP.
- **Full DevSecOps Maturity:** `pytest` + coverage, `bandit`, `pip-audit`, `ruff`, `gitleaks`, SonarCloud Quality Gate, and OWASP ZAP DAST against the Web UI.
