# Changelog

All notable changes to `aegis-open` are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.1.1] - 2027-01-01 (macOS Python 3.9, Fat Mach-O & CodeQL Hotfix)
### Fixed
- **macOS OS-Family Detection in DFIR Triage (`aegis_open/dfir_triage.py`):** Fixed `"win" in "darwin"` substring collision that misclassified macOS hosts as `windows` in `aegis-open triage` and `forensic-bundle`; added `_detect_os_family()` using strict prefix/exact checks.
- **macOS Universal ("Fat") Mach-O Detection (`aegis_open/dfir_triage.py`):** Extended `DFIR-MAGIC-01` (`detect_executable_magic`) to detect macOS Universal/Fat Mach-O binaries (`0xCAFEBABE` / `0xCAFEBABF` with bounded `1 <= nfat_arch <= 20`, avoiding false positives on Java `.class` files).
- **Stock Apple macOS Python 3.9 Compatibility (`aegis_open/fim.py`, `aegis_open/cli.py`):** Replaced Python 3.10+ `Path.write_text(..., newline="\n")` calls in `deploy_deception_canaries` and `harden --out-script` with `open(..., encoding="utf-8", newline="\n")` so all commands run natively on stock macOS Python 3.9.6.
- **Strict Domain/Subdomain Matching (`aegis_open/ndr_engine.py`):** Replaced substring checks for Discord webhook and mining pool domains with strict exact/subdomain matching (`_domain_matches`), eliminating CodeQL `py/incomplete-url-substring-sanitization` alerts and substring false positives.

## [1.1.0] - 2027-01-01 ("Anti-CaaS & DFIR Triage")
### Added
- **Anti-Cybercrime-as-a-Service (CaaS) Behavioral NDR Detectors (`aegis_open/ndr_engine.py`, now 10 detectors):**
  - `NDR-STEALER-01` (`CRITICAL | T1567`): Infostealer-as-a-Service C2/exfiltration channels (`api.telegram.org`, Discord webhook uploads, drop sites).
  - `NDR-TYPO-01` (`HIGH | T1583.001`): Phishing-as-a-Service / AiTM Punycode homoglyphs (`xn--`) and bounded Levenshtein typosquatting against `--protected-domains`.
  - `NDR-CRYPTO-01` (`HIGH | T1496`): Cryptojacking / Stratum mining pools.
  - `NDR-PROXY-01` (`HIGH | T1090`): Botnet / residential proxy external fan-out abuse.
- **Zero-Day Anti-Ransomware Entropy & Deception Canaries (`aegis_open/fim.py`):**
  - Streaming Shannon entropy tracking in FIM (`RANSOMWARE_ENTROPY`, `CRITICAL | T1486` when low-entropy files jump to `>= 7.5` bits/byte upon modification).
  - Opt-in synthetic decoy files via `aegis-open fim init --create-canaries` to trip ransomware & infostealers immediately.
- **Live DFIR Triage & ISO/IEC 27037 Forensic Bundle (`aegis_open/dfir_triage.py`, `aegis-open triage` & `aegis-open forensic-bundle`):**
  - Detects executable magic-bytes masquerading (`DFIR-MAGIC-01`, PE/ELF/Mach-O behind doc/image extensions, `T1036`), Windows NTFS Alternate Data Streams (`DFIR-ADS-01`, `T1564.004`), future timestomping (`DFIR-TIME-01`, `T1070.006`), pre-ransomware Shadow Copy deletion commands & Event Log clearing (`DFIR-PRERANSOM-01`, `DFIR-ANTIFOR-01`, `T1490`/`T1070`), and extra `UID 0` accounts (`DFIR-UID0-01`, `T1136`).
  - Seals evidence into an ISO/IEC 27037 `.zip` archive with `manifest.sha256`, `chain_of_custody.json`, and `autopsy_hashset.txt` for Autopsy / NIS2 24h-72h incident reporting.
- **Phishing-Resistant MFA (Passkeys / FIDO2) & CI Least-Privilege Rule (`CFG-CI-03`):**
  - Updated `WIN-RDP-01` and `LNX-SSH-02` recommendations to promote Passkeys / FIDO2 (`ed25519-sk`, Windows Hello TPM) against IABs and AiTM phishing.
  - Added `CFG-CI-03` (`CWE-275`, missing `permissions:` block in GitHub Actions) to `aegis_open/code_audit.py` (now 25 rules).

## [1.0.1] - 2027-01-01
### Added
- **Zero-Friction Distribution (PyPI + GHCR):** Published `aegis-open` on PyPI (`pip install aegis-open` / `pipx run aegis-open audit`) via credential-free GitHub OIDC Trusted Publishing and hardened non-root container images on GitHub Container Registry (`ghcr.io/joaocunhaciberseguranca-glitch/aegis-open`).
- **Supply-Chain Provenance & Checksums:** Automated release workflow (`.github/workflows/release.yml`) generates SLSA Build Provenance Attestations (Sigstore OIDC) for wheels, sdists, CycloneDX 1.5 SBOMs, `SHA256SUMS.txt`, and GHCR container digests.
- **CI Least-Privilege Hardening:** Added explicit `permissions: contents: read` in `.github/workflows/ci.yml` (`CWE-275` / CodeQL clean).

## [1.0.0] - 2026-12-31
### Added
- **Investigation-Scoped MCP Privacy (`aegis_open/mcp_privacy.py`, `deploy/aegis_mcp_server.py`):** Added `InvestigationSanitizerRegistry` and optional `investigation_id` across all 6 read-only MCP tools. Identical hosts, users, and private IPs correlate consistently across consecutive tool calls inside the same investigation using in-memory HMAC-SHA256 tokens (`[HOST_XXXXXX]`, `[USER_XXXXXX]`), while fresh ephemeral 128-bit CSPRNG salts guarantee zero cross-case linkability (and credentials stay irreversibly `[SECRET_REDACTED]`).
- **Purple Team & Pentest Retest Workflow (`docs/PURPLE_TEAM_AND_PENTEST_WORKFLOW.md`):** Documented 3-phase Baseline → Blue vs. Red Validation → Automated Retest (`diff`) workflow with drop-in SARIF 2.1.0 interoperability for FlawTrail, OWASP DefectDojo, GitHub Code Scanning, and MITRE ATT&CK Navigator.
- **Empirical 3-OS Lab Validation (`docs/LAB_VALIDATION_AND_BENCHMARK.md`):** Completed live lab validation across **Windows 11** (`5.27 s` audit, `7.04 s` VirtualQueryEx hunt, `83 → 92/100` hardened & Kali `nmap` corroborated), **Ubuntu 24.04 + live Suricata** (`6,715` events, `6.7 MB` RSS, `PERS-LNX-SUID`, `MEM-LNX-MEMFD`, `NDR-SCAN-01` 10/10 Kali ports, `NDR-DEST-01`), and **macOS** on stock Apple **Python 3.9.6** (`3.64 s` audit `20.5 MB` RSS, `2.34 s` hunt `15.4 MB` RSS, `395` PIDs, `0` core sockets).
- **Out-of-the-Box Python 3.9+ Compatibility (`requires-python = ">=3.9"`):** Replaced Python 3.11-only `datetime.UTC` and added stdlib fallback for `tomllib` in `sbom.py` so `aegis-open` runs natively on stock Apple macOS Python 3.9.6 with zero installation.

### Fixed & Calibrated (Real Lab Findings)
- **Behavioral NDR Multicast/Broadcast & OS Connectivity Calibration (`aegis_open/ndr_engine.py`):** Excluded LAN multicast/broadcast traffic (SSDP `239.255.255.250`, LLMNR `224.0.0.252`, IPv6 mDNS `ff02::fb`, `255.255.255.255`) from external C2/IoC classification and excluded standard OS connectivity-check domains (`connectivity-check.ubuntu.com`, `msftconnecttest.com`, `captive.apple.com`, etc.) from `NDR-BEACON-01`.
- **Linux Volatile Memory Calibration (`aegis_open/memory_hunt.py`):** Separated `PermissionError` from `FileNotFoundError` (`ENOENT` on Linux kernel threads) so `sudo hunt` reports `0` false denied PIDs, and calibrated trusted `/usr/bin`/`/usr/libexec` GNOME/GTK4 desktop JIT processes (`gnome-session-i`, `ptyxis`, `gnome-shell`, etc.) while keeping `/tmp`, `/home`, and `(deleted)` binaries strictly monitored.

## [0.9.0] - 2026-12-30 (v1.0 Release Candidate)
### Added
- **CycloneDX 1.5 SBOM Generator (`aegis_open/sbom.py`, `aegis-open sbom`):** Zero-dependency SBOM generation for local projects (`--project`) and monitored hosts (`--snapshot` / live) supporting EU CRA and NIS2 Art. 21(2)(d) supply-chain requirements.
- **OpenSSF Best Practices & EU CRA Governance:** Added `SECURITY.md` (Coordinated Vulnerability Disclosure), `CHANGELOG.md`, `CONTRIBUTING.md`, and `docs/EXECUTIVE_ARCHITECTURE_CISO_BOARD.md`.

## [0.8.0] - 2026-12-30
### Added
- **Reusable GitHub Action (`action.yml`):** Zero-dependency, shell-injection-safe composite Action for drop-in `code-audit` + SARIF 2.1.0 CI gating across any repository (dogfooded in `aegis-open` CI and deployed across the entire 5-repo Aegis defense ecosystem).
- **Lab Validation & Benchmark Protocol (`docs/LAB_VALIDATION_AND_BENCHMARK.md`):** Low-footprint empirical validation guide.
- **Ecosystem Architecture Mermaid Diagram** in `README.md`.

## [0.7.0] - 2026-12-30
### Added
- **White-Box Config, IaC & Python AST Auditor (`aegis_open/code_audit.py`, `aegis-open code-audit`):** 24 offline rules covering Dockerfiles, Docker Compose, Nginx, OpenSSH `sshd_config`, GitHub Actions CI, leaked secrets, OWASP account enumeration defense, and Python AST SAST (`eval`/`exec`, `pickle`/`yaml.load`, `shell=True`, `verify=False`, SQLi, `0.0.0.0`), with line-level SARIF 2.1.0 export.
- **Read-Only Privacy-Preserving Defensive MCP Server (`deploy/aegis_mcp_server.py` + `aegis_open/mcp_privacy.py`):** Pure-stdlib JSON-RPC 2.0 over `stdio`, strictly allowlisted read-only tools, automatic PII/hostname/IP/secret redaction enabled by default.

## [0.6.0] - 2026-12-30
### Added
- **Unified GRC Risk Assessment Dossier (`aegis_open/grc_report.py`, `aegis-open report`):** Consolidates all 5 pillars into a Composite Resilience Score, ISO/IEC 27001:2022 + NIS2 Art. 21(2) matrix, MaGMa 4-layer maturity summary, 72h/30d/90d roadmap, XSS-safe offline HTML report, and auto-fit inline SVG defensive pivot graph.
- **OASIS SARIF 2.1.0 Exporter (`aegis_open/sarif.py`):** Native `--out-sarif` support across `audit`, `fim`, `hunt`, `code-audit`, and `report`.

## [0.5.0] - 2026-12-30
### Added
- **Cryptographic File Integrity Monitoring (`aegis_open/fim.py`, `aegis-open fim`):** Streaming SHA-256 baselines in SQLite WAL with `--fail-on-change` and ATT&CK Navigator export.
- **Read-Only Persistence, Volatile Memory & Rootkit Hunter (`aegis_open/rootkit_hunt.py` + `aegis_open/memory_hunt.py`, `aegis-open hunt`):** Windows (`Run`/`RunOnce`, Scheduled Tasks, WMI `EventConsumer`, unsigned drivers, Win32 `VirtualQueryEx` private RWX memory, process masquerading, unbacked disk binaries, Office-to-shell spawns), Linux (`ld.so.preload`, writable-dir SUID, cron, `/proc/modules` vs `lsmod`, `memfd`/deleted binaries, `/proc/*/maps` RWX, `/proc` vs `ps` hidden PIDs), and macOS, with explicit privilege blind-spot disclosure.
- Upgraded CI to Node.js 24 (`actions/checkout@v6`, `actions/setup-python@v6`).

## [0.4.0] - 2026-12-30
### Added
- **RBVM Engine (`aegis_open/rbvm.py`):** CVSS + FIRST.org EPSS + CISA KEV + Asset Context (`P0–P3` SLAs) + opt-in `deploy/sync_threat_intel.py`.
- **MITRE ATT&CK / DeTT&CT Navigator Exporter (`aegis_open/navigator.py`).**
- Expanded Linux (9 checks) & macOS (7 checks) audits, hardening score-gain estimates & rollbacks, and `diff --fail-on-regression`.

## [0.3.0] - 2026-12-30
### Added
- **Module 2 — Lightweight Behavioral NDR (`ndr_models.py`, `ndr_parsers.py`, `ndr_baseline.py`, `ndr_engine.py`):** Suricata/Wazuh/USB-DLP ingestion, Welford online baselines, 6 behavioral detectors, 24/7 `--watch` incremental mode with `logrotate` safety, `Dockerfile`, `docker-compose.yml`, and hardened `systemd` units.

## [0.1.0 - 0.2.0] - 2026-12-29
### Added
- **Module 1 — Secure-by-Default Auditor:** Read-only Windows (21 checks), Linux, and macOS posture auditing, Hardening Index (0–100), SQLite WAL `history`, `diff`, and dry-run `harden` script generation.
