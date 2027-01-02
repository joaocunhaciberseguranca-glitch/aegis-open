# Changelog

All notable changes to `aegis-open` are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.3.0] - 2027-01-02 ("Hybrid IDS/IPS, Zero-Config Auto-Allowlist, 24/7 Monitoring & Web/Browser Hardening")
### Added
- **Zero-Config Dynamic Auto-Allowlist & User Exclusions (`aegis_open/allowlist.py`, `aegis-open allowlist`):**
  - Automatically discovers and protects local default gateway(s), OS-configured DNS resolvers, active SSH client IP, public DNS (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`), loopback, link-local, multicast, and RFC1918 LAN ranges — preventing accidental self-lockout for both everyday users and servers.
  - Filters benign everyday Office/browser temp files (`~$*`, `.tmp`, `.crdownload`, `.part`, `.DS_Store`, `Thumbs.db`) plus user-configured exclusions (`~/.aegis_open/allowlist.json`) in FIM scans.
- **Hybrid IDS/IPS Extension (`aegis_open/live_ids.py`, `aegis_open/ndr_engine.py`, `aegis_open/ips_engine.py`):**
  - **Zero-Suricata Host IDS (`aegis-open ndr --live`):** read-only native socket & auth-failure inspection across Windows, Linux, and macOS (zero packet drivers, zero core network imports).
  - **4 New IDS Detectors (now 14 total):** `NDR-DDOS-01` (inbound volumetric/L7 DoS flood, `T1498`), `NDR-BRUTE-01` (SSH/RDP/SMB/HTTP brute-force bursts, `T1110`), `NDR-LATERAL-01` (internal admin-port lateral fan-out, `T1021`), and `NDR-INTEL-01` (offline Threat-Intel `--ioc-feed` matching, `T1071`), plus `--profile personal|server`.
  - **Guarded IPS Orchestrator (`aegis-open ips`):** fail2ban-style dry-run containment with Auto-Allowlist protection, risk-score gate (`>= 80`), SQLite audit trail, guaranteed 1-step rollback (`--out-rollback`), and native generators for Windows Firewall, Linux `nftables` (with native TTL timeout) & `ufw`, macOS `pfctl`, and Suricata IPS (`aegis_drop.rules`).
- **Interactive HTML Dossier Opener (`aegis_open/cli.py`):**
  - Added `--open` / `--no-open` and an interactive TTY-only `[y/N]` prompt to open generated HTML dossiers in the OS default browser on `report` and `fleet-report` (never hangs in CI/pipes, zero `webbrowser`/network imports).
- **24/7 Continuous Monitoring Setup & Size-Capped Log Rotation (`aegis_open/ips_engine.py`, `aegis_open/notifier.py`):**
  - Added **`aegis-open monitor-setup`** dry-run generator for Windows Task Scheduler, macOS `launchd`, and Linux `systemd` (no repo clone needed for PyPI/Homebrew users).
  - Added automatic 5 MB log rotation (10 MB hard ceiling) on `alerts.jsonl` across `fim watch` and `sentinel`.
- **Core Hardening, Web/Cookie Security, Honeycreds & IAB Sentinel Deltas (Closes Issues `#1`–`#6`):**
  - `LNX-KRN-03`: Linux `net.ipv4.tcp_syncookies=1` anti-SYN flood check (`collectors.py`, `rules.py`).
  - `WIN-BRW-01` / `LNX-BRW-01` / `MAC-BRW-01`: cross-OS read-only managed browser `PasswordManagerEnabled` policy audit (never touches user profiles/cookies).
  - `code-audit` (**33 rules**): added `CFG-NGX-05` (`limit_req_zone` anti-L7 DDoS), `CFG-WEB-01` (insecure cookies missing `HttpOnly`/`Secure`), and `CFG-WEB-02` (missing `Content-Security-Policy`).
  - `fim`: added `00_aegis_honeycred_aws_env.txt` decoy honeycred canary (`--create-canaries`).
  - `sentinel`: tracks SQLite deltas of SSH `authorized_keys` (`SENT-SSH-DELTA-01`, `T1098.004`) and local privileged admin groups (`SENT-ADMIN-DELTA-01`, `T1136`).
  - Added **`docs/INTEGRATIONS.md`** (OWASP DefectDojo SARIF/SBOM, Wazuh `alerts.jsonl`, Suricata IPS & `aegis-ioc-portal`) and a dedicated **"After Install: 24/7 Continuous Monitoring"** section in `README.md`.

## [1.2.1] - 2027-01-02 ("Board Residual Risk Mapping, CISO Fleet HTML & 3-OS CI Matrix")
### Added
- **Board-Level Coverage Gaps & Blind Spots → Residual Risk Register (`aegis_open/grc_report.py`, `aegis_open/fleet_report.py`):**
  - Ties missing telemetry pillars (`audit`, `fim`, `hunt`, `ndr`, `triage`, `rbvm`) and unprivileged OS blind spots directly to concrete board-visible residual risk entries (`RISK-GAP-*`, `RISK-BLIND-*`) with MITRE ATT&CK exposure, ISO 27001 / NIS2 mapping, and quarterly ISMS review actions across HTML, JSON, Terminal, and Markdown dossiers.
- **CISO-Grade Enterprise Fleet HTML Dossier (`aegis_open/fleet_report.py`):**
  - Ships the upgraded multi-OS offline HTML Fleet Dossier (inline SVG resilience bar chart with 80% target threshold, consolidated ISO/IEC 27001 + NIS2 readiness matrix, deduplicated multi-host remediation roadmap, MITRE/IoC chips, and explicit blind-spot disclosure) to PyPI & GHCR.
- **Automated 3-OS CI Matrix (`.github/workflows/ci.yml`):**
  - Added automated `macos-latest` and `windows-latest` full unit test + live read-only CLI smoke jobs alongside Ubuntu Python 3.11/3.12/3.13, Ruff, Bandit, and SARIF dogfooding.

### Fixed
- **Fleet Report Scoring & Hunt Ingestion (`aegis_open/fleet_report.py`):** Eliminated double-penalization of audit warnings on top of `hardening_index` and fixed `hunt` JSON report classification (`checks_run`/`telemetry`).

## [1.2.0] - 2027-01-01 ("Enterprise Fleet, Anti-Ransomware FIM 2.0, Dwell-Time Sentinel & AI-Guard")
### Added
- **Anti-Ransomware FIM 2.0 & Continuous Personal/Enterprise Watch (`aegis_open/fim.py`, `aegis_open/notifier.py`):**
  - **Magic-Byte Header Integrity (`RANSOMWARE_HEADER_CORRUPTED`, `CRITICAL | T1486`):** tracks genuine structured/compressed file headers (`%PDF-`, `PK\x03\x04` for `.docx`/`.xlsx`/`.pptx`/`.zip`, JPEG, PNG, GIF, SQLite, Gzip) — catches full, *Intermittent/Partial*, *Header-Only*, and *Base64 Low-Entropy* ransomware encryption on already-compressed documents with zero false positives on normal document edits.
  - **Dual Shannon Entropy (Global + First-4KB Header):** defeats intermittent/header-only encryption on plain text/CSV/SQL files.
  - **Ransomware Burst & Extension/Note Correlation (`RANSOMWARE_BURST`):** detects mass deletions combined with encrypted extensions (`.locked`, `.enc`, `.akira`, etc.) or ransom notes.
  - **`aegis-open fim watch --notify --alert-log`:** continuous low-RAM watcher with deduplicated offline native OS notifications (Windows Toast, macOS Notification Center, Linux `notify-send`) for end users and append-only `alerts.jsonl` for SIEM/Wazuh ingestion.
- **Continuous Dwell-Time Reducer (`aegis_open/sentinel.py`, `aegis-open sentinel`):**
  - Multi-pillar background sweep (`triage` + `hunt` + `fim` + `ai-guard`) with SQLite delta deduplication (zero alert fatigue), native `--notify`, SIEM `--alert-log`, and **`--auto-bundle <dir>`** automatic ISO/IEC 27037 forensic evidence preservation on NEW CRITICAL signals — built to collapse attacker dwell time from ~260 days to minutes/seconds.
- **Deterministic AI & MCP Supervisor (`aegis_open/ai_guard.py`, `aegis-open ai-guard`):**
  - Practical, zero-LLM-hallucination "AI-Supervising-AI" guardrail (`< 15 MB` RAM, offline): audits MCP configs (`AI-MCP-01`: `0.0.0.0`, remote HTTP, unrestricted shell, plaintext env keys), exposed local LLM ports (`AI-SHADOW-01`: Ollama `:11434`, LM Studio `:1234`, Gradio `:7860`), exposed AI provider API keys (`AI-KEY-01`), hidden Unicode/Bidi & instruction-hijack Prompt Injection (`AI-INJ-01`), and deterministic AI agent tool-call audit logs (`--agent-log`, `AI-ACT-01`).
- **Initial Access Broker (IAB) & Living-off-the-Land (LOLBin) Host Triage (`aegis_open/dfir_triage.py`):**
  - Added `DFIR-SSH-01` (`T1098.004`: `~/.ssh/authorized_keys` forced-command persistence & weak private-key permissions), `DFIR-IAB-ADMIN-01` (`T1136`: excessive `sudo`/`wheel` members), and `DFIR-LOLBIN-01` (`T1218`: encoded PowerShell, `certutil`, `mshta`, `curl | sh`, `osascript` in shell history).
- **Enterprise Multi-Host Fleet Dossier & Cloud/IaC Rules (`aegis_open/fleet_report.py`, `aegis_open/code_audit.py`, `aegis_open/grc_report.py`):**
  - **`aegis-open fleet-report --inputs <dir>`:** consolidates Windows, Linux, and macOS JSON reports into one self-contained offline Enterprise Fleet Executive HTML Dossier.
  - Integrated **`--triage-json`** as the 6th pillar in `aegis-open report`.
  - Added Enterprise Linux support (`SELinux` `LNX-MAC-01`, `firewalld`/`nftables`, `dnf-automatic`, `rpm`/`apk` package inventory).
  - Added 5 Kubernetes & Terraform IaC rules (`CFG-K8S-01..03`, `CFG-TF-01..02` — now **30 rules** in `code-audit`).
  - Added one-click 24/7 personal & enterprise deploy installers (`deploy/install_personal_guard.ps1`, `deploy/install_personal_guard.sh`, `deploy/aegis-fim-watch.service`).

### Fixed & Calibrated (Empirical 3-OS Lab Findings)
- **macOS `MAC-SSH-01` Unprivileged Accuracy (`collectors.py`, `rules.py`):** Added strict `"remote login: on/off"` parsing + `netstat`/`launchctl` fallback so unprivileged macOS runs never emit a false `PASS` when SSH is active; added Passkeys/FIDO2 (`ed25519-sk`) guidance.
- **macOS `PERS-MAC-LAUNCH` Hypervisor Calibration (`rootkit_hunt.py`):** Calibrated clean VMware Tools `com.vmware.launchd.tools.plist` while still flagging any plist containing remote download/encoded execution payloads.
- **NDR Live Suricata Calibrations (`ndr_engine.py`):** Excluded ephemeral return ports (`>= 32768`) from `NDR-SCAN-01` to eliminate home/enterprise router return-traffic false positives, and fixed chronological `min..max` window calculation in `NDR-CORR-01`.
- **GRC `A.8.9` Hardening Threshold (`grc_report.py`):** Enforced `Hardening Index >= 80/100` for `ALIGNED` (`55-79` -> `PARTIAL`, `< 55` -> `AT_RISK`).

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
