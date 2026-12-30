# Aegis Open-Source Cyber Defense Suite — Executive Architecture & Compliance Briefing (Board / CISO)

> **Executive Summary:** The Aegis Open-Source Cyber Defense Suite reduces attack surface, accelerates incident detection, and produces audit-ready technical evidence aligned with **ISO/IEC 27001:2022**, **NIS2 (Directive (EU) 2022/2555)**, **EU Cyber Resilience Act (CRA)**, and **GDPR** — running **100% on-prem, offline-first, zero-license, and privacy-by-design (`< 256 MB` RAM)** with mandatory **human-in-the-loop** approval before any containment action.

---

## 1. End-to-End Architecture Flowchart

```mermaid
flowchart LR
  subgraph L1["1. Telemetry & Shift-Left Sources"]
    direction TB
    SYS["sysmon-wazuh-lab (ProcessCreate, WMI, LSASS)"]
    DLP["endpoint-usb-dlp (USB DLP: NIF, IBAN, YARA)"]
    SUR["Suricata IDS/NSM (Switch SPAN / Mirror)"]
    DEV["Repositories & IaC (Docker, Nginx, SSH, Python)"]
  end

  subgraph L2["2. Offline Core Engine: aegis-open (Zero-Network Core)"]
    direction TB
    AUD["audit / harden / diff (OS Posture & Dry-Run Plans)"]
    RBVM["rbvm (CVSS + EPSS + CISA KEV + Asset Tier)"]
    FIM["fim (SHA-256 Cryptographic Integrity in SQLite)"]
    HUNT["hunt (Persistence, Rootkits & Live Memory RWX)"]
    NDR["ndr --watch (Welford Baselines, C2, Exfil, DNS)"]
    CODE["code-audit + GitHub Action + sbom (SARIF & CycloneDX)"]
  end

  subgraph L3["3. Governance, Safe AI & Human-in-the-Loop Containment"]
    direction TB
    GRC["report GRC (ISO 27001, NIS2, MaGMa, Offline HTML)"]
    SHIELD["soc-shield + Defensive MCP (PII Sanitization for AI)"]
    FGT["aegis-ioc-portal (Multi-Firewall 1-by-1 CLI & EDL)"]
    BOARD["Board / CISO / Auditors (Decisions, SLAs & Evidence)"]
  end

  SYS --> AUD
  SYS --> HUNT
  SYS --> NDR
  DLP --> NDR
  SUR --> NDR
  DEV --> CODE

  AUD --> GRC
  RBVM --> GRC
  FIM --> GRC
  HUNT --> GRC
  NDR --> GRC
  CODE --> GRC

  GRC --> BOARD
  NDR -->|"iocs.txt (Human Review)"| FGT
  GRC -->|"Sensitive Logs / Dossiers"| SHIELD
  SHIELD -->|"Sanitized Context"| BOARD
```

---

## 2. Five-Stage Operational Workflow

1. **Shift-Left Prevention (`code-audit` + GitHub Action + `sbom`):** Audits `Dockerfile`, `docker-compose`, `Nginx`, `SSH`, CI workflows, secrets, OWASP account enumeration, and Python AST SAST before deployment, emitting **SARIF 2.1.0** and **CycloneDX 1.5 SBOMs**.
2. **Continuous Posture & Risk-Based Prioritization (`audit` + `harden` + `rbvm`):** Scores Windows/Linux/macOS endpoints (`0–100` Hardening Index) read-only, generates commented dry-run scripts with rollback, and prioritizes real-world risk via **CVSS + EPSS + CISA KEV + Asset Context (`P0–P3`)**.
3. **Zero-Day, Fileless & Behavioral Detection (`fim` + `hunt` + `ndr`):** Combines cryptographic `SHA-256` file integrity, live volatile memory inspection (`VirtualQueryEx` / `/proc`), persistence/rootkit hunting with explicit privilege blind-spot disclosure, and 24/7 behavioral NDR (`< 256 MB` RAM) correlating Suricata, Wazuh, and USB DLP.
4. **Privacy-Preserving AI (`soc-shield` + Defensive MCP):** Allows local (Ollama) or cloud LLMs to assist SOC triage over local read-only `stdio` MCP while automatically redacting hostnames, OS usernames, private IPs, emails, IBANs, and tokens — preventing corporate data exfiltration.
5. **Human-in-the-Loop Containment & Executive Reporting (`aegis-ioc-portal` + `report`):** Exports validated IoCs to the vendor-agnostic `aegis-ioc-portal` (1-by-1 CLI exporters for 8+ firewall platforms + opt-in authenticated EDL feeds) and compiles an offline HTML Executive Dossier with auto-fit SVG correlation graph, ISO 27001 / NIS2 readiness matrix, MaGMa 4-layer maturity summary, and 72h/30d/90d remediation roadmap.

---

## 3. Regulatory Alignment & Certification Pathway (Honest Legal Positioning)

> **Important Regulatory Distinction:** **ISO/IEC 27001** certifies an *organization's* Information Security Management System (ISMS), and **NIS2** regulates *essential/important entities* — neither certifies standalone software tools. `aegis-open` is accurately positioned as an **ISO/IEC 27001:2022 & NIS2 Compliance-Enabling Security Platform**.

### Legitimate Attestation & Product Certification Roadmap
1. **OpenSSF Best Practices Badge (Immediate / Free):** Linux Foundation security benchmark for open-source software (`SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, automated SAST/tests, reproducible builds).
2. **EU Cyber Resilience Act (CRA — Reg. (EU) 2024/2847):** Supported natively via CycloneDX 1.5 SBOM generation (`aegis-open sbom`), Coordinated Vulnerability Disclosure (`SECURITY.md`), zero-dependency secure-by-default design, and RBVM/KEV prioritization.
3. **EUCC (Common Criteria — ISO/IEC 15408, ENISA / National Authorities):** The official EU product-level cybersecurity certification scheme for security software if formal product certification is pursued commercially.
4. **Organizational ISO/IEC 27001:2022 ISMS Certification:** Certifies the maintaining organization's SDLC, CI/CD, and governance via an accredited certification body, paired with independent third-party penetration testing / compliance attestation letters.

### NIS2 Art. 21(2) & ISO/IEC 27001:2022 Control Evidence Mapping

| NIS2 Art. 21(2) Requirement | ISO/IEC 27001:2022 | Technical Evidence Produced |
|---|---|---|
| **(a)** Risk analysis & system security | `A.5.7`, `A.8.9`, `A.8.20` | `aegis-open audit`, `harden`, `report` (GRC Dossier) |
| **(b)** Incident handling & detection | `A.8.15`, `A.8.16`, `A.5.24` | `aegis-open ndr --watch`, `hunt`, `sysmon-wazuh-lab` |
| **(d)** Supply-chain security | `A.5.19`, `A.8.25` | `aegis-open code-audit` (GitHub Action + SARIF), `sbom` (CycloneDX 1.5) |
| **(e)** Vulnerability handling | `A.8.8` | `aegis-open rbvm` (CVSS + EPSS + CISA KEV + Asset Tier) |
| **(f)** Effectiveness assessment | `A.5.35`, `A.8.34` | `aegis-open diff --fail-on-regression`, ATT&CK Navigator, MaGMa |
| **(h)** Cryptography & integrity | `A.8.24` | `aegis-open fim` (SHA-256), `WIN-ENC-01`, `soc-shield` (AES-256-GCM) |
| **GDPR (Art. 5 & 32)** Data minimization | `A.5.34`, `A.8.11` | `soc-shield`, `aegis_mcp_server.py` sanitization, `endpoint-usb-dlp` |
