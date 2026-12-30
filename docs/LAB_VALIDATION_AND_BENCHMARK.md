# `aegis-open` — Real Lab Validation & Benchmark Protocol (Low-Footprint & Standard Hardware Friendly)

This guide defines a **reproducible, safe, isolated laboratory validation protocol** to benchmark `aegis-open` against real telemetry and controlled attack simulations. `aegis-open` itself runs on **any standard PC, laptop, server, or SBC (`< 256 MB` RAM)**; the optional VM scenarios below are staged so you never need more than 2 VMs running simultaneously.

> **Safety Rule:** Execute all simulations strictly inside isolated host-only/NAT lab networks you own. Never target production or third-party infrastructure.

---

## Staged Resource Plan (Standard Workstation / Laptop)

| Lab Phase | Active Machines | Est. RAM | Goal |
|---|---|---|---|
| **Phase 1 — Host Baseline** | Local Windows/Linux Host only (`0 VMs`) | `< 100 MB` | Validate `audit`, `harden`, `diff`, `fim`, `hunt` (Admin vs Non-Admin), `code-audit`, `report` |
| **Phase 2 — Sensor Calibration** | 1 VM: **Ubuntu Server + Suricata + Wazuh** | `4–6 GB` | Deploy `aegis-open` systemd timer/daemon (`MemoryMax=256M`) & learn baseline (`0% FP`) |
| **Phase 3 — Controlled Attack** | 2 VMs: **Kali Linux** → **Ubuntu Server (+ Suricata)** | `6–8 GB` | Trigger real `NDR-SCAN-01`, `NDR-BEACON-01`, `NDR-DNS-01`, `FIM`, `PERS-LNX-*`, `MEM-LNX-*` |
| **Phase 4 — Full Defense Loop** | Local Host + Saved Lab Artifacts (`0 VMs`) | `< 150 MB` | Consolidate 5 pillars into GRC HTML Dossier + SARIF + `soc-shield` + `fortigate-ioc-portal` |

---

## Phase 1: Local Host Verification (`0 VMs`)

```powershell
# 1. Posture Audit + Dry-Run Hardening + Diff
python -m aegis_open.cli audit --out-json "$env:TEMP\audit.json" --out-navigator "$env:TEMP\nav_audit.json"
python -m aegis_open.cli harden --out-script "$env:TEMP\hardening_plan.ps1"

# 2. Cryptographic FIM Tamper Test (isolated temp directory)
New-Item -ItemType Directory -Force "$env:TEMP\fim_lab" | Out-Null
"baseline=ok" | Set-Content "$env:TEMP\fim_lab\service.conf"
python -m aegis_open.cli fim init --name lab-test --paths "$env:TEMP\fim_lab"
"baseline=TAMPERED" | Set-Content "$env:TEMP\fim_lab\service.conf"
python -m aegis_open.cli fim check --name lab-test --out-json "$env:TEMP\fim.json" --fail-on-change
# Expected: Exit code 2, MODIFIED (CRITICAL, MITRE T1554) with Old & New SHA-256

# 3. Live Persistence & Volatile Memory Hunt (compare Standard PowerShell vs Administrator PowerShell)
python -m aegis_open.cli hunt --out-json "$env:TEMP\hunt.json"
# Expected: Blind spots explicitly disclosed; 0 hidden Access Denied failures

# 4. Unified GRC Executive Dossier (Offline HTML + SARIF 2.1.0)
python -m aegis_open.cli report --org "Lab Validation Org" --asset-tier workstation --handles-pii `
  --audit-json "$env:TEMP\audit.json" --fim-json "$env:TEMP\fim.json" --hunt-json "$env:TEMP\hunt.json" `
  --out-html "$env:TEMP\lab_dossier.html" --out-sarif "$env:TEMP\lab.sarif"
```

---

## Phase 2: Ubuntu Server + Suricata Baseline (`1 VM`)

On the Ubuntu Server VM (`suricata` writing to `/var/log/suricata/eve.json`):

```bash
# 1. Verify Linux Secure-by-Default Audit (9 checks)
python3 -m aegis_open.cli audit --out-json /tmp/ubuntu_audit.json

# 2. Learn 30-60 minutes of normal baseline traffic into SQLite WAL
python3 -m aegis_open.cli ndr --input /var/log/suricata/eve.json --incremental --learn

# 3. Verify 0% false positives on normal incremental traffic
python3 -m aegis_open.cli ndr --input /var/log/suricata/eve.json --incremental
```

---

## Phase 3: Controlled Lab Attack Validation (`2 VMs`: Kali → Ubuntu)

Start **Kali Linux** (2–3 GB RAM) and **Ubuntu Server + Suricata** (4 GB RAM) on the same isolated Host-Only lab subnet (e.g., `192.168.56.0/24`):

| Test ID | Controlled Lab Action | Expected `aegis-open` Detection | MITRE |
|---|---|---|---|
| **LAB-01** | From Kali: `nmap -sT -p 21,22,25,80,110,139,443,445,3306,8080 <UBUNTU_IP>` | `NDR-SCAN-01` (Port sweep $\ge 8$ ports in 300s) | `T1046` |
| **LAB-02** | From Ubuntu to Kali HTTP server: 6 periodic `curl` requests every `30s` | `NDR-BEACON-01` (Low inter-arrival CV $\le 0.25$) | `T1071` |
| **LAB-03** | From Ubuntu: 6 high-entropy DNS queries (`dig <random32hex>.lab.local`) | `NDR-DNS-01` (Shannon entropy $\ge 3.8$) | `T1071.004` |
| **LAB-04** | On Ubuntu: create harmless test SUID copy in `/tmp/suid_lab_test` (`chmod 4755`) | `PERS-LNX-SUID` (`CRITICAL`) via `aegis-open hunt` | `T1548.001` |
| **LAB-05** | On Ubuntu: run harmless Python script deleting its own temp binary while sleeping (`(deleted)` in `/proc/<pid>/exe`) | `MEM-LNX-MEMFD` (`CRITICAL`) via `aegis-open hunt` | `T1620` |
| **LAB-06** | Cleanup `/tmp/suid_lab_test` immediately after verification! | `hunt` returns to `0 findings` | — |

---

## Empirical Benchmark Record Template

Fill this table with your own observed lab measurements before tagging `v1.0.0`:

| Metric | Target | Observed Result (Lab Run) | Notes |
|---|---|---|---|
| **Host Audit Runtime (Windows/Linux)** | `< 10 s` | _TBD_ | Read-only local execution |
| **Live Memory Hunt Runtime (`VirtualQueryEx`)** | `< 5 s` | _TBD_ | Record scanned vs PPL-denied PIDs |
| **White-Box `code-audit` (60 files, 24 rules)** | `< 1 s` | `125.5 ms` (verified on Windows host) | 0 findings on hardened repos |
| **NDR Resident Memory (`--watch` daemon)** | `< 256 MB` | _TBD_ | `systemd MemoryMax=256M` |
| **False Positive Rate (Normal Baseline)** | `< 2%` | _TBD_ | After 30–60 min `--learn` window |
| **Lab Attack Detection Rate (LAB-01..05)** | `5 / 5` | _TBD_ | Verify with `--out-sarif` + HTML dossier |
