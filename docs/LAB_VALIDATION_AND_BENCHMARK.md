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
| **Phase 4 — Full Defense Loop** | Local Host + Saved Lab Artifacts (`0 VMs`) | `< 150 MB` | Consolidate 5 pillars into GRC HTML Dossier + SARIF + `soc-shield` + `aegis-ioc-portal` |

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
| **LAB-05** | On Ubuntu: run harmless Python copy deleting its own temp binary while sleeping (`cp /usr/bin/python3 /tmp/ghost_lab && /tmp/ghost_lab -c "import time; time.sleep(60)" & sleep 1 && rm -f /tmp/ghost_lab`) | `MEM-LNX-MEMFD` (`CRITICAL`) via `aegis-open hunt` | `T1620` |
| **LAB-06** | Cleanup `/tmp/suid_lab_test` & `ghost_lab` immediately after verification! | `hunt` returns to `0 findings` | — |

---

## Empirical Benchmark Record (`v1.0.0` — Verified 2026-12-31)

Observed measurements recorded across **all 3 supported operating systems** — a real **Windows 11** host (`16 GB` RAM), an **Ubuntu 24.04 LTS** host running live **Suricata** (`eve.json`, `6,715` real events), a **macOS** lab host running stock Apple **Python 3.9.6** (zero Homebrew/dependencies), and a bare-metal **Kali Linux** host on an isolated LAN test segment (measured via GNU `/usr/bin/time -v`, BSD `/usr/bin/time -l`, and PowerShell `Measure-Command`):

| Metric | Target | Observed Result (Verified Lab Run) | Notes |
|---|---|---|---|
| **Windows 11 Host Audit (`audit`, 21/21 checks, 240 apps)** | `< 10 s` | **`5.27 s`** · **`0` SKIPPED** (`83/100 → 92/100` after hardening `diff`) | Externally corroborated by bare-metal Kali `nmap` (`139/445` confirmed `open → filtered` after `WIN-SMB-02` remediation) |
| **Windows Live Memory Hunt (`VirtualQueryEx`, 274 PIDs)** | `< 10 s` | **`7.04 s`** · **`274` PIDs scanned** · `109` JIT excluded · `19` PPL denied | Blind spots transparently disclosed; `0` hidden `Access Denied` failures; SHA-256 FIM tamper test (`T1554`) detected in **`< 0.5 s`** |
| **Linux Host Audit Peak RAM & Zero-Network (`audit`)** | `< 256 MB` / `0` sockets | **`29.9 MB` RSS (`30,604 KB`)** · **`0` sockets sent/recv** | Ubuntu 24.04 (82 packages checked; `90/100` index; unprivileged `ufw`/`auditd` honestly marked `SKIPPED`) |
| **Linux Live Memory & Rootkit Hunt (`sudo hunt`, 319 PIDs)** | `< 256 MB` / `< 5 s` CPU | **`6.7 MB` RSS (`6,872 KB`)** · **`0.22 s` CPU** · **`0` denied** | `319` PIDs scanned, `2` trusted `/usr/bin` GNOME JIT calibrated, `0` false positives after calibration |
| **macOS Host Audit (`audit`, stock Apple Python 3.9.6)** | `< 10 s` / `< 256 MB` | **`3.64 s`** · **`20.5 MB` RSS (`21,520,384 B`)** · **`0` messages sent/recv** | `4 PASS / 3 WARNINGS / 1 SKIPPED` (`55/100`); flagged `MAC-FV-01`, `MAC-FW-01`, and `SW-EOL-01` (`python==3.9.6`); SHA-256 FIM (`T1554`), CycloneDX 1.5 SBOM & GRC HTML/SARIF verified |
| **macOS Live Hunt (`hunt`, stock Apple Python 3.9.6, 395 PIDs)** | `< 10 s` / `< 256 MB` | **`2.34 s`** · **`15.4 MB` RSS (`16,191,488 B`)** · **`0` messages sent/recv** | `395` PIDs scanned; flagged `PERS-MAC-LAUNCH` plist; SIP/`task_for_pid` blind spot transparently disclosed |
| **White-Box `code-audit` (69 files, 24 rules)** | `< 1 s` | **`177.0 ms` – `491.9 ms`** | `0` findings across `aegis-open` & hardened sibling repositories |
| **Behavioral NDR Runtime & Peak RAM (Live Suricata `eve.json`)** | `< 256 MB` | **`6.7 MB` RSS (`6,840 KB`)** · **`0.12 s` CPU** (`3,564`–`6,715` events) | **`0` sockets**; `0%` skipped lines; `0` alerts on normal incremental post-`--learn` traffic |
| **Live Attack Detection (Kali → Ubuntu + Local Linux Host)** | High-signal real hits | **`PERS-LNX-SUID` (`/tmp/suid_lab_test`)**, **`MEM-LNX-MEMFD` (`/tmp/ghost_lab (deleted)`)**, **`NDR-SCAN-01` (10/10 Kali Nmap ports in 9s)**, **`NDR-DEST-01` (`c2-sim.lab.example:8443`)** | Verified clean return to **`0` findings** after `LAB-06` cleanup; consolidated into offline HTML GRC dossier + SARIF 2.1.0 |
| **Real-Traffic Calibrations Applied Before `v1.0.0`** | Minimize real-LAN FP | Excluded LAN multicast/broadcast (`239.255.255.250`, `224.0.0.252`, `ff02::fb`), standard OS connectivity checks (`connectivity-check.ubuntu.com`), Linux kernel-thread `ENOENT`, and trusted `/usr/bin` GNOME JITs | All 4 real-world calibrations locked in with automated regression unit tests |
