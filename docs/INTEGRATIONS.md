# `aegis-open` Integration Guide (OWASP DefectDojo, Wazuh, Suricata IPS & Aegis IoC Portal)

This guide shows how to connect **`aegis-open`** into existing Blue Team, SOC, and DevSecOps pipelines with zero cloud lock-in and strictly sanitized examples (`192.0.2.0/24`, `example.org`).

---

## 1. OWASP DefectDojo (SARIF 2.1.0 + CycloneDX 1.5 SBOM)

Generate standardized SARIF 2.1.0 findings and CycloneDX 1.5 SBOM offline:

```bash
# 1. Unified GRC + Audit + Hunt + NDR SARIF 2.1.0
aegis-open report --org "Example Corp" --out-sarif aegis_findings.sarif --no-open

# 2. White-box Config/IaC/Web Cookies/Nginx SARIF 2.1.0
aegis-open code-audit --path . --out-sarif aegis_code_audit.sarif

# 3. CycloneDX 1.5 SBOM (host or project)
aegis-open sbom --project . --out-json aegis_sbom.cdx.json
```

### Upload to DefectDojo (UI or API v2)
- **DefectDojo UI:** Engagement → **Import Scan Results** → Scan Type: **`SARIF`** (upload `aegis_findings.sarif` / `aegis_code_audit.sarif`) and **`CycloneDX Scan`** (upload `aegis_sbom.cdx.json`).
- **DefectDojo REST API v2:**
  ```bash
  curl -X POST "https://defectdojo.example.org/api/v2/import-scan/" \
    -H "Authorization: Token ${DEFECTDOJO_API_TOKEN}" \
    -F "engagement=1" \
    -F "scan_type=SARIF" \
    -F "file=@aegis_findings.sarif"
  ```

---

## 2. Wazuh SIEM (24/7 Size-Capped NDJSON Alert Ingestion)

`aegis-open fim watch --alert-log` and `aegis-open sentinel --alert-log` write deduplicated, size-capped NDJSON alerts (automatic 5 MB rotation × 2 = **10 MB hard disk ceiling**).

1. Start continuous monitoring with structured alert logging:
   ```bash
   aegis-open sentinel --fim-baseline host-guard --interval 300 \
     --alert-log /var/log/aegis-open/alerts.jsonl \
     --auto-bundle /var/lib/aegis-open/forensic_auto
   ```
2. Add a JSON `<localfile>` block to `/var/ossec/etc/ossec.conf` on the Wazuh agent:
   ```xml
   <localfile>
     <log_format>json</log_format>
     <location>/var/log/aegis-open/alerts.jsonl</location>
   </localfile>
   ```
3. Restart the Wazuh agent (`sudo systemctl restart wazuh-agent`). Every NEW `aegis-open` alert appears in Wazuh with `source`, `pillar`, `rule_id`, `severity`, `mitre`, and `detail` fields.

---

## 3. Suricata IDS/IPS Partnership (`ndr` + `aegis-open ips`)

`aegis-open` is designed to **partner with Suricata** (never replace kernel-speed packet inspection):
- **Suricata** inspects packets at line rate (`AF_PACKET`/`eBPF`) and writes `/var/log/suricata/eve.json`.
- **`aegis-open ndr`** reads `eve.json` incrementally (SQLite byte-offset bookmarks, `logrotate`-safe), runs **14 behavioral + offline Threat-Intel detectors**, and writes compact JSON/IoCs.
- **`aegis-open ips`** generates allowlist-protected, rollback-backed containment scripts and **Suricata IPS `drop` rules**:

```bash
# 1. Analyze Suricata eve.json with optional offline Threat-Intel feed
aegis-open ndr --input /var/log/suricata/eve.json \
  --protected-domains example.org \
  --ioc-feed /etc/aegis/offline_feodo_ips.txt \
  --out-json /tmp/ndr.json \
  --out-iocs /tmp/iocs.txt

# 2. Generate guarded IPS containment + mandatory rollback + Suricata drop rules (dry-run!)
aegis-open ips --ndr-json /tmp/ndr.json \
  --target linux-nft --ttl 60 \
  --out-script /tmp/ips_block.sh \
  --out-rollback /tmp/ips_rollback.sh \
  --out-suricata /etc/suricata/rules/aegis_drop.rules
```

---

## 4. Perimeter Firewalls via `aegis-ioc-portal`

Import `/tmp/iocs.txt` directly into **[aegis-ioc-portal](https://github.com/joaocunhaciberseguranca-glitch/aegis-ioc-portal)** for human-in-the-loop approval and vendor-agnostic CLI block exports (**FortiGate, Palo Alto, Cisco ASA, MikroTik, OPNsense, nftables, Windows Firewall**).

> **Required Permissions & Boundaries:** Reading `/var/log/suricata/eve.json`, `/var/log/auth.log`, or Windows Security Event Logs (`4625`/`1102`) requires elevated privileges (`sudo`/Administrator). Applying firewall scripts requires explicit human review; Auto-Allowlist always protects loopback, default gateway, OS DNS resolvers, public DNS, and active SSH sessions.
