"""Unified GRC Risk Assessment (ISO 27001:2022, NIS2, MaGMa) & Self-Contained Offline HTML Dossier.

100% Python stdlib, zero network, zero external CSS/JS/fonts.
Consolidates evidence across all 5 aegis-open pillars (audit, rbvm, fim, hunt, ndr) into:
- Composite Cyber Resilience Score (0-100) & Risk Rating
- ISO/IEC 27001:2022 + NIS2 Art. 21(2) Control Readiness Matrix
- MaGMa 4-Layer Use-Case Maturity Summary (L1 Business Risk -> L4 Empirical Telemetry)
- Inline SVG Defensive Pivot / Kill-Chain Correlation Graph (XSS-safe via html.escape)
- Prioritized 72h / 30d / 90d Action Roadmap for auditors and leadership
"""

from __future__ import annotations

import html
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from . import __version__


@dataclass(frozen=True)
class ComplianceDomainStatus:
    domain_id: str
    iso27001: str
    nis2: str
    title: str
    passed: int
    gaps: int
    status: str  # ALIGNED | PARTIAL | AT_RISK | NOT_ASSESSED
    key_evidence: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class MaGMaLayerRow:
    l1_business_risk: str
    l2_threat_use_case: str
    l3_controls_and_rules: str
    l4_empirical_status: str
    mitre_techniques: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RoadmapAction:
    horizon: str  # IMMEDIATE (24-72h) | SHORT-TERM (30d) | MEDIUM-TERM (90d)
    priority: str  # CRITICAL | HIGH | MEDIUM
    source: str
    title: str
    action: str
    mapping: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ResidualRiskEntry:
    risk_id: str
    impact: str  # HIGH | MEDIUM
    gap_source: str
    residual_risk_entry: str
    mitre_exposure: str
    iso_nis2: str
    review_cadence: str
    closure_action: str
    affected_scope: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_PILLAR_RISK_CATALOG: tuple[tuple[str, str, str, str, str, str, str], ...] = (
    (
        "audit",
        "RISK-GAP-CFG",
        "HIGH",
        "Unverified OS Configuration & Hardening Drift",
        "T1021 / T1557 / T1003",
        "ISO 27001 A.8.9 | NIS2 Art. 21(2)(a)",
        "Run 'aegis-open audit' quarterly (or via CI/scheduled task) and track drift with 'diff'.",
    ),
    (
        "fim",
        "RISK-GAP-FIM",
        "HIGH",
        "Undetected Ransomware Encryption or Integrity Tampering",
        "T1486 / T1554",
        "ISO 27001 A.8.24 | NIS2 Art. 21(2)(h)",
        "Initialize SHA-256 + magic-byte header FIM baseline & canaries ('aegis-open fim init --create-canaries').",
    ),
    (
        "hunt",
        "RISK-GAP-MEM",
        "HIGH",
        "Unobserved Fileless / Volatile Memory & Persistence Threats",
        "T1055 / T1547 / T1053",
        "ISO 27001 A.8.7 | NIS2 Art. 21(2)(a)",
        "Run elevated 'aegis-open hunt' or 'sentinel' sweeps to inspect RWX memory and persistence points.",
    ),
    (
        "ndr",
        "RISK-GAP-NDR",
        "HIGH",
        "Unmonitored Perimeter / Lateral C2 & Data Exfiltration",
        "T1071 / T1041 / T1046",
        "ISO 27001 A.8.15 / A.8.20 | NIS2 Art. 21(2)(b)",
        "Ingest Suricata/Wazuh telemetry into 'aegis-open ndr' and review quarterly detection baselines.",
    ),
    (
        "triage",
        "RISK-GAP-DFIR",
        "MEDIUM",
        "Uninspected Masquerading Binaries, NTFS ADS & IAB Artifacts",
        "T1036 / T1564.004 / T1098.004",
        "ISO 27001 A.8.7 | NIS2 Art. 21(2)(b)",
        "Run 'aegis-open triage' on high-risk paths and seal evidence with 'forensic-bundle'.",
    ),
    (
        "rbvm",
        "RISK-GAP-VUL",
        "MEDIUM",
        "Unprioritized CISA KEV / High-EPSS Software Vulnerability Exposure",
        "T1190 / T1068",
        "ISO 27001 A.8.8 | NIS2 Art. 21(2)(e)",
        "Generate CycloneDX SBOM and score CVEs with 'aegis-open rbvm' (CVSS + EPSS + KEV).",
    ),
)


def map_coverage_gaps_to_residual_risk(
    *,
    loaded_pillars: set[str],
    blind_spots: list[str],
    scope_label: str,
    pillar_missing_hosts: dict[str, list[str]] | None = None,
) -> list[ResidualRiskEntry]:
    """Map telemetry coverage gaps & unprivileged blind spots to board-level residual risk entries."""
    entries: list[ResidualRiskEntry] = []
    cadence = "Quarterly (ISMS / Board Review)"

    for pillar, risk_id, impact, title, mitre, iso_nis2, action in _PILLAR_RISK_CATALOG:
        if pillar_missing_hosts is not None:
            missing = pillar_missing_hosts.get(pillar) or []
            if not missing:
                continue
            sample = ", ".join(missing[:4])
            if len(missing) > 4:
                sample += f" (+{len(missing) - 4} more)"
            scope = f"{len(missing)} host(s): {sample}"
        else:
            if pillar in loaded_pillars:
                continue
            scope = scope_label
        entries.append(
            ResidualRiskEntry(
                risk_id=risk_id,
                impact=impact,
                gap_source=f"Missing Data Source ({pillar})",
                residual_risk_entry=title,
                mitre_exposure=mitre,
                iso_nis2=iso_nis2,
                review_cadence=cadence,
                closure_action=action,
                affected_scope=scope,
            )
        )

    blind_buckets: dict[str, list[str]] = {}
    for bs in blind_spots:
        low = bs.lower()
        if any(k in low for k in ("event log", "1102", "104", "auditd", "syslog", "anti-forensic", "antifor")):
            bkey = "LOG"
        elif any(k in low for k in ("memory", "openprocess", "ppl", "sip", "kernel", "ptrace", "rwx", "wmi")):
            bkey = "MEM"
        elif any(k in low for k in ("bitlocker", "filevault", "screensaver", "firewall", "ssh", "audit:")):
            bkey = "CFG"
        else:
            bkey = "GEN"
        blind_buckets.setdefault(bkey, []).append(bs)

    blind_meta = {
        "LOG": (
            "RISK-BLIND-LOG",
            "HIGH",
            "Unmonitored Audit Log Clearing & Anti-Forensics",
            "T1070.001 / T1070.002",
            "ISO 27001 A.8.15 | NIS2 Art. 21(2)(b)",
            "Run scheduled elevated collection (Admin/root) and forward logs to an immutable SIEM.",
        ),
        "MEM": (
            "RISK-BLIND-MEM",
            "MEDIUM",
            "Kernel / Protected-Process (PPL/SIP) Memory Visibility Gap",
            "T1055 / T1014",
            "ISO 27001 A.8.7 | NIS2 Art. 21(2)(a)",
            "Pair user-space inspection with OS-native kernel defenses (Defender+ASR / SELinux / SIP) and review quarterly.",
        ),
        "CFG": (
            "RISK-BLIND-CFG",
            "MEDIUM",
            "Unverified Endpoint Hardening Control (Unprivileged Read)",
            "T1021 / T1005",
            "ISO 27001 A.8.9 / A.8.24 | NIS2 Art. 21(2)(h)",
            "Re-run 'aegis-open audit' with Administrator/root privileges or attach MDM/GPO attestation.",
        ),
        "GEN": (
            "RISK-BLIND-GEN",
            "MEDIUM",
            "Partial Sensor / Telemetry Coverage Gap",
            "TA0005",
            "ISO 27001 A.8.15 | NIS2 Art. 21(2)(b)",
            "Validate sensor privileges and record formal residual risk acceptance in quarterly ISMS review.",
        ),
    }

    for bkey, items in sorted(blind_buckets.items()):
        risk_id, impact, title, mitre, iso_nis2, action = blind_meta[bkey]
        preview = items[0][:90] + ("..." if len(items[0]) > 90 else "")
        scope = f"{len(items)} blind spot(s) — e.g. {preview}"
        entries.append(
            ResidualRiskEntry(
                risk_id=risk_id,
                impact=impact,
                gap_source="Unprivileged / OS Blind Spot",
                residual_risk_entry=title,
                mitre_exposure=mitre,
                iso_nis2=iso_nis2,
                review_cadence=cadence,
                closure_action=action,
                affected_scope=scope,
            )
        )

    impact_rank = {"HIGH": 0, "MEDIUM": 1}
    entries.sort(key=lambda r: (impact_rank.get(r.impact, 9), r.risk_id))
    return entries


@dataclass(frozen=True)
class GRCDossier:
    dossier_id: str
    timestamp_utc: str
    organization: str
    hostname_label: str
    os_family: str
    asset_tier: str
    internet_facing: bool
    handles_pii: bool
    pillars_loaded: list[str]
    resilience_score: int
    risk_level: str  # LOW | MODERATE | HIGH | CRITICAL
    hardening_index: int | None
    counts: dict[str, int]
    mitre_techniques: list[str]
    extracted_iocs: list[str]
    blind_spots: list[str]
    compliance_domains: list[ComplianceDomainStatus]
    magma_layers: list[MaGMaLayerRow]
    roadmap: list[RoadmapAction]
    pivot_edges: list[dict[str, str]]
    residual_risk_register: list[ResidualRiskEntry]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["compliance_domains"] = [d.to_dict() for d in self.compliance_domains]
        data["magma_layers"] = [m.to_dict() for m in self.magma_layers]
        data["roadmap"] = [r.to_dict() for r in self.roadmap]
        data["residual_risk_register"] = [r.to_dict() for r in self.residual_risk_register]
        return data


def _domain_state(passed: int, gaps: int) -> str:
    if passed == 0 and gaps == 0:
        return "NOT_ASSESSED"
    if gaps == 0:
        return "ALIGNED"
    if passed > 0:
        return "PARTIAL"
    return "AT_RISK"


def build_grc_dossier(
    *,
    organization: str = "Local Organization",
    asset_tier: str = "workstation",
    internet_facing: bool = False,
    handles_pii: bool = False,
    audit_dict: dict[str, Any] | None = None,
    rbvm_dict: dict[str, Any] | None = None,
    fim_dict: dict[str, Any] | None = None,
    hunt_dict: dict[str, Any] | None = None,
    ndr_dict: dict[str, Any] | None = None,
    triage_dict: dict[str, Any] | None = None,
) -> GRCDossier:
    """Consolidate evidence from all provided pillars into a GRC risk assessment dossier."""
    pillars: list[str] = []
    hostname = "UNKNOWN-HOST"
    os_family = "unknown"
    hardening_index: int | None = None

    if audit_dict:
        pillars.append("audit")
        hostname = str(audit_dict.get("hostname_label") or hostname)
        os_family = str(audit_dict.get("os_family") or os_family)
        if audit_dict.get("hardening_index") is not None:
            hardening_index = int(audit_dict["hardening_index"])
    if rbvm_dict:
        pillars.append("rbvm")
        if hostname == "UNKNOWN-HOST":
            hostname = str(rbvm_dict.get("hostname_label") or hostname)
    if fim_dict:
        pillars.append("fim")
    if hunt_dict:
        pillars.append("hunt")
        if hostname == "UNKNOWN-HOST":
            hostname = str(hunt_dict.get("hostname_label") or hostname)
        if os_family == "unknown":
            os_family = str(hunt_dict.get("os_family") or os_family)
    if ndr_dict:
        pillars.append("ndr")
    if triage_dict:
        pillars.append("triage")
        if hostname == "UNKNOWN-HOST":
            hostname = str(triage_dict.get("hostname_label") or hostname)
        if os_family == "unknown":
            os_family = str(triage_dict.get("os_family") or os_family)

    audit_findings = list((audit_dict or {}).get("findings") or [])
    rbvm_vulns = list((rbvm_dict or {}).get("vulnerabilities") or [])
    fim_changes = list((fim_dict or {}).get("changes") or [])
    hunt_findings = list((hunt_dict or {}).get("findings") or [])
    ndr_alerts = list((ndr_dict or {}).get("alerts") or [])
    triage_findings = list((triage_dict or {}).get("findings") or [])

    audit_warnings = [f for f in audit_findings if f.get("status") == "WARNING"]
    audit_suggestions = [f for f in audit_findings if f.get("status") == "SUGGESTION"]
    audit_passes = [f for f in audit_findings if f.get("status") == "PASS"]
    audit_skipped = [f for f in audit_findings if f.get("status") == "SKIPPED"]

    p0_vulns = [v for v in rbvm_vulns if v.get("priority") == "P0"]
    p1_vulns = [v for v in rbvm_vulns if v.get("priority") == "P1"]
    crit_hunt = [h for h in hunt_findings if str(h.get("severity")).lower() == "critical"]
    crit_fim = [c for c in fim_changes if str(c.get("severity")).lower() == "critical"]
    crit_triage = [t for t in triage_findings if str(t.get("severity")).lower() == "critical"]
    high_ndr = [a for a in ndr_alerts if str(a.get("severity")).lower() in {"critical", "high"}]

    counts = {
        "audit_pass": len(audit_passes),
        "audit_warnings": len(audit_warnings),
        "audit_suggestions": len(audit_suggestions),
        "rbvm_total": len(rbvm_vulns),
        "rbvm_p0": len(p0_vulns),
        "rbvm_p1": len(p1_vulns),
        "fim_changes": len(fim_changes),
        "hunt_findings": len(hunt_findings),
        "ndr_alerts": len(ndr_alerts),
        "triage_findings": len(triage_findings),
    }

    # Collect unique MITRE ATT&CK technique IDs AND exact pillar -> target provenance edges
    mitre_set: set[str] = set()
    edge_seen: set[tuple[str, str, str]] = set()
    pivot_edges: list[dict[str, str]] = []

    def _add_edge(pillar: str, kind: str, target: str) -> None:
        key = (pillar, kind, target)
        if target and key not in edge_seen:
            edge_seen.add(key)
            pivot_edges.append({"pillar": pillar, "kind": kind, "target": target})

    for f in audit_warnings + audit_suggestions:
        if f.get("mitre"):
            tid = str(f["mitre"]).upper()
            mitre_set.add(tid)
            _add_edge("audit", "MITRE", tid)
    for c in fim_changes:
        if c.get("mitre"):
            tid = str(c["mitre"]).upper()
            mitre_set.add(tid)
            _add_edge("fim", "MITRE", tid)
    for h in hunt_findings:
        if h.get("mitre"):
            tid = str(h["mitre"]).upper()
            mitre_set.add(tid)
            _add_edge("hunt", "MITRE", tid)
    for a in ndr_alerts:
        if a.get("mitre"):
            tid = str(a["mitre"]).upper()
            mitre_set.add(tid)
            _add_edge("ndr", "MITRE", tid)
    for t in triage_findings:
        if t.get("mitre"):
            tid = str(t["mitre"]).upper()
            mitre_set.add(tid)
            _add_edge("triage", "MITRE", tid)
    for v in p0_vulns + p1_vulns:
        cve = str(v.get("cve") or "")
        if cve:
            _add_edge("rbvm", "CVE", cve)

    extracted_iocs = sorted({str(x) for x in ((ndr_dict or {}).get("extracted_iocs") or []) if x})
    for ioc in extracted_iocs:
        _add_edge("ndr", "IoC", ioc)

    blind_spots: list[str] = []
    for sk in audit_skipped:
        blind_spots.append(f"[AUDIT:{sk.get('check_id')}] {sk.get('detail', 'Skipped / unprivileged')}")
    for sk in (hunt_dict or {}).get("skipped_checks") or []:
        blind_spots.append(f"[HUNT] {sk}")
    for sk in (triage_dict or {}).get("skipped_checks") or []:
        blind_spots.append(f"[TRIAGE] {sk}")

    # Compute transparent Composite Cyber Resilience Score (0-100)
    score = hardening_index if hardening_index is not None else 100
    score -= min(35, len(p0_vulns) * 20 + len(p1_vulns) * 8)
    score -= min(30, len(crit_fim) * 18 + (len(fim_changes) - len(crit_fim)) * 8)
    score -= min(40, len(crit_hunt) * 22 + (len(hunt_findings) - len(crit_hunt)) * 10)
    score -= min(35, len(high_ndr) * 14 + (len(ndr_alerts) - len(high_ndr)) * 5)
    score -= min(35, len(crit_triage) * 18 + (len(triage_findings) - len(crit_triage)) * 8)
    if asset_tier == "tier0" and (p0_vulns or crit_hunt or high_ndr or crit_triage):
        score -= 5
    if internet_facing and (p0_vulns or audit_warnings):
        score -= 5
    resilience_score = max(0, min(100, int(score)))

    if resilience_score < 45 or crit_hunt or crit_fim or crit_triage or p0_vulns:
        risk_level = "CRITICAL"
    elif resilience_score < 70 or high_ndr or len(audit_warnings) >= 2 or triage_findings:
        risk_level = "HIGH"
    elif resilience_score < 88 or audit_warnings or audit_suggestions or p1_vulns:
        risk_level = "MODERATE"
    else:
        risk_level = "LOW"

    # ISO/IEC 27001:2022 + NIS2 Art. 21(2) Readiness Matrix
    def _audit_match(iso_prefixes: tuple[str, ...]) -> tuple[int, int]:
        p = sum(1 for f in audit_passes if any(str(f.get("iso27001", "")).startswith(px) for px in iso_prefixes))
        g = sum(
            1
            for f in audit_warnings + audit_suggestions
            if any(str(f.get("iso27001", "")).startswith(px) for px in iso_prefixes)
        )
        return p, g

    p_mal, g_mal = _audit_match(("A.8.7",))
    g_mal += len(hunt_findings) + len(triage_findings)
    if hunt_dict and not hunt_findings:
        p_mal += 1
    if triage_dict and not triage_findings:
        p_mal += 1

    p_vul, g_vul = _audit_match(("A.8.8",))
    g_vul += len(p0_vulns) + len(p1_vulns)
    if rbvm_dict and not (p0_vulns or p1_vulns):
        p_vul += 1

    p_cfg, g_cfg = _audit_match(("A.8.9", "A.8.5", "A.5.15"))
    cfg_status = _domain_state(p_cfg, g_cfg)
    if hardening_index is not None:
        if hardening_index < 55:
            cfg_status = "AT_RISK"
        elif hardening_index < 80 and cfg_status == "ALIGNED":
            cfg_status = "PARTIAL"

    p_log, g_log = _audit_match(("A.8.15",))
    g_log += len(ndr_alerts)
    if ndr_dict and not ndr_alerts:
        p_log += 1

    p_net, g_net = _audit_match(("A.8.20",))
    g_net += sum(1 for a in ndr_alerts if a.get("rule_id") in {"NDR-SCAN-01", "NDR-BEACON-01", "NDR-DNS-01"})

    p_cry, g_cry = _audit_match(("A.8.24",))
    g_cry += len(fim_changes)
    if fim_dict and not fim_changes:
        p_cry += 1

    compliance_domains = [
        ComplianceDomainStatus(
            domain_id="GRC-MAL",
            iso27001="A.8.7",
            nis2="Art. 21(2)(a)",
            title="Malware Defense, Persistence, DFIR Triage & Volatile Memory",
            passed=p_mal,
            gaps=g_mal,
            status=_domain_state(p_mal, g_mal),
            key_evidence=f"{len(hunt_findings)} hunt, {len(triage_findings)} DFIR triage finding(s); {p_mal} verified control(s).",
        ),
        ComplianceDomainStatus(
            domain_id="GRC-VUL",
            iso27001="A.8.8",
            nis2="Art. 21(2)(e)",
            title="Risk-Based Vulnerability Management (CVSS/EPSS/KEV)",
            passed=p_vul,
            gaps=g_vul,
            status=_domain_state(p_vul, g_vul),
            key_evidence=f"{len(p0_vulns)} P0 (KEV/urgent), {len(p1_vulns)} P1, {len(rbvm_vulns)} total CVE(s).",
        ),
        ComplianceDomainStatus(
            domain_id="GRC-CFG",
            iso27001="A.8.9 / A.8.5",
            nis2="Art. 21(2)(a)",
            title="Secure-by-Default Configuration & Access Hardening",
            passed=p_cfg,
            gaps=g_cfg,
            status=cfg_status,
            key_evidence=f"Hardening Index: {hardening_index if hardening_index is not None else 'N/A'}/100.",
        ),
        ComplianceDomainStatus(
            domain_id="GRC-LOG",
            iso27001="A.8.15",
            nis2="Art. 21(2)(b)",
            title="Telemetry, Audit Logging & Behavioral Detection (NDR)",
            passed=p_log,
            gaps=g_log,
            status=_domain_state(p_log, g_log),
            key_evidence=f"{len(ndr_alerts)} NDR alert(s); {p_log} logging control(s) verified.",
        ),
        ComplianceDomainStatus(
            domain_id="GRC-NET",
            iso27001="A.8.20",
            nis2="Art. 21(2)(a)",
            title="Network Security, Exposure & Lateral Movement Defense",
            passed=p_net,
            gaps=g_net,
            status=_domain_state(p_net, g_net),
            key_evidence=f"{len(extracted_iocs)} external IoC(s) flagged; {p_net} network control(s) verified.",
        ),
        ComplianceDomainStatus(
            domain_id="GRC-CRY",
            iso27001="A.8.24",
            nis2="Art. 21(2)(h)",
            title="Encryption & Cryptographic File Integrity (SHA-256 FIM)",
            passed=p_cry,
            gaps=g_cry,
            status=_domain_state(p_cry, g_cry),
            key_evidence=f"{len(fim_changes)} FIM integrity drift event(s); {p_cry} crypto control(s) verified.",
        ),
    ]

    # MaGMa 4-Layer Use-Case Mapping (L1 Business Risk -> L4 Empirical Telemetry)
    magma_layers = [
        MaGMaLayerRow(
            l1_business_risk="Ransomware & Data Exfiltration (NIS2 / GDPR Breach)"
            + (" [PII Asset]" if handles_pii else ""),
            l2_threat_use_case="C2 Beaconing, Outbound Exfiltration & DNS Tunneling",
            l3_controls_and_rules="NDR-BEACON-01, NDR-EXFIL-01, NDR-DNS-01, NDR-CORR-01",
            l4_empirical_status=(
                f"ACTIVE ALERT ({len(ndr_alerts)} alert(s))"
                if ndr_alerts
                else ("MONITORED / CLEAN" if ndr_dict else "NOT INGESTED")
            ),
            mitre_techniques=["T1071", "T1041", "T1071.004"],
        ),
        MaGMaLayerRow(
            l1_business_risk="Stealth Compromise & Privilege Escalation (Zero-Day / Fileless)",
            l2_threat_use_case="Process Injection (RWX), Masquerading, WMI/LD_PRELOAD & Rootkits",
            l3_controls_and_rules="MEM-WIN-*/MEM-LNX-*, PERS-WIN-*/PERS-LNX-*, SHA-256 FIM",
            l4_empirical_status=(
                f"ACTIVE ALERT ({len(hunt_findings)} hunt, {len(fim_changes)} FIM)"
                if (hunt_findings or fim_changes)
                else ("VERIFIED CLEAN" if (hunt_dict or fim_dict) else "NOT RUN")
            ),
            mitre_techniques=["T1055", "T1014", "T1546.003", "T1554"],
        ),
        MaGMaLayerRow(
            l1_business_risk="Exploitation of Known-Exploited Software Vulnerabilities",
            l2_threat_use_case="Initial Access & Lateral Exploitation via CISA KEV / High-EPSS CVEs",
            l3_controls_and_rules="RBVM (CVSS + EPSS + KEV + Asset Tier) + SW-EOL-01",
            l4_empirical_status=(
                f"URGENT ({len(p0_vulns)} P0, {len(p1_vulns)} P1)"
                if (p0_vulns or p1_vulns)
                else ("BASELINE CLEAN" if (rbvm_dict or audit_dict) else "NOT RUN")
            ),
            mitre_techniques=["T1190", "T1068"],
        ),
        MaGMaLayerRow(
            l1_business_risk="Insecure-by-Default Endpoint Exposure",
            l2_threat_use_case="Weak Auth, Disabled Encryption, Missing Telemetry & Exposed Services",
            l3_controls_and_rules="Module 1 Auditor (21 Win / 9 Linux / 7 macOS) + Dry-Run Hardening",
            l4_empirical_status=(
                f"INDEX {hardening_index}/100 ({len(audit_warnings)} W, {len(audit_suggestions)} S)"
                if hardening_index is not None
                else "NOT RUN"
            ),
            mitre_techniques=["T1021", "T1557.001", "T1003"],
        ),
    ]

    # Build prioritized remediation roadmap (72h / 30d / 90d)
    roadmap: list[RoadmapAction] = []
    for h in hunt_findings:
        roadmap.append(
            RoadmapAction(
                horizon="IMMEDIATE (24-72h)",
                priority=str(h.get("severity", "high")).upper(),
                source="hunt",
                title=f"[{h.get('rule_id')}] {h.get('title')}",
                action=str(h.get("response_guidance") or "Investigate and isolate if unauthorized."),
                mapping=f"MITRE {h.get('mitre', '')} | ISO A.8.7",
            )
        )
    for t in triage_findings:
        roadmap.append(
            RoadmapAction(
                horizon="IMMEDIATE (24-72h)",
                priority=str(t.get("severity", "high")).upper(),
                source="triage",
                title=f"[{t.get('rule_id')}] {t.get('title')}",
                action=str(t.get("guidance") or "Preserve evidence with forensic-bundle and investigate immediately."),
                mapping=f"MITRE {t.get('mitre', '')} | ISO A.8.7",
            )
        )
    for c in fim_changes:
        roadmap.append(
            RoadmapAction(
                horizon="IMMEDIATE (24-72h)",
                priority=str(c.get("severity", "high")).upper(),
                source="fim",
                title=f"[FIM:{c.get('change_type')}] {c.get('path')}",
                action="Validate authorized change ticket; restore from clean backup or isolate host if unauthorized.",
                mapping=f"MITRE {c.get('mitre', '')} | ISO A.8.24",
            )
        )
    for v in p0_vulns:
        roadmap.append(
            RoadmapAction(
                horizon="IMMEDIATE (24-72h)",
                priority="CRITICAL",
                source="rbvm",
                title=f"[RBVM P0] {v.get('cve')} in {v.get('package')}=={v.get('installed_version')}",
                action=f"Patch to {v.get('fixed_version') or 'latest'} within {v.get('sla', '24-48h')} (KEV={v.get('in_kev')}, EPSS={v.get('epss')}).",
                mapping="ISO A.8.8 | NIS2 Art. 21(2)(e)",
            )
        )
    for a in high_ndr[:5]:
        roadmap.append(
            RoadmapAction(
                horizon="IMMEDIATE (24-72h)",
                priority=str(a.get("severity", "high")).upper(),
                source="ndr",
                title=f"[{a.get('rule_id')}] {a.get('title')} ({a.get('src_entity')} -> {a.get('target')})",
                action=str(a.get("recommended_action") or "Review timeline and validate IoCs before firewall blocking."),
                mapping=f"MITRE {a.get('mitre', '')} | ISO A.8.15",
            )
        )
    for f in audit_warnings:
        roadmap.append(
            RoadmapAction(
                horizon="SHORT-TERM (30d)",
                priority="HIGH",
                source="audit",
                title=f"[{f.get('check_id')}] {f.get('title')}",
                action=str(f.get("remediation_dry_run") or "Apply hardening in staging first."),
                mapping=f"{f.get('cis', '')} | ISO {f.get('iso27001', '')} | NIS2 {f.get('nis2', '')}",
            )
        )
    for v in p1_vulns:
        roadmap.append(
            RoadmapAction(
                horizon="SHORT-TERM (30d)",
                priority="HIGH",
                source="rbvm",
                title=f"[RBVM P1] {v.get('cve')} in {v.get('package')}=={v.get('installed_version')}",
                action=f"Upgrade to {v.get('fixed_version') or 'patched version'} within {v.get('sla', '7d')}.",
                mapping="ISO A.8.8 | NIS2 Art. 21(2)(e)",
            )
        )
    for f in audit_suggestions[:6]:
        roadmap.append(
            RoadmapAction(
                horizon="MEDIUM-TERM (90d)",
                priority="MEDIUM",
                source="audit",
                title=f"[{f.get('check_id')}] {f.get('title')}",
                action=str(f.get("remediation_dry_run") or "Test in staging and deploy via GPO/Ansible."),
                mapping=f"{f.get('cis', '')} | ISO {f.get('iso27001', '')}",
            )
        )

    residual_risk_register = map_coverage_gaps_to_residual_risk(
        loaded_pillars=set(pillars),
        blind_spots=blind_spots,
        scope_label=hostname,
    )

    return GRCDossier(
        dossier_id=f"grc-{uuid.uuid4().hex[:10]}",
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        organization=organization,
        hostname_label=hostname,
        os_family=os_family,
        asset_tier=asset_tier,
        internet_facing=internet_facing,
        handles_pii=handles_pii,
        pillars_loaded=pillars,
        resilience_score=resilience_score,
        risk_level=risk_level,
        hardening_index=hardening_index,
        counts=counts,
        mitre_techniques=sorted(mitre_set),
        extracted_iocs=extracted_iocs,
        blind_spots=blind_spots,
        compliance_domains=compliance_domains,
        magma_layers=magma_layers,
        roadmap=roadmap,
        pivot_edges=pivot_edges,
        residual_risk_register=residual_risk_register,
    )


def _render_pivot_svg(dossier: GRCDossier) -> str:
    """Render a dynamically sized offline inline SVG defensive pivot graph with Bezier curves."""
    e = html.escape
    host_label = e(dossier.hostname_label[:24])
    tier_label = e(f"{dossier.os_family} / {dossier.asset_tier}")

    loaded = set(dossier.pillars_loaded)
    pillar_nodes = [
        ("audit", "Audit Posture", f"{dossier.counts['audit_warnings']}W / {dossier.counts['audit_suggestions']}S", dossier.counts["audit_warnings"] > 0),
        ("rbvm", "RBVM (KEV/EPSS)", f"{dossier.counts['rbvm_p0']} P0 / {dossier.counts['rbvm_p1']} P1", dossier.counts["rbvm_p0"] > 0 or dossier.counts["rbvm_p1"] > 0),
        ("fim", "SHA-256 FIM", f"{dossier.counts['fim_changes']} drift(s)", dossier.counts["fim_changes"] > 0),
        ("hunt", "Memory & Hunt", f"{dossier.counts['hunt_findings']} finding(s)", dossier.counts["hunt_findings"] > 0),
        ("ndr", "Behavioral NDR", f"{dossier.counts['ndr_alerts']} alert(s)", dossier.counts["ndr_alerts"] > 0),
    ]

    right_nodes: list[tuple[str, str]] = []
    seen_right: set[tuple[str, str]] = set()
    for edge in dossier.pivot_edges:
        pair = (edge["kind"], edge["target"])
        if pair not in seen_right:
            seen_right.add(pair)
            right_nodes.append(pair)
    if not right_nodes:
        right_nodes.append(("Status", "No active threats"))

    # True auto-fit: zero hard cap; compact pitch automatically when > 12 targets so 20-50+ nodes fit cleanly
    n_right = len(right_nodes)
    row_pitch = 28 if n_right > 12 else 34
    box_h = 22 if n_right > 12 else 26
    font_sz = 10.5 if n_right > 12 else 11
    right_block_h = n_right * row_pitch
    svg_h = max(310, 62 + right_block_h)
    center_y = svg_h // 2

    # Vertically center the 5 pillar boxes (total span = 4*50 + 36 = 236 px)
    pillar_top = max(42, (svg_h - 236) // 2)
    asset_top = max(42, center_y - 36)
    asset_cy = asset_top + 36

    svg_parts = [
        (
            f'<svg viewBox="0 0 920 {svg_h}" preserveAspectRatio="xMidYMid meet" width="100%" '
            'role="img" aria-label="Defensive Pivot Graph" '
            'style="display:block;height:auto;background:#0f172a;border-radius:10px;border:1px solid #334155;">'
        ),
        (
            '<text x="20" y="24" fill="#94a3b8" font-size="12" font-family="system-ui,sans-serif">'
            "DEFENSIVE PIVOT GRAPH (ASSET -&gt; EMPIRICAL TELEMETRY -&gt; MITRE / CVEs / EXTERNAL IoCs)</text>"
        ),
        # Left Asset Node
        f'<rect x="24" y="{asset_top}" width="190" height="72" rx="10" fill="#1e293b" stroke="#38bdf8" stroke-width="2"/>',
        f'<text x="119" y="{asset_top + 30}" text-anchor="middle" fill="#f8fafc" font-size="14" font-weight="700" font-family="system-ui,sans-serif">{host_label}</text>',
        f'<text x="119" y="{asset_top + 52}" text-anchor="middle" fill="#94a3b8" font-size="11" font-family="system-ui,sans-serif">{tier_label}</text>',
    ]

    pillar_anchor_y: dict[str, int] = {}
    for idx, (pkey, label, metric, active) in enumerate(pillar_nodes):
        y = pillar_top + idx * 50
        py_mid = y + 18
        pillar_anchor_y[pkey] = py_mid
        if pkey not in loaded:
            stroke, fill, shown_metric = "#64748b", "#1e293b", "NOT RUN"
        elif active:
            stroke, fill, shown_metric = "#ef4444", "#450a0a", metric
        else:
            stroke, fill, shown_metric = "#22c55e", "#052e16", metric
        svg_parts.append(
            f'<path d="M 214 {asset_cy} C 262 {asset_cy}, 262 {py_mid}, 310 {py_mid}" '
            f'fill="none" stroke="{stroke}" stroke-width="1.8" stroke-opacity="0.85"/>'
        )
        svg_parts.append(
            f'<rect x="310" y="{y}" width="220" height="36" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>'
        )
        svg_parts.append(
            f'<text x="322" y="{y + 22}" fill="#f8fafc" font-size="12" font-weight="600" font-family="system-ui,sans-serif">{e(label)}</text>'
        )
        svg_parts.append(
            f'<text x="518" y="{y + 22}" text-anchor="end" fill="#cbd5e1" font-size="11" font-family="monospace">{e(shown_metric)}</text>'
        )

    right_top = max(42, (svg_h - right_block_h) // 2)
    target_anchor_y: dict[tuple[str, str], int] = {}
    for idx, (kind, val) in enumerate(right_nodes):
        y = right_top + idx * row_pitch
        target_anchor_y[(kind, val)] = y + (box_h // 2)
        if kind == "MITRE":
            stroke = "#f59e0b"
        elif kind in {"IoC", "CVE"}:
            stroke = "#ef4444"
        else:
            stroke = "#22c55e"
        svg_parts.append(
            f'<rect x="640" y="{y}" width="256" height="{box_h}" rx="6" fill="#1e293b" stroke="{stroke}" stroke-width="1.3"/>'
        )
        svg_parts.append(
            f'<text x="652" y="{y + box_h - 7}" fill="#f8fafc" font-size="{font_sz}" font-family="monospace">{e(kind)}: {e(val[:25])}</text>'
        )

    # Connect each right-side node via smooth Bezier curves strictly from the pillar(s) that produced it
    for edge in dossier.pivot_edges:
        pair = (edge["kind"], edge["target"])
        y1 = pillar_anchor_y.get(edge["pillar"])
        y2 = target_anchor_y.get(pair)
        if y1 is None or y2 is None:
            continue
        stroke = "#f59e0b" if edge["kind"] == "MITRE" else "#ef4444"
        svg_parts.append(
            f'<path d="M 530 {y1} C 585 {y1}, 585 {y2}, 640 {y2}" '
            f'fill="none" stroke="{stroke}" stroke-width="1.5" stroke-dasharray="4 3" stroke-opacity="0.9"/>'
        )

    svg_parts.append("</svg>")
    return "\n".join(svg_parts)


def render_dossier_html(dossier: GRCDossier) -> str:
    """Render a zero-dependency, XSS-safe, self-contained offline HTML executive & GRC report."""
    e = html.escape
    risk_color = {
        "CRITICAL": "#dc2626",
        "HIGH": "#ea580c",
        "MODERATE": "#ca8a04",
        "LOW": "#16a34a",
    }.get(dossier.risk_level, "#334155")

    domain_rows = []
    for d in dossier.compliance_domains:
        badge_bg = {
            "ALIGNED": "#166534",
            "PARTIAL": "#854d0e",
            "AT_RISK": "#991b1b",
            "NOT_ASSESSED": "#334155",
        }.get(d.status, "#334155")
        domain_rows.append(
            "<tr>"
            f"<td><code>{e(d.iso27001)}</code></td>"
            f"<td><code>{e(d.nis2)}</code></td>"
            f"<td><strong>{e(d.title)}</strong></td>"
            f"<td><span class='badge' style='background:{badge_bg}'>{e(d.status)}</span></td>"
            f"<td>{d.passed} pass / {d.gaps} gap(s)</td>"
            f"<td>{e(d.key_evidence)}</td>"
            "</tr>"
        )

    magma_rows = []
    for m in dossier.magma_layers:
        tids = ", ".join(m.mitre_techniques)
        magma_rows.append(
            "<tr>"
            f"<td><strong>{e(m.l1_business_risk)}</strong></td>"
            f"<td>{e(m.l2_threat_use_case)}</td>"
            f"<td><code>{e(m.l3_controls_and_rules)}</code></td>"
            f"<td><strong>{e(m.l4_empirical_status)}</strong></td>"
            f"<td><code>{e(tids)}</code></td>"
            "</tr>"
        )

    roadmap_rows = []
    for r in dossier.roadmap:
        roadmap_rows.append(
            "<tr>"
            f"<td><code>{e(r.horizon)}</code></td>"
            f"<td><strong>{e(r.priority)}</strong></td>"
            f"<td><code>{e(r.source)}</code></td>"
            f"<td>{e(r.title)}</td>"
            f"<td>{e(r.action)}</td>"
            f"<td><code>{e(r.mapping)}</code></td>"
            "</tr>"
        )
    if not roadmap_rows:
        roadmap_rows.append("<tr><td colspan='6'>No open remediation actions recorded in current scope.</td></tr>")

    residual_rows = []
    for rr in dossier.residual_risk_register:
        imp_bg = "#ea580c" if rr.impact == "HIGH" else "#ca8a04"
        residual_rows.append(
            "<tr>"
            f"<td><code>{e(rr.risk_id)}</code></td>"
            f"<td><span class='badge' style='background:{imp_bg}'>{e(rr.impact)}</span></td>"
            f"<td><strong>{e(rr.residual_risk_entry)}</strong><div class='meta'>{e(rr.gap_source)} &middot; {e(rr.affected_scope)}</div></td>"
            f"<td><code>{e(rr.mitre_exposure)}</code></td>"
            f"<td><code>{e(rr.iso_nis2)}</code></td>"
            f"<td>{e(rr.closure_action)}<div class='meta'>{e(rr.review_cadence)}</div></td>"
            "</tr>"
        )
    if not residual_rows:
        residual_rows.append(
            "<tr><td colspan='6'>All 6 telemetry pillars ingested with 0 unprivileged blind spots in current review cycle.</td></tr>"
        )

    blind_html = ""
    if dossier.blind_spots:
        items = "".join(f"<li><code>{e(b)}</code></li>" for b in dossier.blind_spots)
        blind_html = (
            "<section class='card warn-box'>"
            "<h2>Blind Spots &amp; Unprivileged Checks (Transparency Disclosure)</h2>"
            f"<ul>{items}</ul>"
            "</section>"
        )

    svg_graph = _render_pivot_svg(dossier)
    pillars_str = ", ".join(dossier.pillars_loaded) or "none"
    h_idx_str = f"{dossier.hardening_index}/100" if dossier.hardening_index is not None else "N/A"

    # Full non-truncated MITRE & IoC chip bar under the SVG (scales to 50+ items cleanly)
    chips: list[str] = [f"<span class='chip chip-mitre'>MITRE: {e(t)}</span>" for t in dossier.mitre_techniques]
    chips.extend(f"<span class='chip chip-ioc'>IoC: {e(i)}</span>" for i in dossier.extracted_iocs)
    chips_html = f"<div class='chips'>{''.join(chips)}</div>" if chips else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>aegis-open GRC Executive Dossier — {e(dossier.hostname_label)}</title>
<style>
  :root {{ --bg:#0b1120; --card:#111827; --bd:#1f2937; --fg:#f1f5f9; --mut:#94a3b8; --acc:#38bdf8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:24px; background:var(--bg); color:var(--fg); font:14px/1.55 system-ui,-apple-system,Segoe UI,sans-serif; }}
  .wrap {{ max-width:1180px; margin:0 auto; }}
  header {{ display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:16px; border-bottom:1px solid var(--bd); padding-bottom:16px; margin-bottom:20px; }}
  h1 {{ margin:0 0 6px; font-size:22px; }}
  h2 {{ margin:0 0 12px; font-size:16px; color:var(--acc); }}
  .meta {{ color:var(--mut); font-size:12px; }}
  .pill {{ display:inline-block; padding:6px 14px; border-radius:999px; font-weight:700; color:#fff; background:{risk_color}; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:14px; margin-bottom:20px; }}
  .kpi {{ background:var(--card); border:1px solid var(--bd); border-radius:10px; padding:14px; }}
  .kpi .lbl {{ color:var(--mut); font-size:11px; text-transform:uppercase; letter-spacing:.04em; }}
  .kpi .val {{ font-size:24px; font-weight:700; margin-top:4px; }}
  .card {{ background:var(--card); border:1px solid var(--bd); border-radius:10px; padding:16px; margin-bottom:18px; overflow-x:auto; }}
  .warn-box {{ border-color:#ca8a04; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:9px 10px; border-bottom:1px solid var(--bd); vertical-align:top; }}
  th {{ color:var(--mut); font-weight:600; font-size:11px; text-transform:uppercase; }}
  code {{ background:#1e293b; padding:2px 5px; border-radius:4px; font-size:12px; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:6px; color:#fff; font-size:11px; font-weight:700; }}
  .chips {{ display:flex; flex-wrap:wrap; gap:6px; margin-top:12px; }}
  .chip {{ display:inline-block; padding:3px 9px; border-radius:999px; font:11px monospace; border:1px solid var(--bd); }}
  .chip-mitre {{ background:#1e293b; border-color:#f59e0b; color:#fde68a; }}
  .chip-ioc {{ background:#450a0a; border-color:#ef4444; color:#fecaca; }}
  footer {{ color:var(--mut); font-size:12px; margin-top:20px; border-top:1px solid var(--bd); padding-top:12px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>aegis-open v{e(__version__)} — GRC Executive &amp; Technical Dossier</h1>
      <div class="meta">
        Organization: <strong>{e(dossier.organization)}</strong> &middot;
        Asset: <code>{e(dossier.hostname_label)}</code> ({e(dossier.os_family)}, tier=<code>{e(dossier.asset_tier)}</code>,
        internet={str(dossier.internet_facing).lower()}, pii={str(dossier.handles_pii).lower()})<br>
        Dossier ID: <code>{e(dossier.dossier_id)}</code> &middot;
        UTC: <code>{e(dossier.timestamp_utc)}</code> &middot;
        Pillars: <code>{e(pillars_str)}</code>
      </div>
    </div>
    <div><span class="pill">RISK LEVEL: {e(dossier.risk_level)}</span></div>
  </header>

  <section class="grid">
    <div class="kpi"><div class="lbl">Composite Resilience Score</div><div class="val">{dossier.resilience_score} / 100</div></div>
    <div class="kpi"><div class="lbl">Hardening Index</div><div class="val">{e(h_idx_str)}</div></div>
    <div class="kpi"><div class="lbl">RBVM Urgent (P0 / P1)</div><div class="val">{dossier.counts['rbvm_p0']} / {dossier.counts['rbvm_p1']}</div></div>
    <div class="kpi"><div class="lbl">Active Hunt / FIM / NDR</div><div class="val">{dossier.counts['hunt_findings']} / {dossier.counts['fim_changes']} / {dossier.counts['ndr_alerts']}</div></div>
    <div class="kpi"><div class="lbl">MITRE Techniques Flagged</div><div class="val">{len(dossier.mitre_techniques)}</div></div>
  </section>

  <section class="card">
    <h2>Defensive Pivot &amp; Kill-Chain Correlation Graph</h2>
    {svg_graph}
    {chips_html}
  </section>

  <section class="card">
    <h2>ISO/IEC 27001:2022 &amp; NIS2 Art. 21(2) Readiness Matrix</h2>
    <table>
      <thead><tr><th>ISO 27001</th><th>NIS2</th><th>Control Domain</th><th>Status</th><th>Controls</th><th>Empirical Evidence</th></tr></thead>
      <tbody>{"".join(domain_rows)}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>MaGMa 4-Layer Use-Case Maturity Summary (L1 Business Risk -&gt; L4 Telemetry)</h2>
    <table>
      <thead><tr><th>L1 Business Risk</th><th>L2 Threat Use Case</th><th>L3 Controls &amp; Rules</th><th>L4 Empirical Status</th><th>MITRE</th></tr></thead>
      <tbody>{"".join(magma_rows)}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>Prioritized Remediation Roadmap (Human-in-the-Loop)</h2>
    <table>
      <thead><tr><th>Horizon</th><th>Priority</th><th>Pillar</th><th>Finding</th><th>Recommended Action</th><th>Mapping</th></tr></thead>
      <tbody>{"".join(roadmap_rows)}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>Coverage Gaps &amp; Telemetry Blind Spots -&gt; Board Residual Risk Register</h2>
    <p class="meta">Ties missing data sources and unprivileged blind spots directly to board-visible residual risk entries (recommended review cadence: quarterly ISMS &amp; detection-drift review).</p>
    <table>
      <thead><tr><th>Risk ID</th><th>Impact</th><th>Board Residual Risk Entry &amp; Gap</th><th>ATT&amp;CK Exposure</th><th>ISO / NIS2</th><th>Quarterly Closure Action</th></tr></thead>
      <tbody>{"".join(residual_rows)}</tbody>
    </table>
  </section>

  {blind_html}

  <footer>
    Generated 100% offline by <code>aegis-open v{e(__version__)}</code> (zero external scripts, zero network telemetry).
    This report provides empirical technical evidence and prioritized guidance; it does not by itself constitute formal ISO/IEC 27001, NIS2, or GDPR certification.
  </footer>
</div>
</body>
</html>
"""


def render_dossier_terminal(dossier: GRCDossier) -> str:
    sep = "=" * 72
    lines = [
        sep,
        f"  aegis-open v{__version__} — Unified GRC & Risk Assessment Dossier",
        sep,
        f"  Dossier ID       : {dossier.dossier_id}",
        f"  Organization     : {dossier.organization}",
        f"  Host / Context   : {dossier.hostname_label} ({dossier.os_family} | tier={dossier.asset_tier} | internet={dossier.internet_facing} | pii={dossier.handles_pii})",
        f"  Pillars Loaded   : {', '.join(dossier.pillars_loaded) or 'none'}",
        f"  Resilience Score : {dossier.resilience_score} / 100  |  Overall Risk: {dossier.risk_level}",
        sep,
        "\n[ISO/IEC 27001:2022 & NIS2 READINESS]",
    ]
    for d in dossier.compliance_domains:
        lines.append(
            f"  - [{d.status:12s}] {d.iso27001:13s} | {d.nis2:12s} | {d.title} ({d.key_evidence})"
        )

    lines.append(f"\n[PRIORITIZED REMEDIATION ROADMAP] ({len(dossier.roadmap)} action(s))")
    if not dossier.roadmap:
        lines.append("  None.")
    for r in dossier.roadmap[:10]:
        lines.append(f"  * ({r.horizon} | {r.priority}) {r.title}")
        lines.append(f"      Action  : {r.action}")
        lines.append(f"      Mapping : {r.mapping}")

    if dossier.residual_risk_register:
        lines.append(f"\n[COVERAGE GAPS -> BOARD RESIDUAL RISK REGISTER] ({len(dossier.residual_risk_register)} entry/entries)")
        for rr in dossier.residual_risk_register[:6]:
            lines.append(f"  ~ [{rr.risk_id} | {rr.impact}] {rr.residual_risk_entry} ({rr.gap_source})")
            lines.append(f"      ATT&CK  : {rr.mitre_exposure} | {rr.iso_nis2} | {rr.review_cadence}")

    if dossier.blind_spots:
        lines.append(f"\n[BLIND SPOTS / UNPRIVILEGED] ({len(dossier.blind_spots)})")
        for b in dossier.blind_spots[:6]:
            lines.append(f"  ? {b}")

    lines.append("")
    lines.append("Note: Empirical technical assessment; does not by itself certify ISO 27001, NIS2, or GDPR compliance.")
    return "\n".join(lines) + "\n"


def render_dossier_markdown(dossier: GRCDossier) -> str:
    lines = [
        f"# `aegis-open` Unified GRC & Risk Assessment Dossier — `{dossier.hostname_label}`",
        "",
        f"- **Organization:** {dossier.organization}",
        f"- **Dossier ID:** `{dossier.dossier_id}` · **UTC:** `{dossier.timestamp_utc}`",
        f"- **Asset Context:** `{dossier.os_family}` · tier=`{dossier.asset_tier}` · internet=`{dossier.internet_facing}` · pii=`{dossier.handles_pii}`",
        f"- **Pillars Loaded:** `{', '.join(dossier.pillars_loaded) or 'none'}`",
        f"- **Composite Resilience Score:** **{dossier.resilience_score} / 100** · **Overall Risk:** **{dossier.risk_level}**",
        "",
        "## ISO/IEC 27001:2022 & NIS2 Readiness Matrix",
        "| ISO 27001 | NIS2 | Domain | Status | Evidence |",
        "|---|---|---|---|---|",
    ]
    for d in dossier.compliance_domains:
        lines.append(f"| `{d.iso27001}` | `{d.nis2}` | {d.title} | **{d.status}** | {d.key_evidence} |")

    lines.extend(
        [
            "",
            "## MaGMa 4-Layer Use-Case Summary",
            "| L1 Business Risk | L2 Threat Use Case | L3 Controls | L4 Empirical Status |",
            "|---|---|---|---|",
        ]
    )
    for m in dossier.magma_layers:
        lines.append(f"| {m.l1_business_risk} | {m.l2_threat_use_case} | `{m.l3_controls_and_rules}` | **{m.l4_empirical_status}** |")

    lines.extend(
        [
            "",
            "## Prioritized Remediation Roadmap",
            "| Horizon | Priority | Pillar | Finding | Action |",
            "|---|---|---|---|---|",
        ]
    )
    for r in dossier.roadmap:
        lines.append(f"| `{r.horizon}` | **{r.priority}** | `{r.source}` | {r.title} | {r.action} |")

    if dossier.residual_risk_register:
        lines.extend(
            [
                "",
                "## Coverage Gaps & Blind Spots -> Board Residual Risk Register",
                "| Risk ID | Impact | Residual Risk Entry | Gap Source | ATT&CK Exposure | ISO / NIS2 | Quarterly Closure Action |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for rr in dossier.residual_risk_register:
            lines.append(
                f"| `{rr.risk_id}` | **{rr.impact}** | {rr.residual_risk_entry} | {rr.gap_source} | `{rr.mitre_exposure}` | `{rr.iso_nis2}` | {rr.closure_action} |"
            )

    if dossier.blind_spots:
        lines.extend(["", "## Blind Spots / Unprivileged Checks"])
        for b in dossier.blind_spots:
            lines.append(f"- `{b}`")
    return "\n".join(lines) + "\n"
