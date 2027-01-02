"""Enterprise Multi-Host Fleet Consolidation & Executive HTML Dossier (aegis-open fleet-report).

Aggregates saved JSON reports from multiple Windows, Linux, and macOS hosts (audit, GRC dossier,
triage, hunt, fim, ndr, ai-guard) into a CISO/Board-grade offline HTML executive fleet dossier
with SVG resilience visualization, consolidated ISO/IEC 27001 + NIS2 readiness matrix,
deduplicated fleet remediation roadmap, and explicit blind-spot transparency (zero external JS/CSS).
"""

from __future__ import annotations

import html
import json
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .grc_report import ResidualRiskEntry, map_coverage_gaps_to_residual_risk


@dataclass(frozen=True)
class FleetHostSummary:
    hostname: str
    os_family: str
    hardening_index: int | None
    resilience_score: int
    risk_level: str
    critical_count: int
    high_count: int
    medium_count: int
    pillars: list[str]
    top_issues: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FleetComplianceDomain:
    iso27001: str
    nis2: str
    title: str
    passed: int
    gaps: int
    status: str  # ALIGNED | PARTIAL | AT_RISK | NOT_ASSESSED

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FleetRoadmapItem:
    horizon: str
    priority: str
    rule_id: str
    title: str
    affected_hosts: list[str]
    remediation: str
    mapping: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FleetReport:
    fleet_run_id: str
    timestamp_utc: str
    organization: str
    hosts_count: int
    files_ingested: int
    os_breakdown: dict[str, int]
    average_resilience: int
    overall_risk: str
    total_critical: int
    total_high: int
    unique_iocs: list[str]
    mitre_techniques: list[str]
    hosts: list[FleetHostSummary]
    compliance_domains: list[FleetComplianceDomain]
    roadmap: list[FleetRoadmapItem]
    blind_spots: list[str]
    residual_risk_register: list[ResidualRiskEntry]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["hosts"] = [h.to_dict() for h in self.hosts]
        data["compliance_domains"] = [c.to_dict() for c in self.compliance_domains]
        data["roadmap"] = [r.to_dict() for r in self.roadmap]
        data["residual_risk_register"] = [r.to_dict() for r in self.residual_risk_register]
        return data


def _classify_json_report(obj: dict[str, Any]) -> str:
    if "hardening_index" in obj and "findings" in obj:
        return "audit"
    if "resilience_score" in obj and "compliance_domains" in obj:
        return "dossier"
    if "scanned_paths" in obj and "suspicious_hashes" in obj:
        return "triage"
    if ("checks_run" in obj or "telemetry" in obj or "memory_telemetry" in obj) and "findings" in obj:
        return "hunt"
    if "baseline_name" in obj and "changes" in obj:
        return "fim"
    if "alerts" in obj and "extracted_iocs" in obj:
        return "ndr"
    if "agent_events_checked" in obj and "findings" in obj:
        return "ai-guard"
    return "unknown"


def _domain_state(passed: int, gaps: int) -> str:
    if passed == 0 and gaps == 0:
        return "NOT_ASSESSED"
    if gaps == 0:
        return "ALIGNED"
    if passed > 0 and gaps <= passed:
        return "PARTIAL"
    return "AT_RISK"


def build_fleet_report(
    report_paths: list[Path],
    *,
    organization: str = "Enterprise Fleet",
) -> FleetReport:
    """Ingest JSON files (or directories of JSON files) across Windows/Linux/macOS hosts."""
    json_files: list[Path] = []
    for p in report_paths:
        if p.is_file() and p.suffix.lower() == ".json":
            json_files.append(p)
        elif p.is_dir():
            json_files.extend(sorted(x for x in p.rglob("*.json") if x.is_file()))

    host_buckets: dict[str, dict[str, Any]] = {}
    unique_iocs: set[str] = set()
    mitre_set: set[str] = set()
    blind_spots: list[str] = []
    roadmap_map: dict[tuple[str, str], dict[str, Any]] = {}

    iso_tallies: dict[str, list[int]] = {
        "A.8.7": [0, 0],
        "A.8.8": [0, 0],
        "A.8.9": [0, 0],
        "A.8.15": [0, 0],
        "A.8.20": [0, 0],
        "A.8.24": [0, 0],
    }

    def _tally_iso(iso_code: str, *, is_pass: bool) -> None:
        code = str(iso_code or "")
        for key, prefixes in (
            ("A.8.7", ("A.8.7",)),
            ("A.8.8", ("A.8.8",)),
            ("A.8.9", ("A.8.9", "A.8.5", "A.5.15")),
            ("A.8.15", ("A.8.15",)),
            ("A.8.20", ("A.8.20",)),
            ("A.8.24", ("A.8.24",)),
        ):
            if any(code.startswith(px) for px in prefixes):
                iso_tallies[key][0 if is_pass else 1] += 1
                return

    def _add_roadmap(
        rule_id: str,
        title: str,
        priority: str,
        horizon: str,
        hostname: str,
        remediation: str,
        mapping: str,
    ) -> None:
        key = (rule_id, title)
        entry = roadmap_map.get(key)
        if entry is None:
            roadmap_map[key] = {
                "horizon": horizon,
                "priority": priority,
                "rule_id": rule_id,
                "title": title,
                "hosts": {hostname},
                "remediation": remediation,
                "mapping": mapping,
            }
        else:
            entry["hosts"].add(hostname)

    ingested = 0
    for fp in json_files:
        try:
            obj = json.loads(fp.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(obj, dict):
            continue
        kind = _classify_json_report(obj)
        if kind == "unknown":
            continue
        ingested += 1

        hostname = str(
            obj.get("hostname_label")
            or (obj.get("alerts")[0].get("src_entity") if kind == "ndr" and obj.get("alerts") else "")
            or fp.stem
        )
        os_fam = str(obj.get("os_family") or "unknown").lower()
        if os_fam == "darwin":
            os_fam = "macos"

        bucket = host_buckets.setdefault(
            hostname,
            {
                "hostname": hostname,
                "os_family": os_fam,
                "hardening_index": None,
                "dossier_score": None,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "active_critical": 0,
                "active_high": 0,
                "active_medium": 0,
                "pillars": set(),
                "issues": [],
            },
        )
        if bucket["os_family"] == "unknown" and os_fam != "unknown":
            bucket["os_family"] = os_fam
        bucket["pillars"].add(kind)

        if kind == "audit":
            bucket["hardening_index"] = int(obj.get("hardening_index", 0))
            for f in obj.get("findings") or []:
                st = str(f.get("status", ""))
                sev = str(f.get("severity", "medium")).lower()
                iso = str(f.get("iso27001") or "")
                if st == "PASS":
                    _tally_iso(iso, is_pass=True)
                elif st == "SKIPPED":
                    blind_spots.append(f"[{hostname} | AUDIT:{f.get('check_id')}] {f.get('detail', 'Skipped')}")
                elif st in {"WARNING", "SUGGESTION"}:
                    _tally_iso(iso, is_pass=False)
                    if sev == "critical":
                        bucket["critical"] += 1
                    elif sev == "high":
                        bucket["high"] += 1
                    else:
                        bucket["medium"] += 1
                    cid = str(f.get("check_id") or "AUDIT")
                    title = str(f.get("title") or cid)
                    bucket["issues"].append(f"[{cid}] {title}")
                    if f.get("mitre"):
                        mitre_set.add(str(f["mitre"]).upper())
                    horizon = "SHORT-TERM (30d)" if st == "WARNING" else "MEDIUM-TERM (90d)"
                    mapping_parts = [x for x in (f.get("cis"), iso, f.get("nis2"), f.get("mitre")) if x]
                    _add_roadmap(
                        cid,
                        title,
                        sev.upper(),
                        horizon,
                        hostname,
                        str(f.get("remediation_dry_run") or "Review and harden configuration."),
                        " | ".join(str(x) for x in mapping_parts),
                    )
        elif kind == "dossier":
            bucket["dossier_score"] = int(obj.get("resilience_score", 0))
            if obj.get("hardening_index") is not None and bucket["hardening_index"] is None:
                bucket["hardening_index"] = int(obj["hardening_index"])
            for tid in obj.get("mitre_techniques") or []:
                mitre_set.add(str(tid).upper())
            for ioc in obj.get("extracted_iocs") or []:
                unique_iocs.add(str(ioc))
            for bs in obj.get("blind_spots") or []:
                blind_spots.append(f"[{hostname}] {bs}")
            for act in obj.get("roadmap") or []:
                pr = str(act.get("priority", "MEDIUM")).upper()
                if pr == "CRITICAL":
                    bucket["critical"] += 1
                elif pr == "HIGH":
                    bucket["high"] += 1
                else:
                    bucket["medium"] += 1
                title = str(act.get("title") or "")
                bucket["issues"].append(title)
                _add_roadmap(
                    str(act.get("source") or "GRC").upper(),
                    title,
                    pr,
                    str(act.get("horizon") or "SHORT-TERM (30d)"),
                    hostname,
                    str(act.get("action") or ""),
                    str(act.get("mapping") or ""),
                )
        elif kind in {"triage", "hunt", "ai-guard"}:
            findings = list(obj.get("findings") or [])
            if not findings:
                iso_tallies["A.8.7"][0] += 1
            for sk in obj.get("skipped_checks") or []:
                blind_spots.append(f"[{hostname} | {kind.upper()}] {sk}")
            for f in findings:
                iso_tallies["A.8.7"][1] += 1
                sev = str(f.get("severity", "medium")).lower()
                if sev == "critical":
                    bucket["critical"] += 1
                    bucket["active_critical"] += 1
                elif sev == "high":
                    bucket["high"] += 1
                    bucket["active_high"] += 1
                else:
                    bucket["medium"] += 1
                    bucket["active_medium"] += 1
                rid = str(f.get("rule_id") or kind.upper())
                title = str(f.get("title") or rid)
                bucket["issues"].append(f"[{rid}] {title}")
                if f.get("mitre"):
                    mitre_set.add(str(f["mitre"]).upper())
                _add_roadmap(
                    rid,
                    title,
                    sev.upper(),
                    "IMMEDIATE (24-72h)",
                    hostname,
                    str(f.get("guidance") or f.get("response_guidance") or "Investigate and preserve ISO/IEC 27037 bundle."),
                    f"MITRE {f.get('mitre', '')} | ISO A.8.7",
                )
        elif kind == "fim":
            changes = list(obj.get("changes") or [])
            if not changes:
                iso_tallies["A.8.24"][0] += 1
            for c in changes:
                iso_tallies["A.8.24"][1] += 1
                sev = str(c.get("severity", "high")).lower()
                if sev == "critical":
                    bucket["critical"] += 1
                    bucket["active_critical"] += 1
                elif sev == "high":
                    bucket["high"] += 1
                    bucket["active_high"] += 1
                else:
                    bucket["medium"] += 1
                    bucket["active_medium"] += 1
                ctype = str(c.get("change_type") or "MODIFIED")
                fname = Path(str(c.get("path", ""))).name
                bucket["issues"].append(f"[FIM:{ctype}] {fname}")
                if c.get("mitre"):
                    mitre_set.add(str(c["mitre"]).upper())
                _add_roadmap(
                    f"FIM-{ctype}",
                    f"Integrity Drift ({ctype}): {fname}",
                    sev.upper(),
                    "IMMEDIATE (24-72h)",
                    hostname,
                    "Validate authorized change ticket; restore from clean backup or isolate host immediately.",
                    f"MITRE {c.get('mitre', '')} | ISO A.8.24",
                )
        elif kind == "ndr":
            alerts = list(obj.get("alerts") or [])
            if not alerts:
                iso_tallies["A.8.15"][0] += 1
            for ioc in obj.get("extracted_iocs") or []:
                unique_iocs.add(str(ioc))
            for a in alerts:
                iso_tallies["A.8.15"][1] += 1
                sev = str(a.get("severity", "high")).lower()
                if sev == "critical":
                    bucket["critical"] += 1
                    bucket["active_critical"] += 1
                elif sev == "high":
                    bucket["high"] += 1
                    bucket["active_high"] += 1
                else:
                    bucket["medium"] += 1
                    bucket["active_medium"] += 1
                rid = str(a.get("rule_id") or "NDR")
                target = str(a.get("target") or "")
                bucket["issues"].append(f"[{rid}] {target}")
                if a.get("mitre"):
                    mitre_set.add(str(a["mitre"]).upper())
                _add_roadmap(
                    rid,
                    f"{a.get('title', rid)} ({target})",
                    sev.upper(),
                    "IMMEDIATE (24-72h)",
                    hostname,
                    str(a.get("recommended_action") or "Investigate traffic and review IoCs in aegis-ioc-portal."),
                    f"MITRE {a.get('mitre', '')} | ISO A.8.15",
                )

    host_summaries: list[FleetHostSummary] = []
    os_breakdown: dict[str, int] = {}
    for _, b in sorted(host_buckets.items()):
        if b["dossier_score"] is not None:
            r_score = b["dossier_score"]
        else:
            # Start from audit hardening_index (already reflects audit warnings/suggestions) and
            # penalize ONLY active post-compromise / runtime detections (avoiding double-penalization).
            base = b["hardening_index"] if b["hardening_index"] is not None else 100
            r_score = max(
                0,
                min(
                    100,
                    base - b["active_critical"] * 22 - b["active_high"] * 12 - b["active_medium"] * 5,
                ),
            )
        if b["active_critical"] > 0 or r_score < 45:
            r_lvl = "CRITICAL"
        elif b["active_high"] > 0 or r_score < 70 or b["high"] >= 2:
            r_lvl = "HIGH"
        elif b["high"] > 0 or b["medium"] > 0 or r_score < 88:
            r_lvl = "MODERATE"
        else:
            r_lvl = "LOW"
        os_breakdown[b["os_family"]] = os_breakdown.get(b["os_family"], 0) + 1
        host_summaries.append(
            FleetHostSummary(
                hostname=b["hostname"],
                os_family=b["os_family"],
                hardening_index=b["hardening_index"],
                resilience_score=r_score,
                risk_level=r_lvl,
                critical_count=b["critical"],
                high_count=b["high"],
                medium_count=b["medium"],
                pillars=sorted(b["pillars"]),
                top_issues=b["issues"][:5],
            )
        )

    host_summaries.sort(key=lambda h: (h.resilience_score, -h.critical_count, h.hostname))
    avg_score = (
        round(sum(h.resilience_score for h in host_summaries) / len(host_summaries))
        if host_summaries
        else 0
    )
    tot_crit = sum(h.critical_count for h in host_summaries)
    tot_high = sum(h.high_count for h in host_summaries)
    any_host_crit = any(h.risk_level == "CRITICAL" for h in host_summaries)
    if any_host_crit or tot_crit > 0 or avg_score < 45:
        overall = "CRITICAL"
    elif tot_high > 0 or avg_score < 70:
        overall = "HIGH"
    elif avg_score < 88:
        overall = "MODERATE"
    else:
        overall = "LOW"

    domain_defs = [
        ("A.8.7", "Art. 21(2)(a)", "Malware Defense, Persistence, DFIR Triage & Memory"),
        ("A.8.8", "Art. 21(2)(e)", "Vulnerability Management & Software Patching"),
        ("A.8.9", "Art. 21(2)(a)", "Secure-by-Default Configuration & Access Hardening"),
        ("A.8.15", "Art. 21(2)(b)", "Telemetry, Audit Logging & Behavioral Detection (NDR)"),
        ("A.8.20", "Art. 21(2)(a)", "Network Security, Host Firewalls & Exposure Control"),
        ("A.8.24", "Art. 21(2)(h)", "Disk Encryption & Cryptographic Integrity (FIM)"),
    ]
    compliance_domains: list[FleetComplianceDomain] = []
    for iso_k, nis2_k, title in domain_defs:
        p_cnt, g_cnt = iso_tallies[iso_k]
        st = _domain_state(p_cnt, g_cnt)
        if iso_k == "A.8.9" and avg_score < 80 and st == "ALIGNED":
            st = "PARTIAL"
        compliance_domains.append(
            FleetComplianceDomain(
                iso27001=iso_k,
                nis2=nis2_k,
                title=title,
                passed=p_cnt,
                gaps=g_cnt,
                status=st,
            )
        )

    prio_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    hor_rank = {"IMMEDIATE (24-72h)": 0, "SHORT-TERM (30d)": 1, "MEDIUM-TERM (90d)": 2}
    roadmap_items = [
        FleetRoadmapItem(
            horizon=v["horizon"],
            priority=v["priority"],
            rule_id=v["rule_id"],
            title=v["title"],
            affected_hosts=sorted(v["hosts"]),
            remediation=v["remediation"],
            mapping=v["mapping"],
        )
        for v in roadmap_map.values()
    ]
    roadmap_items.sort(
        key=lambda r: (
            hor_rank.get(r.horizon, 9),
            prio_rank.get(r.priority, 9),
            -len(r.affected_hosts),
            r.rule_id,
        )
    )

    unique_blind_spots = sorted(set(blind_spots))[:40]
    pillar_missing_hosts: dict[str, list[str]] = {}
    for pillar in ("audit", "fim", "hunt", "ndr", "triage", "rbvm"):
        missing = [
            h.hostname
            for h in host_summaries
            if "dossier" not in h.pillars and pillar not in h.pillars
        ]
        if missing:
            pillar_missing_hosts[pillar] = sorted(missing)

    fleet_residual_risk = map_coverage_gaps_to_residual_risk(
        loaded_pillars=set(),
        blind_spots=unique_blind_spots,
        scope_label=organization,
        pillar_missing_hosts=pillar_missing_hosts,
    )

    return FleetReport(
        fleet_run_id=f"fleet-{uuid.uuid4().hex[:10]}",
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        organization=organization,
        hosts_count=len(host_summaries),
        files_ingested=ingested,
        os_breakdown=dict(sorted(os_breakdown.items())),
        average_resilience=avg_score,
        overall_risk=overall,
        total_critical=tot_crit,
        total_high=tot_high,
        unique_iocs=sorted(unique_iocs),
        mitre_techniques=sorted(mitre_set),
        hosts=host_summaries,
        compliance_domains=compliance_domains,
        roadmap=roadmap_items[:40],
        blind_spots=unique_blind_spots,
        residual_risk_register=fleet_residual_risk,
    )


def render_fleet_terminal(report: FleetReport) -> str:
    sep = "=" * 72
    os_str = ", ".join(f"{k}={v}" for k, v in report.os_breakdown.items()) or "none"
    lines = [
        sep,
        f"  aegis-open v{__version__} — Enterprise Multi-Host Fleet Dossier",
        sep,
        f"  Fleet Run ID     : {report.fleet_run_id}",
        f"  Organization     : {report.organization}",
        f"  Hosts / Files    : {report.hosts_count} host(s) ({os_str}) | {report.files_ingested} report(s)",
        f"  Fleet Resilience : {report.average_resilience} / 100 | Overall Risk: {report.overall_risk}",
        f"  Findings / IoCs  : {report.total_critical} CRITICAL | {report.total_high} HIGH | {len(report.unique_iocs)} IoC(s)",
        sep,
    ]
    for h in report.hosts:
        idx_s = f"{h.hardening_index}/100" if h.hardening_index is not None else "n/a"
        lines.append(
            f"  [{h.risk_level:8s}] {h.hostname} ({h.os_family}) — Resilience {h.resilience_score}/100 "
            f"| Hardening {idx_s} | CRIT={h.critical_count} HIGH={h.high_count} MED={h.medium_count} "
            f"| Pillars: {','.join(h.pillars)}"
        )
    if report.roadmap:
        lines.append(f"\n[FLEET REMEDIATION ROADMAP] ({len(report.roadmap)} prioritized action(s))")
        for r in report.roadmap[:8]:
            lines.append(
                f"  * ({r.horizon} | {r.priority}) [{r.rule_id}] {r.title} -> {len(r.affected_hosts)} host(s): {', '.join(r.affected_hosts[:4])}"
            )
    if report.residual_risk_register:
        lines.append(
            f"\n[FLEET COVERAGE GAPS -> BOARD RESIDUAL RISK REGISTER] ({len(report.residual_risk_register)} entry/entries)"
        )
        for rr in report.residual_risk_register[:6]:
            lines.append(f"  ~ [{rr.risk_id} | {rr.impact}] {rr.residual_risk_entry} ({rr.affected_scope})")
    return "\n".join(lines) + "\n"


def _render_fleet_posture_svg(report: FleetReport) -> str:
    """Render an auto-sized inline SVG bar chart showing Cyber Resilience Score per monitored host."""
    e = html.escape
    hosts = report.hosts[:20]
    row_h = 38
    top_pad = 36
    svg_h = max(120, top_pad + len(hosts) * row_h + 26)
    bar_x = 290
    bar_max_w = 500
    risk_fill = {
        "CRITICAL": "#dc2626",
        "HIGH": "#ea580c",
        "MODERATE": "#ca8a04",
        "LOW": "#16a34a",
    }
    parts = [
        (f'<svg viewBox="0 0 920 {svg_h}" width="100%" xmlns="http://www.w3.org/2000/svg" '
        'style="background:#0f172a;border-radius:10px;border:1px solid #1e293b;">'),
        '<text x="20" y="24" fill="#94a3b8" font-size="11" font-family="monospace">MONITORED HOST (OS)</text>',
        f'<text x="{bar_x}" y="24" fill="#94a3b8" font-size="11" font-family="monospace">CYBER RESILIENCE SCORE (0-100)</text>',
        f'<text x="{bar_x + bar_max_w + 18}" y="24" fill="#94a3b8" font-size="11" font-family="monospace">RISK</text>',
    ]
    # Vertical 80% target threshold line
    target_x = bar_x + int(bar_max_w * 0.80)
    parts.append(
        f'<line x1="{target_x}" y1="30" x2="{target_x}" y2="{svg_h - 14}" '
        'stroke="#38bdf8" stroke-width="1" stroke-dasharray="4 4" stroke-opacity="0.5"/>'
    )
    parts.append(
        f'<text x="{target_x - 24}" y="{svg_h - 4}" fill="#38bdf8" font-size="10" font-family="monospace">80% target</text>'
    )

    for idx, h in enumerate(hosts):
        y = top_pad + idx * row_h
        fill = risk_fill.get(h.risk_level, "#64748b")
        w = max(8, int((h.resilience_score / 100.0) * bar_max_w))
        label = f"{h.hostname[:24]} ({h.os_family})"
        parts.append(
            f'<text x="20" y="{y + 19}" fill="#e2e8f0" font-size="12" font-family="monospace">{e(label)}</text>'
        )
        parts.append(
            f'<rect x="{bar_x}" y="{y + 5}" width="{bar_max_w}" height="20" rx="5" fill="#1e293b"/>'
        )
        parts.append(
            f'<rect x="{bar_x}" y="{y + 5}" width="{w}" height="20" rx="5" fill="{fill}"/>'
        )
        parts.append(
            f'<text x="{bar_x + w + 8}" y="{y + 19}" fill="#f8fafc" font-size="12" font-family="monospace" font-weight="bold">{h.resilience_score}/100</text>'
        )
        parts.append(
            f'<text x="{bar_x + bar_max_w + 18}" y="{y + 19}" fill="{fill}" font-size="11" font-family="monospace" font-weight="bold">{e(h.risk_level)}</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def render_fleet_html(report: FleetReport) -> str:
    """Render a CISO/Board-grade, 100% self-contained, offline Enterprise Fleet HTML Dossier."""
    e = html.escape
    risk_color = {
        "CRITICAL": "#dc2626",
        "HIGH": "#ea580c",
        "MODERATE": "#ca8a04",
        "LOW": "#16a34a",
    }
    ov_color = risk_color.get(report.overall_risk, "#334155")

    rows_html = []
    for h in report.hosts:
        c = risk_color.get(h.risk_level, "#64748b")
        idx_s = f"{h.hardening_index}/100" if h.hardening_index is not None else "—"
        top_s = "; ".join(h.top_issues[:3]) or "No active issues"
        rows_html.append(
            "<tr>"
            f"<td><strong>{e(h.hostname)}</strong></td>"
            f"<td><code>{e(h.os_family)}</code></td>"
            f"<td><span class='badge' style='background:{c}'>{e(h.risk_level)}</span></td>"
            f"<td><strong>{h.resilience_score}/100</strong></td>"
            f"<td>{e(idx_s)}</td>"
            f"<td>{h.critical_count} / {h.high_count} / {h.medium_count}</td>"
            f"<td><code>{e(', '.join(h.pillars))}</code></td>"
            f"<td class='muted'>{e(top_s)}</td>"
            "</tr>"
        )

    domain_rows = []
    for d in report.compliance_domains:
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
            "</tr>"
        )

    roadmap_rows = []
    for r in report.roadmap:
        p_col = risk_color.get(r.priority, "#64748b")
        hosts_txt = ", ".join(r.affected_hosts[:5])
        if len(r.affected_hosts) > 5:
            hosts_txt += f" (+{len(r.affected_hosts) - 5} more)"
        roadmap_rows.append(
            "<tr>"
            f"<td><code>{e(r.horizon)}</code></td>"
            f"<td><span class='badge' style='background:{p_col}'>{e(r.priority)}</span></td>"
            f"<td><code>{e(r.rule_id)}</code></td>"
            f"<td><strong>{e(r.title)}</strong><div class='muted'>Hosts ({len(r.affected_hosts)}): {e(hosts_txt)}</div></td>"
            f"<td>{e(r.remediation)}</td>"
            f"<td><code>{e(r.mapping)}</code></td>"
            "</tr>"
        )
    if not roadmap_rows:
        roadmap_rows.append("<tr><td colspan='6'>No open remediation actions across monitored fleet.</td></tr>")

    residual_rows = []
    for rr in report.residual_risk_register:
        imp_bg = "#ea580c" if rr.impact == "HIGH" else "#ca8a04"
        residual_rows.append(
            "<tr>"
            f"<td><code>{e(rr.risk_id)}</code></td>"
            f"<td><span class='badge' style='background:{imp_bg}'>{e(rr.impact)}</span></td>"
            f"<td><strong>{e(rr.residual_risk_entry)}</strong><div class='muted'>{e(rr.gap_source)} &middot; {e(rr.affected_scope)}</div></td>"
            f"<td><code>{e(rr.mitre_exposure)}</code></td>"
            f"<td><code>{e(rr.iso_nis2)}</code></td>"
            f"<td>{e(rr.closure_action)}<div class='muted'>{e(rr.review_cadence)}</div></td>"
            "</tr>"
        )
    if not residual_rows:
        residual_rows.append(
            "<tr><td colspan='6'>Full 6-pillar telemetry coverage achieved with 0 unprivileged blind spots across monitored hosts.</td></tr>"
        )

    blind_html = ""
    if report.blind_spots:
        items = "".join(f"<li><code>{e(b)}</code></li>" for b in report.blind_spots)
        blind_html = (
            "<section class='card warn-box'>"
            "<h2>Fleet Blind Spots &amp; Unprivileged Checks (Transparency Disclosure)</h2>"
            f"<ul>{items}</ul>"
            "</section>"
        )

    os_badges = " ".join(
        f"<span class='chip chip-os'>{e(k.upper())}: {v}</span>" for k, v in report.os_breakdown.items()
    )
    chips: list[str] = [f"<span class='chip chip-mitre'>MITRE: {e(t)}</span>" for t in report.mitre_techniques]
    chips.extend(f"<span class='chip chip-ioc'>IoC: {e(i)}</span>" for i in report.unique_iocs)
    chips_html = (
        f"<div class='chips'>{''.join(chips)}</div>"
        if chips
        else "<p class='muted'>No MITRE techniques or external IoCs flagged across current fleet reports.</p>"
    )
    svg_chart = _render_fleet_posture_svg(report)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>aegis-open Enterprise Fleet Dossier — {e(report.organization)}</title>
<style>
  :root {{ --bg:#0b1120; --card:#111827; --bd:#1f2937; --fg:#f1f5f9; --mut:#94a3b8; --acc:#38bdf8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:24px; background:var(--bg); color:var(--fg); font:14px/1.55 system-ui,-apple-system,Segoe UI,sans-serif; }}
  .wrap {{ max-width:1200px; margin:0 auto; }}
  header {{ display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:16px; border-bottom:1px solid var(--bd); padding-bottom:16px; margin-bottom:20px; }}
  h1 {{ margin:0 0 6px; font-size:22px; }}
  h2 {{ margin:0 0 12px; font-size:16px; color:var(--acc); }}
  .meta {{ color:var(--mut); font-size:12px; }}
  .pill {{ display:inline-block; padding:6px 14px; border-radius:999px; font-weight:700; color:#fff; background:{ov_color}; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(185px,1fr)); gap:14px; margin-bottom:20px; }}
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
  .muted {{ color:var(--mut); font-size:12px; }}
  .chips {{ display:flex; flex-wrap:wrap; gap:6px; margin-top:10px; }}
  .chip {{ display:inline-block; padding:3px 9px; border-radius:999px; font:11px monospace; border:1px solid var(--bd); }}
  .chip-os {{ background:#1e293b; border-color:#38bdf8; color:#bae6fd; }}
  .chip-mitre {{ background:#1e293b; border-color:#f59e0b; color:#fde68a; }}
  .chip-ioc {{ background:#450a0a; border-color:#ef4444; color:#fecaca; }}
  footer {{ color:var(--mut); font-size:12px; margin-top:20px; border-top:1px solid var(--bd); padding-top:12px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>aegis-open v{e(__version__)} — Enterprise Fleet Cyber Resilience Dossier</h1>
      <div class="meta">
        Organization: <strong>{e(report.organization)}</strong> &middot;
        Fleet Run ID: <code>{e(report.fleet_run_id)}</code> &middot;
        UTC: <code>{e(report.timestamp_utc)}</code> &middot;
        Reports Ingested: <code>{report.files_ingested}</code>
      </div>
      <div class="chips">{os_badges}</div>
    </div>
    <div><span class="pill">FLEET RISK: {e(report.overall_risk)}</span></div>
  </header>

  <section class="grid">
    <div class="kpi"><div class="lbl">Avg Fleet Resilience</div><div class="val">{report.average_resilience} / 100</div></div>
    <div class="kpi"><div class="lbl">Monitored Hosts</div><div class="val">{report.hosts_count}</div></div>
    <div class="kpi"><div class="lbl">Critical / High Findings</div><div class="val">{report.total_critical} / {report.total_high}</div></div>
    <div class="kpi"><div class="lbl">MITRE Techniques</div><div class="val">{len(report.mitre_techniques)}</div></div>
    <div class="kpi"><div class="lbl">External IoCs</div><div class="val">{len(report.unique_iocs)}</div></div>
  </section>

  <section class="card">
    <h2>Multi-OS Fleet Cyber Resilience Posture (Windows / Linux / macOS)</h2>
    {svg_chart}
  </section>

  <section class="card">
    <h2>Host Inventory &amp; Per-Endpoint Risk Matrix</h2>
    <table>
      <thead><tr><th>Host</th><th>OS</th><th>Risk</th><th>Resilience</th><th>Hardening</th><th>C / H / M</th><th>Pillars</th><th>Top Issues</th></tr></thead>
      <tbody>{''.join(rows_html) or '<tr><td colspan="8">No host reports ingested.</td></tr>'}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>Consolidated ISO/IEC 27001:2022 &amp; NIS2 Art. 21(2) Fleet Readiness</h2>
    <table>
      <thead><tr><th>ISO 27001</th><th>NIS2</th><th>Control Domain</th><th>Status</th><th>Fleet Evidence</th></tr></thead>
      <tbody>{''.join(domain_rows)}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>Prioritized Fleet Remediation Roadmap (Deduplicated Across Hosts)</h2>
    <table>
      <thead><tr><th>Horizon</th><th>Priority</th><th>Rule</th><th>Issue &amp; Affected Hosts</th><th>Dry-Run Remediation</th><th>Mapping</th></tr></thead>
      <tbody>{''.join(roadmap_rows)}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>Aggregated MITRE ATT&amp;CK Coverage &amp; External IoCs (Human-in-the-Loop Required)</h2>
    {chips_html}
  </section>

  <section class="card">
    <h2>Fleet Coverage Gaps &amp; Blind Spots -&gt; Board Residual Risk Register</h2>
    <p class="muted">Maps missing telemetry pillars and unprivileged host blind spots directly to board-visible residual risk entries (recommended quarterly ISMS &amp; detection-drift review).</p>
    <table>
      <thead><tr><th>Risk ID</th><th>Impact</th><th>Board Residual Risk Entry &amp; Affected Scope</th><th>ATT&amp;CK Exposure</th><th>ISO / NIS2</th><th>Quarterly Closure Action</th></tr></thead>
      <tbody>{''.join(residual_rows)}</tbody>
    </table>
  </section>

  {blind_html}

  <footer>
    100% offline, zero-external-JS Executive Fleet Dossier generated by <code>aegis-open v{e(__version__)}</code>.
    Empirical technical aggregation across endpoints; does not by itself certify ISO/IEC 27001, NIS2, or GDPR compliance.
  </footer>
</div>
</body>
</html>
"""
