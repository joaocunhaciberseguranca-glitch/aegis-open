"""Enterprise Multi-Host Fleet Consolidation & Executive HTML Dossier (aegis-open fleet-report).

Aggregates saved JSON reports from multiple Windows, Linux, and macOS hosts (audit, GRC dossier,
triage, hunt, fim, ndr, ai-guard) into a single offline executive fleet dashboard (zero external JS/CSS).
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

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["hosts"] = [h.to_dict() for h in self.hosts]
        return data


def _classify_json_report(obj: dict[str, Any]) -> str:
    if "hardening_index" in obj and "findings" in obj:
        return "audit"
    if "resilience_score" in obj and "compliance_domains" in obj:
        return "dossier"
    if "scanned_paths" in obj and "suspicious_hashes" in obj:
        return "triage"
    if "memory_telemetry" in obj and "findings" in obj:
        return "hunt"
    if "baseline_name" in obj and "changes" in obj:
        return "fim"
    if "alerts" in obj and "extracted_iocs" in obj:
        return "ndr"
    if "agent_events_checked" in obj and "findings" in obj:
        return "ai-guard"
    return "unknown"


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
                if st in {"WARNING", "SUGGESTION"}:
                    if sev == "critical":
                        bucket["critical"] += 1
                    elif sev == "high":
                        bucket["high"] += 1
                    else:
                        bucket["medium"] += 1
                    bucket["issues"].append(f"[{f.get('check_id')}] {f.get('title')}")
                    if f.get("mitre"):
                        mitre_set.add(str(f["mitre"]).upper())
        elif kind == "dossier":
            bucket["dossier_score"] = int(obj.get("resilience_score", 0))
            if obj.get("hardening_index") is not None and bucket["hardening_index"] is None:
                bucket["hardening_index"] = int(obj["hardening_index"])
            for tid in obj.get("mitre_techniques") or []:
                mitre_set.add(str(tid).upper())
            for ioc in obj.get("extracted_iocs") or []:
                unique_iocs.add(str(ioc))
            for act in obj.get("roadmap") or []:
                pr = str(act.get("priority", "")).upper()
                if pr == "CRITICAL":
                    bucket["critical"] += 1
                elif pr == "HIGH":
                    bucket["high"] += 1
                else:
                    bucket["medium"] += 1
                bucket["issues"].append(str(act.get("title") or ""))
        elif kind in {"triage", "hunt", "ai-guard"}:
            for f in obj.get("findings") or []:
                sev = str(f.get("severity", "medium")).lower()
                if sev == "critical":
                    bucket["critical"] += 1
                elif sev == "high":
                    bucket["high"] += 1
                else:
                    bucket["medium"] += 1
                bucket["issues"].append(f"[{f.get('rule_id')}] {f.get('title')}")
                if f.get("mitre"):
                    mitre_set.add(str(f["mitre"]).upper())
        elif kind == "fim":
            for c in obj.get("changes") or []:
                sev = str(c.get("severity", "high")).lower()
                if sev == "critical":
                    bucket["critical"] += 1
                elif sev == "high":
                    bucket["high"] += 1
                else:
                    bucket["medium"] += 1
                bucket["issues"].append(f"[FIM:{c.get('change_type')}] {Path(str(c.get('path', ''))).name}")
                if c.get("mitre"):
                    mitre_set.add(str(c["mitre"]).upper())
        elif kind == "ndr":
            for ioc in obj.get("extracted_iocs") or []:
                unique_iocs.add(str(ioc))
            for a in obj.get("alerts") or []:
                sev = str(a.get("severity", "high")).lower()
                if sev == "critical":
                    bucket["critical"] += 1
                elif sev == "high":
                    bucket["high"] += 1
                else:
                    bucket["medium"] += 1
                bucket["issues"].append(f"[{a.get('rule_id')}] {a.get('target')}")
                if a.get("mitre"):
                    mitre_set.add(str(a["mitre"]).upper())

    host_summaries: list[FleetHostSummary] = []
    os_breakdown: dict[str, int] = {}
    for _, b in sorted(host_buckets.items()):
        if b["dossier_score"] is not None:
            r_score = b["dossier_score"]
        else:
            base = b["hardening_index"] if b["hardening_index"] is not None else 100
            r_score = max(0, min(100, base - b["critical"] * 20 - b["high"] * 8 - b["medium"] * 3))
        if b["critical"] > 0 or r_score < 45:
            r_lvl = "CRITICAL"
        elif b["high"] >= 2 or r_score < 70:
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
    if tot_crit > 0 or avg_score < 45:
        overall = "CRITICAL"
    elif tot_high > 0 or avg_score < 70:
        overall = "HIGH"
    elif avg_score < 88:
        overall = "MODERATE"
    else:
        overall = "LOW"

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
            f"| Hardening {idx_s} | CRIT={h.critical_count} HIGH={h.high_count} | Pillars: {','.join(h.pillars)}"
        )
    return "\n".join(lines) + "\n"


def render_fleet_html(report: FleetReport) -> str:
    """Render a 100% self-contained, offline, zero-external-JS enterprise Fleet HTML Dossier."""
    e = html.escape
    risk_color = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MODERATE": "#eab308",
        "LOW": "#22c55e",
    }
    rows_html = []
    for h in report.hosts:
        c = risk_color.get(h.risk_level, "#94a3b8")
        idx_s = f"{h.hardening_index}/100" if h.hardening_index is not None else "—"
        top_s = "; ".join(h.top_issues[:3]) or "No active issues"
        rows_html.append(
            "<tr>"
            f"<td><strong>{e(h.hostname)}</strong></td>"
            f"<td>{e(h.os_family)}</td>"
            f"<td><span class='badge' style='background:{c}'>{e(h.risk_level)}</span></td>"
            f"<td>{h.resilience_score}/100</td>"
            f"<td>{e(idx_s)}</td>"
            f"<td>{h.critical_count} / {h.high_count} / {h.medium_count}</td>"
            f"<td>{e(', '.join(h.pillars))}</td>"
            f"<td class='muted'>{e(top_s)}</td>"
            "</tr>"
        )
    os_badges = " ".join(
        f"<span class='pill'>{e(k.upper())}: {v}</span>" for k, v in report.os_breakdown.items()
    )
    ioc_list = ", ".join(e(x) for x in report.unique_iocs[:30]) or "None"
    mitre_list = ", ".join(e(x) for x in report.mitre_techniques[:30]) or "None"
    ov_color = risk_color.get(report.overall_risk, "#94a3b8")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>aegis-open Fleet Dossier — {e(report.organization)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:24px; }}
  .wrap {{ max-width:1200px; margin:0 auto; }}
  .hdr {{ background:#1e293b; border:1px solid #334155; border-radius:12px; padding:20px 24px; margin-bottom:20px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:14px; margin-bottom:20px; }}
  .card {{ background:#1e293b; border:1px solid #334155; border-radius:10px; padding:16px; }}
  .card .lbl {{ font-size:12px; color:#94a3b8; text-transform:uppercase; }}
  .card .val {{ font-size:26px; font-weight:700; margin-top:6px; }}
  .badge {{ display:inline-block; padding:3px 9px; border-radius:999px; font-size:11px; font-weight:700; color:#fff; }}
  .pill {{ display:inline-block; padding:4px 10px; border-radius:6px; background:#334155; font-size:12px; margin-right:6px; }}
  table {{ width:100%; border-collapse:collapse; background:#1e293b; border-radius:10px; overflow:hidden; margin-bottom:20px; }}
  th, td {{ padding:11px 12px; border-bottom:1px solid #334155; text-align:left; font-size:13px; }}
  th {{ background:#0b1220; color:#94a3b8; font-weight:600; }}
  .muted {{ color:#94a3b8; font-size:12px; }}
  .foot {{ font-size:12px; color:#64748b; margin-top:16px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <h1 style="margin:0 0 6px 0;">aegis-open v{e(__version__)} — Enterprise Fleet Cyber Resilience Dossier</h1>
    <div class="muted">Organization: <strong>{e(report.organization)}</strong> &middot; Fleet ID: {e(report.fleet_run_id)} &middot; UTC: {e(report.timestamp_utc)}</div>
    <div style="margin-top:10px;">{os_badges}</div>
  </div>
  <div class="grid">
    <div class="card"><div class="lbl">Overall Fleet Risk</div><div class="val" style="color:{ov_color}">{e(report.overall_risk)}</div></div>
    <div class="card"><div class="lbl">Avg Resilience Score</div><div class="val">{report.average_resilience} / 100</div></div>
    <div class="card"><div class="lbl">Monitored Hosts</div><div class="val">{report.hosts_count}</div></div>
    <div class="card"><div class="lbl">Critical / High</div><div class="val">{report.total_critical} / {report.total_high}</div></div>
    <div class="card"><div class="lbl">External IoCs</div><div class="val">{len(report.unique_iocs)}</div></div>
  </div>
  <table>
    <thead><tr><th>Host</th><th>OS</th><th>Risk</th><th>Resilience</th><th>Hardening</th><th>C / H / M</th><th>Pillars</th><th>Top Issues</th></tr></thead>
    <tbody>{''.join(rows_html) or '<tr><td colspan="8">No host reports ingested.</td></tr>'}</tbody>
  </table>
  <div class="card">
    <div class="lbl">Aggregated MITRE ATT&amp;CK Techniques</div>
    <p style="font-size:13px;">{mitre_list}</p>
    <div class="lbl">Aggregated External IoCs (Human-in-the-Loop Review Required)</div>
    <p style="font-size:13px;">{ioc_list}</p>
  </div>
  <div class="foot">100% offline self-contained HTML generated by aegis-open v{e(__version__)}. Empirical technical aggregation; does not by itself certify ISO 27001, NIS2, or GDPR compliance.</div>
</div>
</body>
</html>
"""
