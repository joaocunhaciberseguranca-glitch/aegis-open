"""Risk-Based Vulnerability Management (RBVM) Engine: CVSS + EPSS + CISA KEV + Asset Context.

Strictly offline: evaluates local software inventories against a local threat-intel
cache (populated offline or via opt-in deploy/sync_threat_intel.py).
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

VALID_TIERS = frozenset({"workstation", "server", "tier0"})


@dataclass(frozen=True)
class AssetContext:
    tier: str = "workstation"  # workstation | server | tier0
    internet_facing: bool = False
    handles_pii: bool = False

    def __post_init__(self) -> None:
        if self.tier not in VALID_TIERS:
            raise ValueError(f"Invalid asset tier: {self.tier!r}. Expected workstation, server, or tier0.")


@dataclass(frozen=True)
class VulnerabilityRecord:
    cve_id: str
    package: str
    affected_below: str
    cvss: float  # 0.0 - 10.0
    epss: float  # 0.0 - 1.0
    in_kev: bool = False
    summary: str = ""
    fixed_version: str = ""


@dataclass(frozen=True)
class PrioritizedVuln:
    cve_id: str
    package: str
    installed_version: str
    fixed_version: str
    cvss: float
    epss: float
    in_kev: bool
    priority: str  # P0 | P1 | P2 | P3
    sla: str
    rbvm_score: int  # 0 - 100
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse_ver(version: str) -> tuple[int, ...]:
    parts = [int(p) for p in re.findall(r"\d+", version)]
    return tuple(parts) if parts else (0,)


def score_vulnerability(
    vuln: VulnerabilityRecord,
    installed_version: str,
    context: AssetContext,
) -> PrioritizedVuln:
    """Compute explainable RBVM score (0-100), Priority (P0-P3), and SLA."""
    cvss_clamped = max(0.0, min(10.0, float(vuln.cvss)))
    epss_clamped = max(0.0, min(1.0, float(vuln.epss)))

    # Base score combines technical severity (CVSS) + real-world exploit likelihood (EPSS)
    score = (cvss_clamped * 4.5) + (epss_clamped * 35.0)
    reasons: list[str] = [f"CVSS={cvss_clamped:.1f}", f"EPSS={epss_clamped * 100:.1f}%"]

    if vuln.in_kev:
        score += 30.0
        reasons.append("CISA KEV (actively exploited)")

    if context.tier == "tier0":
        score += 15.0
        reasons.append("Tier-0 critical asset")
    elif context.tier == "server":
        score += 8.0
        reasons.append("Server asset")

    if context.internet_facing:
        score += 12.0
        reasons.append("Internet-facing")

    if context.handles_pii:
        score += 5.0
        reasons.append("Processes PII/GDPR data")

    final_score = max(0, min(100, round(score)))

    # Deterministic priority tiers (KEV always P0; high EPSS on critical/exposed asset -> P0/P1)
    if vuln.in_kev or (epss_clamped >= 0.50 and (context.tier == "tier0" or context.internet_facing)):
        priority = "P0"
        sla = "24-72h (Urgent)"
    elif final_score >= 70 or (epss_clamped >= 0.25 and cvss_clamped >= 7.0):
        priority = "P1"
        sla = "7 days (High)"
    elif final_score >= 45:
        priority = "P2"
        sla = "14 days (Medium)"
    else:
        priority = "P3"
        sla = "30 days (Scheduled)"

    return PrioritizedVuln(
        cve_id=vuln.cve_id,
        package=vuln.package,
        installed_version=installed_version,
        fixed_version=vuln.fixed_version or vuln.affected_below,
        cvss=cvss_clamped,
        epss=epss_clamped,
        in_kev=vuln.in_kev,
        priority=priority,
        sla=sla,
        rbvm_score=final_score,
        rationale=", ".join(reasons),
    )


def load_intel_cache(path: Path) -> list[VulnerabilityRecord]:
    """Load offline RBVM vulnerability records from a local JSON cache file."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid intel cache JSON '{path}': {exc}") from exc

    entries = raw.get("vulnerabilities") if isinstance(raw, dict) else raw
    if not isinstance(entries, list):
        raise ValueError("Intel cache JSON must contain a 'vulnerabilities' list.")  # noqa: TRY004

    records: list[VulnerabilityRecord] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cve_id") or "").strip()
        pkg = str(item.get("package") or "").strip().lower()
        aff = str(item.get("affected_below") or "").strip()
        if not (cve_id and pkg and aff):
            continue
        records.append(
            VulnerabilityRecord(
                cve_id=cve_id,
                package=pkg,
                affected_below=aff,
                cvss=float(item.get("cvss", 5.0)),
                epss=float(item.get("epss", 0.01)),
                in_kev=bool(item.get("in_kev", False)),
                summary=str(item.get("summary") or ""),
                fixed_version=str(item.get("fixed_version") or aff),
            )
        )
    return records


def prioritize_packages(
    packages: list[dict[str, str]],
    intel_records: list[VulnerabilityRecord],
    context: AssetContext,
) -> list[PrioritizedVuln]:
    """Match installed packages against local intel records and return RBVM-sorted findings."""
    by_pkg: dict[str, list[VulnerabilityRecord]] = {}
    for rec in intel_records:
        by_pkg.setdefault(rec.package.lower(), []).append(rec)

    matched: list[PrioritizedVuln] = []
    seen: set[tuple[str, str, str]] = set()
    for pkg in packages:
        name = str(pkg.get("name") or "").strip().lower()
        ver = str(pkg.get("version") or "").strip()
        if not name or not ver or name not in by_pkg:
            continue
        inst_tuple = _parse_ver(ver)
        for rec in by_pkg[name]:
            if inst_tuple < _parse_ver(rec.affected_below):
                key = (rec.cve_id, name, ver)
                if key not in seen:
                    seen.add(key)
                    matched.append(score_vulnerability(rec, ver, context))

    prio_rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    matched.sort(key=lambda m: (prio_rank[m.priority], -m.rbvm_score, m.cve_id))
    return matched


def render_rbvm_terminal(
    results: list[PrioritizedVuln],
    context: AssetContext,
    total_packages: int,
) -> str:
    sep = "=" * 72
    lines = [
        sep,
        "  aegis-open — Risk-Based Vulnerability Management (RBVM)",
        sep,
        f"  Asset Context   : tier={context.tier} | internet_facing={context.internet_facing} | pii={context.handles_pii}",
        f"  Packages Checked: {total_packages} | Matched CVEs: {len(results)}",
        sep,
    ]
    if not results:
        lines.append("\n  [OK] No matched CVEs in the loaded intel cache.\n")
        return "\n".join(lines)

    for v in results:
        kev_tag = " [CISA KEV]" if v.in_kev else ""
        lines.append(
            f"\n  [{v.priority}] {v.cve_id}{kev_tag} — {v.package}=={v.installed_version} -> fix >= {v.fixed_version}"
        )
        lines.append(f"      RBVM Score : {v.rbvm_score}/100  |  SLA: {v.sla}")
        lines.append(f"      Rationale  : {v.rationale}")

    return "\n".join(lines) + "\n"
