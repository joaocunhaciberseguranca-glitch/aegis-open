"""Core immutable data models and deterministic Hardening Index scoring."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

VALID_STATUSES = frozenset({"PASS", "WARNING", "SUGGESTION", "SKIPPED"})
SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}


@dataclass(frozen=True)
class Finding:
    check_id: str
    title: str
    status: str  # PASS | WARNING | SUGGESTION | SKIPPED
    severity: str  # critical | high | medium | low
    category: str
    detail: str
    remediation_dry_run: str
    cis: str
    iso27001: str
    nis2: str
    mitre: str = ""

    def __post_init__(self) -> None:
        if self.status not in VALID_STATUSES:
            raise ValueError(f"Invalid finding status: {self.status!r}")
        if self.severity not in SEVERITY_WEIGHTS:
            raise ValueError(f"Invalid finding severity: {self.severity!r}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HostSnapshot:
    os_family: str  # windows | linux
    hostname_label: str
    os_version: str
    checks: dict[str, Any] = field(default_factory=dict)
    packages: list[dict[str, str]] = field(default_factory=list)


@dataclass(frozen=True)
class AuditReport:
    run_id: str
    timestamp_utc: str
    os_family: str
    hostname_label: str
    hardening_index: int
    warnings_count: int
    suggestions_count: int
    passed_count: int
    skipped_count: int
    findings: list[Finding]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


def compute_hardening_index(findings: list[Finding]) -> int:
    """Compute a weighted 0-100 Hardening Index (Lynis-inspired).

    - PASS earns full weight.
    - SUGGESTION earns half weight (non-critical improvement).
    - WARNING earns 0 points (actionable security risk).
    - SKIPPED is excluded from denominator; if all checks are skipped, returns 0.
    """
    total_weight = 0.0
    earned_weight = 0.0
    for f in findings:
        if f.status == "SKIPPED":
            continue
        w = float(SEVERITY_WEIGHTS.get(f.severity, 1))
        total_weight += w
        if f.status == "PASS":
            earned_weight += w
        elif f.status == "SUGGESTION":
            earned_weight += 0.5 * w

    if total_weight <= 0.0:
        return 0
    return max(0, min(100, round((earned_weight / total_weight) * 100)))
