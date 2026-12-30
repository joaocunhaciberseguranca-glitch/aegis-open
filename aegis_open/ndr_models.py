"""Normalized event and behavioral alert models for aegis-open Module 2 (Lightweight NDR)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

VALID_ALERT_SEVERITIES = frozenset({"critical", "high", "medium", "low"})


@dataclass(frozen=True)
class NormalizedEvent:
    timestamp_utc: str
    epoch_ts: float
    source: str  # suricata | wazuh | dlp
    event_type: str  # flow | dns | tls | http | alert | dlp_usb
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: int | None = None
    domain: str = ""
    proto: str = ""
    bytes_out: int = 0
    bytes_in: int = 0
    host: str = ""
    user: str = ""
    severity: str = "low"
    rule_name: str = ""
    mitre: str = ""
    raw_summary: str = ""


@dataclass(frozen=True)
class NDRAlert:
    alert_id: str
    rule_id: str
    title: str
    severity: str  # critical | high | medium | low
    risk_score: int  # 0-100
    confidence: str  # high | medium | low
    mitre: str
    src_entity: str
    target: str
    explanation: str
    evidence_count: int
    first_seen_utc: str
    last_seen_utc: str
    recommended_action: str
    iocs: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.severity not in VALID_ALERT_SEVERITIES:
            raise ValueError(f"Invalid NDR alert severity: {self.severity!r}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class NDRReport:
    run_id: str
    timestamp_utc: str
    mode: str  # detect | learn
    sources_ingested: dict[str, int]
    total_events: int
    skipped_lines: int
    max_risk_score: int
    alerts: list[NDRAlert]
    extracted_iocs: list[str]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["alerts"] = [a.to_dict() for a in self.alerts]
        return data
