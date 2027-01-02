"""Continuous Multi-Pillar Dwell-Time Reducer (aegis-open sentinel).

Designed directly to collapse attacker dwell time (industry average ~260 days -> minutes/seconds)
without alert fatigue, zero third-party deps, zero network egress, and optional automatic
ISO/IEC 27037 forensic evidence preservation when a NEW CRITICAL indicator appears.
"""

from __future__ import annotations

import hashlib
import json
import platform
import sqlite3
import tempfile
import time
import uuid
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .ai_guard import run_ai_guard
from .dfir_triage import create_forensic_bundle, run_dfir_triage
from .fim import FIMStore, check_fim_baseline
from .notifier import append_alert_jsonl, send_local_desktop_notification
from .rootkit_hunt import run_local_hunt
from .storage import _restrict_permissions, default_db_path


@dataclass(frozen=True)
class SentinelAlert:
    signature: str
    pillar: str
    rule_id: str
    severity: str
    mitre: str
    title: str
    detail: str
    is_new: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SentinelCycleReport:
    run_id: str
    timestamp_utc: str
    hostname_label: str
    pillars_run: list[str]
    total_findings: int
    new_alerts: list[SentinelAlert]
    max_new_severity: str
    auto_bundle_path: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["new_alerts"] = [a.to_dict() for a in self.new_alerts]
        return data


class SentinelStateStore:
    """SQLite WAL state store so sentinel alerts only once per unique finding signature (zero alert fatigue)."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = (db_path or default_db_path()).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        _restrict_permissions(self.db_path.parent)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sentinel_seen (
                    signature TEXT PRIMARY KEY,
                    first_seen_utc TEXT NOT NULL,
                    last_seen_utc TEXT NOT NULL,
                    pillar TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sentinel_baselines (
                    key TEXT PRIMARY KEY,
                    value_hash TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    updated_utc TEXT NOT NULL
                )
                """
            )
        _restrict_permissions(self.db_path)

    def check_and_update_baseline(self, key: str, items: list[str], now_utc: str) -> tuple[bool, list[str]]:
        """Compare sorted item list against stored SQLite baseline. Returns (changed, newly_added_items)."""
        norm = sorted({s.strip() for s in items if s.strip()})
        digest = hashlib.sha256("\n".join(norm).encode("utf-8")).hexdigest()
        summary = json.dumps(norm, ensure_ascii=False)
        with closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT value_hash, summary FROM sentinel_baselines WHERE key=?",
                (key,),
            ).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO sentinel_baselines (key, value_hash, summary, updated_utc) VALUES (?, ?, ?, ?)",
                    (key, digest, summary, now_utc),
                )
                return False, []
            if row["value_hash"] == digest:
                return False, []
            try:
                old_set = set(json.loads(row["summary"]))
            except ValueError:
                old_set = set()
            added = sorted(set(norm) - old_set)
            conn.execute(
                "UPDATE sentinel_baselines SET value_hash=?, summary=?, updated_utc=? WHERE key=?",
                (digest, summary, now_utc, key),
            )
            return True, added

    def mark_and_filter_new(self, alerts: list[SentinelAlert], now_utc: str) -> list[SentinelAlert]:
        new_ones: list[SentinelAlert] = []
        with closing(self._connect()) as conn, conn:
            for a in alerts:
                row = conn.execute(
                    "SELECT signature FROM sentinel_seen WHERE signature=?",
                    (a.signature,),
                ).fetchone()
                if row is None:
                    conn.execute(
                        """
                        INSERT INTO sentinel_seen (signature, first_seen_utc, last_seen_utc, pillar, rule_id, severity)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (a.signature, now_utc, now_utc, a.pillar, a.rule_id, a.severity),
                    )
                    new_ones.append(a)
                else:
                    conn.execute(
                        "UPDATE sentinel_seen SET last_seen_utc=? WHERE signature=?",
                        (now_utc, a.signature),
                    )
        _restrict_permissions(self.db_path)
        return new_ones


def _make_sig(pillar: str, rule_id: str, key: str) -> str:
    raw = f"{pillar}|{rule_id}|{key}".encode("utf-8", errors="replace")
    return hashlib.sha256(raw).hexdigest()[:24]


def _snapshot_ssh_authorized_keys(extra_paths: list[Path] | None = None) -> list[str]:
    """Read-only fingerprint list of SSH authorized_keys entries (never logs private keys)."""
    entries: list[str] = []
    candidates: list[Path] = []
    if extra_paths is not None:
        candidates.extend(extra_paths)
    else:
        candidates.append(Path.home() / ".ssh" / "authorized_keys")
        root_ak = Path("/root/.ssh/authorized_keys")
        if root_ak.is_file():
            candidates.append(root_ak)
    for ak in candidates:
        if not ak.is_file():
            continue
        try:
            for line in ak.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                fp = hashlib.sha256(s.encode("utf-8")).hexdigest()[:16]
                entries.append(f"{ak.name}:sha256:{fp}")
        except OSError:
            continue
    return sorted(set(entries))


def _snapshot_local_admin_members() -> list[str]:
    """Read-only snapshot of local privileged group members (Linux /etc/group sudo/wheel)."""
    members: list[str] = []
    grp = Path("/etc/group")
    if grp.is_file():
        try:
            for line in grp.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = line.split(":")
                if len(parts) >= 4 and parts[0] in {"sudo", "wheel", "admin"} and parts[3].strip():
                    for m in parts[3].split(","):
                        if m.strip():
                            members.append(f"{parts[0]}:{m.strip()}")
        except OSError:
            pass
    return sorted(set(members))


def run_sentinel_cycle(
    state_store: SentinelStateStore,
    *,
    triage_paths: list[Path] | None = None,
    fim_baseline_name: str | None = None,
    fim_store: FIMStore | None = None,
    ai_paths: list[Path] | None = None,
    agent_log: Path | None = None,
    ssh_keys_paths: list[Path] | None = None,
    include_hunt: bool = True,
    check_host_antiforensics: bool = True,
    notify: bool = False,
    alert_log: Path | None = None,
    auto_bundle_dir: Path | None = None,
) -> SentinelCycleReport:
    """Execute one lightweight multi-pillar dwell-time sweep, deduplicating against SQLite state."""
    now_utc = datetime.now(timezone.utc).isoformat()
    hostname = platform.node() or "unknown-host"
    pillars_run: list[str] = []
    all_alerts: list[SentinelAlert] = []
    evidence_blobs: dict[str, dict[str, Any]] = {}

    # 1. DFIR Triage (masquerading binaries, ADS, timestomp, IAB SSH/admins, LOLBins)
    pillars_run.append("triage")
    tri_rep = run_dfir_triage(
        scan_paths=triage_paths,
        check_host_antiforensics=check_host_antiforensics,
        max_files=1500,
    )
    evidence_blobs["sentinel_triage.json"] = tri_rep.to_dict()
    for f in tri_rep.findings:
        ev_key = "|".join(f.evidence[:3]) or f.detail
        all_alerts.append(
            SentinelAlert(
                signature=_make_sig("triage", f.rule_id, ev_key),
                pillar="triage",
                rule_id=f.rule_id,
                severity=f.severity,
                mitre=f.mitre,
                title=f.title,
                detail=f.detail,
                is_new=True,
            )
        )

    # 2. Persistence & Live Memory Hunt (optional, enabled by default)
    if include_hunt:
        pillars_run.append("hunt")
        hunt_rep = run_local_hunt()
        evidence_blobs["sentinel_hunt.json"] = hunt_rep.to_dict()
        for h in hunt_rep.findings:
            ev_key = "|".join(h.evidence[:3]) or h.detail
            all_alerts.append(
                SentinelAlert(
                    signature=_make_sig("hunt", h.rule_id, ev_key),
                    pillar="hunt",
                    rule_id=h.rule_id,
                    severity=h.severity,
                    mitre=h.mitre,
                    title=h.title,
                    detail=h.detail,
                    is_new=True,
                )
            )

    # 3. FIM 2.0 check (canaries, magic-byte header integrity, 4KB entropy, burst)
    if fim_baseline_name:
        pillars_run.append("fim")
        f_store = fim_store or FIMStore(state_store.db_path)
        try:
            fim_rep = check_fim_baseline(fim_baseline_name, f_store)
            evidence_blobs["sentinel_fim.json"] = fim_rep.to_dict()
            for c in fim_rep.changes:
                all_alerts.append(
                    SentinelAlert(
                        signature=_make_sig("fim", c.change_type, f"{c.path}|{c.new_sha256 or c.old_sha256}"),
                        pillar="fim",
                        rule_id=f"FIM-{c.change_type}",
                        severity=c.severity,
                        mitre=c.mitre,
                        title=f"{c.change_type}: {Path(c.path).name}",
                        detail=c.detail,
                        is_new=True,
                    )
                )
        except ValueError:
            pass

    # 4. Deterministic AI & MCP Supervisor
    if ai_paths is not None or agent_log is not None:
        pillars_run.append("ai-guard")
        ai_rep = run_ai_guard(scan_paths=ai_paths, agent_log=agent_log, check_local_ports=True)
        evidence_blobs["sentinel_ai_guard.json"] = ai_rep.to_dict()
        for af in ai_rep.findings:
            ev_key = "|".join(af.evidence[:3]) or af.detail
            all_alerts.append(
                SentinelAlert(
                    signature=_make_sig("ai-guard", af.rule_id, ev_key),
                    pillar="ai-guard",
                    rule_id=af.rule_id,
                    severity=af.severity,
                    mitre=af.mitre,
                    title=af.title,
                    detail=af.detail,
                    is_new=True,
                )
            )

    # 5. IAB Persistence Delta Tracking (SSH authorized_keys & local admin group additions across cycles)
    ssh_entries = _snapshot_ssh_authorized_keys(ssh_keys_paths)
    ssh_changed, ssh_added = state_store.check_and_update_baseline("ssh_authorized_keys", ssh_entries, now_utc)
    if ssh_changed and ssh_added:
        all_alerts.append(
            SentinelAlert(
                signature=_make_sig("sentinel", "SENT-SSH-DELTA-01", "|".join(ssh_added)),
                pillar="sentinel",
                rule_id="SENT-SSH-DELTA-01",
                severity="critical",
                mitre="T1098.004",
                title="New SSH authorized_keys Entry Added Between Sentinel Cycles",
                detail=f"{len(ssh_added)} new SSH key fingerprint(s) detected: {', '.join(ssh_added[:4])}",
                is_new=True,
            )
        )
    if check_host_antiforensics:
        admin_members = _snapshot_local_admin_members()
        adm_changed, adm_added = state_store.check_and_update_baseline("local_admin_members", admin_members, now_utc)
        if adm_changed and adm_added:
            all_alerts.append(
                SentinelAlert(
                    signature=_make_sig("sentinel", "SENT-ADMIN-DELTA-01", "|".join(adm_added)),
                    pillar="sentinel",
                    rule_id="SENT-ADMIN-DELTA-01",
                    severity="critical",
                    mitre="T1136",
                    title="New Privileged Admin Group Member Added Between Cycles",
                    detail=f"{len(adm_added)} new privileged account(s): {', '.join(adm_added[:4])}",
                    is_new=True,
                )
            )

    new_alerts = state_store.mark_and_filter_new(all_alerts, now_utc)
    sev_rank = {"none": 0, "medium": 1, "high": 2, "critical": 3}
    max_new_sev = "none"
    for na in new_alerts:
        if sev_rank.get(na.severity, 0) > sev_rank[max_new_sev]:
            max_new_sev = na.severity

    run_id = f"sentinel-{uuid.uuid4().hex[:10]}"

    if new_alerts and alert_log is not None:
        for na in new_alerts:
            append_alert_jsonl(
                alert_log,
                {
                    "source": "aegis-open:sentinel",
                    "run_id": run_id,
                    "timestamp_utc": now_utc,
                    "hostname": hostname,
                    "pillar": na.pillar,
                    "rule_id": na.rule_id,
                    "severity": na.severity,
                    "mitre": na.mitre,
                    "title": na.title,
                    "detail": na.detail,
                },
            )

    auto_bundle_path = ""
    if auto_bundle_dir is not None and max_new_sev == "critical":
        auto_bundle_dir.mkdir(parents=True, exist_ok=True)
        ts_slug = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_zip = auto_bundle_dir / f"sentinel_auto_{ts_slug}_{run_id[-6:]}.zip"
        with tempfile.TemporaryDirectory() as td:
            tmp_paths: list[Path] = []
            for fname, blob in evidence_blobs.items():
                p = Path(td) / fname
                with open(p, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(json.dumps(blob, indent=2, ensure_ascii=False) + "\n")
                tmp_paths.append(p)
            if tmp_paths:
                summary = create_forensic_bundle(
                    out_zip,
                    tmp_paths,
                    case_id=f"AUTO-{run_id.upper()}",
                    notes="Automatic ISO/IEC 27037 preservation triggered by aegis-open sentinel on NEW CRITICAL signal.",
                )
                auto_bundle_path = str(summary["bundle_path"])

    if notify and max_new_sev == "critical":
        top = next((a for a in new_alerts if a.severity == "critical"), new_alerts[0])
        send_local_desktop_notification(
            f"AEGIS SENTINEL CRITICAL [{top.rule_id}]",
            f"{top.title} — {top.detail}",
            severity="critical",
        )

    return SentinelCycleReport(
        run_id=run_id,
        timestamp_utc=now_utc,
        hostname_label=hostname,
        pillars_run=pillars_run,
        total_findings=len(all_alerts),
        new_alerts=new_alerts,
        max_new_severity=max_new_sev,
        auto_bundle_path=auto_bundle_path,
    )


def run_sentinel_loop(
    state_store: SentinelStateStore,
    *,
    interval_seconds: float = 300.0,
    max_cycles: int | None = None,
    **kwargs: Any,
) -> list[SentinelCycleReport]:
    reports: list[SentinelCycleReport] = []
    cycles = 0
    while True:
        cycles += 1
        reports.append(run_sentinel_cycle(state_store, **kwargs))
        if max_cycles is not None and cycles >= max_cycles:
            break
        time.sleep(max(0.1, float(interval_seconds)))
    return reports


def render_sentinel_terminal(report: SentinelCycleReport) -> str:
    sep = "=" * 72
    lines = [
        sep,
        f"  aegis-open v{__version__} — Continuous Dwell-Time Sentinel (Read-Only)",
        sep,
        f"  Run ID          : {report.run_id}",
        f"  Host            : {report.hostname_label}",
        f"  Pillars Checked : {', '.join(report.pillars_run)}",
        f"  Alerts          : {len(report.new_alerts)} NEW alert(s) ({report.total_findings} total) | Max New: {report.max_new_severity.upper()}",
        sep,
    ]
    if not report.new_alerts:
        lines.append("\n  [OK] Zero new intrusion, tampering, or AI-policy deltas since last cycle.")
    else:
        for a in report.new_alerts:
            lines.append(f"\n  ! [{a.rule_id}] ({a.severity.upper()} | {a.pillar.upper()} | MITRE {a.mitre}) {a.title}")
            lines.append(f"      Detail : {a.detail}")
    if report.auto_bundle_path:
        lines.append(f"\n  [AUTO-PRESERVED] ISO/IEC 27037 forensic bundle sealed: {report.auto_bundle_path}")
    return "\n".join(lines) + "\n"
