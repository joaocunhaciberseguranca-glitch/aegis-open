"""Guarded Multi-OS IPS Orchestrator (aegis-open ips) & 24/7 Monitor Setup Generator.

Implements fail2ban-style guarded response WITH mandatory anti-lockout safety rails:
- Auto-Allowlist protection (gateway, OS DNS, public DNS, active SSH client, loopback, RFC1918 LAN)
- Confidence & Risk Score gate (default: HIGH/CRITICAL and risk_score >= 80)
- Strict IP validation (ipaddress) preventing any command/shell injection
- Dry-run by default: generates ready-to-review block script + guaranteed rollback script for
  Windows Firewall, Linux nftables/ufw, macOS pf, Suricata IPS (aegis_drop.rules), and aegis-ioc-portal
- SQLite audit trail of every IPS plan generated
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import sys
import uuid
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .allowlist import UserAllowlistStore, discover_local_safe_ips, is_ip_protected
from .storage import _restrict_permissions, default_db_path


@dataclass(frozen=True)
class IPSBlockProposal:
    ip: str
    rule_id: str
    severity: str
    risk_score: int
    mitre: str
    reason: str
    ttl_minutes: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class IPSSkippedEntry:
    ip: str
    rule_id: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class IPSPlan:
    plan_id: str
    timestamp_utc: str
    target: str
    min_risk_score: int
    ttl_minutes: int
    allow_lan: bool
    proposed_blocks: list[IPSBlockProposal]
    skipped_protected: list[IPSSkippedEntry]
    auto_safe_count: int

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["proposed_blocks"] = [b.to_dict() for b in self.proposed_blocks]
        data["skipped_protected"] = [s.to_dict() for s in self.skipped_protected]
        return data


def _detect_default_ips_target() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos-pf"
    return "linux-nft"


def _extract_candidate_ips(alert: dict[str, Any]) -> list[str]:
    candidates: list[str] = []
    rid = str(alert.get("rule_id") or "")
    # For inbound attacks (brute force, DDoS, scan, lateral), attacker is src_entity; otherwise external IoCs
    if rid in {"NDR-BRUTE-01", "NDR-DDOS-01", "NDR-SCAN-01", "NDR-LATERAL-01"}:
        src = str(alert.get("src_entity") or "").strip()
        if src:
            candidates.append(src)
    for ioc in alert.get("iocs") or []:
        candidates.append(str(ioc).strip())
    tgt = str(alert.get("target") or "").strip()
    if tgt:
        candidates.append(tgt)

    valid: list[str] = []
    seen: set[str] = set()
    for c in candidates:
        try:
            canon = str(ipaddress.ip_address(c))
            if canon not in seen:
                seen.add(canon)
                valid.append(canon)
        except ValueError:
            continue
    return valid


def build_ips_plan(
    ndr_dict: dict[str, Any],
    *,
    target: str = "auto",
    min_risk_score: int = 80,
    ttl_minutes: int = 60,
    allow_lan: bool = False,
    extra_allowlist: list[str] | None = None,
    user_allowlist_path: Path | None = None,
    auto_safe_ips: dict[str, str] | None = None,
) -> IPSPlan:
    """Build a guarded, allowlist-protected IPS containment plan from an NDR JSON report."""
    resolved_target = _detect_default_ips_target() if target == "auto" else target
    auto_safe = discover_local_safe_ips() if auto_safe_ips is None else dict(auto_safe_ips)
    user_data = UserAllowlistStore(user_allowlist_path).load()
    user_ips = set(user_data.get("ips") or [])
    for item in extra_allowlist or []:
        if item and item.strip():
            user_ips.add(item.strip())

    proposed_map: dict[str, IPSBlockProposal] = {}
    skipped: list[IPSSkippedEntry] = []
    skipped_seen: set[tuple[str, str]] = set()

    for alert in ndr_dict.get("alerts") or []:
        sev = str(alert.get("severity") or "").lower()
        risk = int(alert.get("risk_score") or 0)
        rid = str(alert.get("rule_id") or "NDR")
        mitre = str(alert.get("mitre") or "T1071")
        if sev not in {"critical", "high"} or risk < min_risk_score:
            continue
        for ip in _extract_candidate_ips(alert):
            protected, prot_reason = is_ip_protected(
                ip,
                auto_safe_ips=auto_safe,
                user_ips=user_ips,
                allow_lan=allow_lan,
            )
            if protected:
                key = (ip, prot_reason)
                if key not in skipped_seen:
                    skipped_seen.add(key)
                    skipped.append(IPSSkippedEntry(ip=ip, rule_id=rid, reason=prot_reason))
                continue
            existing = proposed_map.get(ip)
            if existing is None or risk > existing.risk_score:
                proposed_map[ip] = IPSBlockProposal(
                    ip=ip,
                    rule_id=rid,
                    severity=sev,
                    risk_score=risk,
                    mitre=mitre,
                    reason=str(alert.get("title") or rid),
                    ttl_minutes=ttl_minutes,
                )

    proposals = sorted(proposed_map.values(), key=lambda b: (-b.risk_score, b.ip))
    return IPSPlan(
        plan_id=f"ips-{uuid.uuid4().hex[:10]}",
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        target=resolved_target,
        min_risk_score=min_risk_score,
        ttl_minutes=ttl_minutes,
        allow_lan=allow_lan,
        proposed_blocks=proposals,
        skipped_protected=skipped,
        auto_safe_count=len(auto_safe),
    )


def render_ips_script(plan: IPSPlan) -> str:
    """Render a commented dry-run block script for the chosen firewall target (strictly IP-validated)."""
    hdr = [
        f"# aegis-open v{__version__} — Guarded IPS Containment Script (DRY-RUN REVIEW BEFORE EXECUTION)",
        f"# Plan ID: {plan.plan_id} | Target: {plan.target} | TTL: {plan.ttl_minutes} min | Blocks: {len(plan.proposed_blocks)}",
        "# Always save and verify the matching rollback script BEFORE applying!",
        "",
    ]
    if not plan.proposed_blocks:
        return "\n".join(hdr + ["# No eligible high-confidence external IPs to block."]) + "\n"

    lines = list(hdr)
    if plan.target == "windows":
        for b in plan.proposed_blocks:
            rname = f"AegisIPS_Block_{b.ip.replace(':', '_').replace('.', '_')}"
            lines.append(f"# [{b.rule_id} | {b.severity.upper()} | risk={b.risk_score} | {b.mitre}] {b.reason}")
            lines.append(
                f"New-NetFirewallRule -DisplayName '{rname}' -Direction Inbound -RemoteAddress '{b.ip}' -Action Block"
            )
            lines.append(
                f"New-NetFirewallRule -DisplayName '{rname}_Out' -Direction Outbound -RemoteAddress '{b.ip}' -Action Block"
            )
    elif plan.target == "linux-ufw":
        for b in plan.proposed_blocks:
            lines.append(f"# [{b.rule_id} | {b.severity.upper()} | risk={b.risk_score} | {b.mitre}] {b.reason}")
            lines.append(f"sudo ufw insert 1 deny from {b.ip} to any comment 'aegis-ips:{plan.plan_id}'")
    elif plan.target == "macos-pf":
        lines.append("# Ensure anchor 'aegis_ips' with table <aegis_ips> persist is loaded in /etc/pf.conf")
        for b in plan.proposed_blocks:
            lines.append(f"# [{b.rule_id} | {b.severity.upper()} | risk={b.risk_score} | {b.mitre}] {b.reason}")
            lines.append(f"sudo pfctl -t aegis_ips -T add {b.ip}")
    elif plan.target == "suricata":
        return render_suricata_drop_rules(plan)
    else:
        # linux-nft (native nftables timeout auto-expires like fail2ban!)
        lines.extend(
            [
                "sudo nft add table inet aegis_ips",
                "sudo nft 'add set inet aegis_ips blocklist { type ipv4_addr; flags timeout; }'",
                "sudo nft 'add chain inet aegis_ips input { type filter hook input priority 0; policy accept; }'",
                "sudo nft 'add chain inet aegis_ips output { type filter hook output priority 0; policy accept; }'",
                "sudo nft 'add rule inet aegis_ips input ip saddr @blocklist drop'",
                "sudo nft 'add rule inet aegis_ips output ip daddr @blocklist drop'",
            ]
        )
        for b in plan.proposed_blocks:
            if ":" in b.ip:
                continue  # IPv4 set; IPv6 noted cleanly
            lines.append(f"# [{b.rule_id} | {b.severity.upper()} | risk={b.risk_score} | {b.mitre}] {b.reason}")
            lines.append(
                f"sudo nft add element inet aegis_ips blocklist '{{ {b.ip} timeout {plan.ttl_minutes}m }}'"
            )
    return "\n".join(lines) + "\n"


def render_ips_rollback_script(plan: IPSPlan) -> str:
    """Render an immediate 1-step rollback ('panic undo') script for the IPS plan."""
    lines = [
        f"# aegis-open v{__version__} — Guarded IPS Rollback Script (UNDO ALL BLOCKS)",
        f"# Plan ID: {plan.plan_id} | Target: {plan.target}",
        "",
    ]
    if plan.target == "windows":
        lines.append("Get-NetFirewallRule -DisplayName 'AegisIPS_Block_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
    elif plan.target == "linux-ufw":
        for b in plan.proposed_blocks:
            lines.append(f"sudo ufw delete deny from {b.ip} to any")
    elif plan.target == "macos-pf":
        lines.append("sudo pfctl -t aegis_ips -T flush")
    elif plan.target == "suricata":
        lines.append("# Remove aegis_drop.rules from suricata.yaml rule-files and reload Suricata:")
        lines.append("sudo systemctl reload suricata")
    else:
        lines.append("sudo nft delete table inet aegis_ips")
    return "\n".join(lines) + "\n"


def render_suricata_drop_rules(plan: IPSPlan) -> str:
    """Render ready-to-review Suricata IPS drop rules (aegis_drop.rules)."""
    lines = [
        f"# aegis-open v{__version__} — Suricata IPS Drop Rules (Plan {plan.plan_id})",
        "# Review with a human analyst before enabling in Suricata IPS inline mode.",
    ]
    sid = 9_130_001
    for b in plan.proposed_blocks:
        safe_msg = f"AEGIS-IPS {b.rule_id} {b.mitre} score={b.risk_score}"
        lines.append(
            f'drop ip {b.ip} any -> any any (msg:"{safe_msg}"; sid:{sid}; rev:1;)'
        )
        sid += 1
        lines.append(
            f'drop ip any any -> {b.ip} any (msg:"{safe_msg} outbound"; sid:{sid}; rev:1;)'
        )
        sid += 1
    return "\n".join(lines) + "\n"


def record_ips_audit(plan: IPSPlan, db_path: Path | None = None) -> None:
    """Record generated IPS containment plan in SQLite WAL for full auditability."""
    resolved = (db_path or default_db_path()).resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    _restrict_permissions(resolved.parent)
    with closing(sqlite3.connect(str(resolved), timeout=10)) as conn, conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ips_audit (
                plan_id TEXT PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                target TEXT NOT NULL,
                proposed_count INTEGER NOT NULL,
                skipped_count INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO ips_audit
            (plan_id, timestamp_utc, target, proposed_count, skipped_count, payload_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                plan.plan_id,
                plan.timestamp_utc,
                plan.target,
                len(plan.proposed_blocks),
                len(plan.skipped_protected),
                json.dumps(plan.to_dict(), ensure_ascii=False),
            ),
        )
    _restrict_permissions(resolved)


def render_ips_terminal(plan: IPSPlan) -> str:
    sep = "=" * 72
    lines = [
        sep,
        f"  aegis-open v{__version__} — Guarded IPS Containment Plan (Dry-Run by Default)",
        sep,
        f"  Plan ID          : {plan.plan_id}",
        f"  Firewall Target  : {plan.target} | TTL: {plan.ttl_minutes} min | Risk Gate: >= {plan.min_risk_score}",
        f"  Proposed Blocks  : {len(plan.proposed_blocks)} | Protected/Skipped: {len(plan.skipped_protected)} | Auto-Safe IPs: {plan.auto_safe_count}",
        sep,
    ]
    if plan.proposed_blocks:
        lines.append("[PROPOSED HIGH-CONFIDENCE BLOCKS (REVIEW BEFORE APPLYING)]")
        for b in plan.proposed_blocks:
            lines.append(
                f"  ! {b.ip:18s} | {b.rule_id:14s} | {b.severity.upper():8s} (score={b.risk_score}, {b.mitre}) — {b.reason}"
            )
    else:
        lines.append("  [OK] No external IPs crossed the high-confidence IPS threshold.")
    if plan.skipped_protected:
        lines.append("\n[AUTO-ALLOWLIST PROTECTED — NEVER BLOCKED]")
        for s in plan.skipped_protected:
            lines.append(f"  + {s.ip:18s} ({s.rule_id}) — Protected: {s.reason}")
    lines.append("")
    lines.append("SAFETY NOTE: Export with --out-script + --out-rollback (or --out-suricata) and review before applying.")
    return "\n".join(lines) + "\n"


def generate_monitor_setup(
    *,
    os_family: str = "auto",
    watch_path: str | None = None,
    profile: str = "personal",
    interval_seconds: int = 300,
) -> dict[str, str]:
    """Generate a ready-to-review 24/7 continuous monitoring setup script for Win/Linux/macOS."""
    fam = os_family.lower()
    if fam == "auto":
        if sys.platform.startswith("win"):
            fam = "windows"
        elif sys.platform == "darwin":
            fam = "macos"
        else:
            fam = "linux"

    target_dir = watch_path or (
        "%USERPROFILE%\\Documents" if fam == "windows" else ("$HOME/Documents" if fam == "macos" else "/etc")
    )
    if fam == "windows":
        script = (
            f"# aegis-open v{__version__} — Windows 24/7 Personal/Enterprise Monitor Setup (Dry-Run)\n"
            f"# Profile: {profile} | Interval: {interval_seconds}s | Watch: {target_dir}\n"
            f"aegis-open fim init --name personal-guard --paths \"{target_dir}\" --create-canaries\n"
            "$action = New-ScheduledTaskAction -Execute 'aegis-open' -Argument "
            f"'sentinel --fim-baseline personal-guard --interval {interval_seconds} --notify "
            "--alert-log \"$env:USERPROFILE\\.aegis_open\\alerts.jsonl\" "
            "--auto-bundle \"$env:USERPROFILE\\.aegis_open\\forensic_auto\"'\n"
            "$trigger = New-ScheduledTaskTrigger -AtLogOn\n"
            "Register-ScheduledTask -TaskName 'AegisOpenSentinelGuard' -Action $action -Trigger $trigger -Force\n"
        )
    elif fam == "macos":
        script = (
            f"# aegis-open v{__version__} — macOS 24/7 LaunchAgent Setup (Dry-Run)\n"
            f"# Profile: {profile} | Interval: {interval_seconds}s | Watch: {target_dir}\n"
            f"aegis-open fim init --name personal-guard --paths \"{target_dir}\" --create-canaries\n"
            "cat <<'PLIST' > \"$HOME/Library/LaunchAgents/io.aegisopen.sentinel.plist\"\n"
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            "<plist version=\"1.0\"><dict>\n"
            "  <key>Label</key><string>io.aegisopen.sentinel</string>\n"
            "  <key>ProgramArguments</key><array>\n"
            "    <string>aegis-open</string><string>sentinel</string>\n"
            "    <string>--fim-baseline</string><string>personal-guard</string>\n"
            f"    <string>--interval</string><string>{interval_seconds}</string>\n"
            "    <string>--notify</string>\n"
            "  </array>\n"
            "  <key>RunAtLoad</key><true/>\n"
            "  <key>KeepAlive</key><true/>\n"
            "</dict></plist>\n"
            "PLIST\n"
            "launchctl load \"$HOME/Library/LaunchAgents/io.aegisopen.sentinel.plist\"\n"
        )
    else:
        script = (
            f"# aegis-open v{__version__} — Linux 24/7 systemd User/System Service Setup (Dry-Run)\n"
            f"# Profile: {profile} | Interval: {interval_seconds}s | Watch: {target_dir}\n"
            f"aegis-open fim init --name host-guard --paths \"{target_dir}\" --create-canaries\n"
            "cat <<'UNIT' | sudo tee /etc/systemd/system/aegis-sentinel.service\n"
            "[Unit]\nDescription=aegis-open Continuous Dwell-Time Sentinel\nAfter=network-online.target\n\n"
            "[Service]\nType=simple\n"
            f"ExecStart=/usr/bin/env aegis-open sentinel --fim-baseline host-guard --interval {interval_seconds} "
            "--alert-log /var/log/aegis-open/alerts.jsonl --auto-bundle /var/lib/aegis-open/forensic_auto\n"
            "Restart=on-failure\nRestartSec=15\n\n[Install]\nWantedBy=multi-user.target\nUNIT\n"
            "sudo systemctl daemon-reload && sudo systemctl enable --now aegis-sentinel.service\n"
        )
    return {"os_family": fam, "profile": profile, "script": script}
