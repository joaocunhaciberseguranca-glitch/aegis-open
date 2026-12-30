"""Actionable, dry-run Hardening Advisor for Windows and Linux audit reports.

Generates prioritized, human-reviewable hardening guidance and commented
PowerShell (.ps1) or Bash (.sh) scripts. Never mutates the host automatically.
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import SEVERITY_WEIGHTS, AuditReport, Finding, compute_hardening_index

SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Operational cautions and verification commands per check_id
HARDENING_GUIDANCE: dict[str, tuple[str, str]] = {
    "WIN-DEF-01": (
        "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, AntivirusEnabled",
        "Confirm no approved third-party EDR/AV intentionally manages real-time scanning before enabling.",
    ),
    "WIN-FW-01": (
        "Get-NetFirewallProfile | Select-Object Name, Enabled",
        "Verify management/RDP/SSH allow-rules exist before enabling firewall on remote servers.",
    ),
    "WIN-SMB-01": (
        "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol",
        "Check if legacy printers/NAS still require SMBv1 before disabling; disabling may require a reboot.",
    ),
    "WIN-RDP-01": (
        "Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication",
        "Ensure all RDP clients support NLA before enforcing UserAuthentication=1.",
    ),
    "WIN-UAC-01": (
        "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA",
        "Enabling UAC requires a system reboot to take full effect.",
    ),
    "WIN-PS-01": (
        "Get-ExecutionPolicy -List",
        "Confirm internal admin scripts are signed or local before switching from Unrestricted to RemoteSigned.",
    ),
    "WIN-ENC-01": (
        "manage-bde -status C:",
        "Back up the BitLocker recovery key securely (AD/Entra ID/offline safe) BEFORE enabling encryption.",
    ),
    "WIN-PS-02": (
        "Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -ErrorAction SilentlyContinue",
        "Monitor Event Log size for Microsoft-Windows-PowerShell/Operational after enabling.",
    ),
    "WIN-AUD-01": (
        "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit' -ErrorAction SilentlyContinue",
        "Ensure secrets are never passed in plaintext CLI arguments once Event 4688 logs command lines.",
    ),
    "WIN-SYS-01": (
        "Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue",
        "Use a tuned Sysmon XML config (e.g., SwiftOnSecurity / Olaf Hartong) to avoid excessive log volume.",
    ),
    "WIN-LLMNR-01": (
        "Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -ErrorAction SilentlyContinue",
        "Confirm internal DNS resolves all required hostnames before disabling LLMNR fallback.",
    ),
    "WIN-CRED-01": (
        "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest' -Name UseLogonCredential -ErrorAction SilentlyContinue",
        "Safe on modern Windows; disables plaintext credential caching in LSASS memory.",
    ),
    "WIN-CRED-02": (
        "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPL -ErrorAction SilentlyContinue",
        "Enabling RunAsPPL requires a reboot; verify no legacy unsigned LSA plugins are in use.",
    ),
    "WIN-ASR-01": (
        "(Get-MpPreference).AttackSurfaceReductionRules_Ids",
        "Always roll out Defender ASR rules in AuditMode first before switching to Enabled (block) mode.",
    ),
    "WIN-ACC-01": (
        "Get-LocalUser | Where-Object { $_.SID -like '*-501' } | Select-Object Name, Enabled",
        "Disabling the built-in Guest account is safe on virtually all corporate endpoints.",
    ),
    "WIN-ACC-02": (
        "Get-LocalGroupMember -SID S-1-5-32-544",
        "Never remove your only active Administrator account before verifying a working break-glass admin.",
    ),
    "WIN-NET-01": (
        "Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -eq '0.0.0.0' }",
        "Verify firewall inbound rules restrict exposed ports before changing service bindings.",
    ),
    "WIN-SMB-02": (
        "Get-SmbShare",
        "Confirm no business process depends on a share before restricting or removing it.",
    ),
    "WIN-RUN-01": (
        "Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'",
        "Investigate any unknown Temp/PowerShell startup entry as a potential persistence indicator before deleting.",
    ),
    "MAC-FV-01": (
        "fdesetup status",
        "Store the FileVault recovery key in MDM or an encrypted offline vault before enabling.",
    ),
    "MAC-FW-01": (
        "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate",
        "Confirm approved local services are allowed if your Mac hosts development servers.",
    ),
    "MAC-SIP-01": (
        "csrutil status",
        "Requires reboot into macOS Recovery; never leave SIP disabled in production.",
    ),
    "MAC-GK-01": (
        "spctl --status",
        "Unsigned internal tools should be properly code-signed and notarized.",
    ),
    "MAC-SSH-01": (
        "sudo systemsetup -getremotelogin",
        "Only disable Remote Login if you do not rely on SSH access to this Mac.",
    ),
    "LNX-SSH-01": (
        "sudo sshd -T | grep -i permitrootlogin",
        "Confirm a non-root sudo user can log in via SSH BEFORE disabling root login.",
    ),
    "LNX-SSH-02": (
        "sudo sshd -T | grep -i passwordauthentication",
        "Verify SSH key authentication works in a second terminal BEFORE disabling passwords.",
    ),
    "LNX-FW-01": (
        "sudo ufw status verbose",
        "Always allow SSH (and required service ports) BEFORE running 'ufw enable' to avoid lockout.",
    ),
    "LNX-PERM-01": (
        "stat -c '%a %U:%G' /etc/shadow",
        "Verify root:shadow ownership; standard safe modes are 640 or 600.",
    ),
    "LNX-NET-01": (
        "ss -tulnp",
        "Confirm external clients do not depend on a service before rebinding it to 127.0.0.1.",
    ),
    "SW-EOL-01": (
        "python -m pip list --outdated",
        "Test package upgrades in a staging/venv environment and run automated tests before production.",
    ),
    "LNX-KRN-01": (
        "sysctl kernel.randomize_va_space",
        "Persist via /etc/sysctl.d/99-aegis.conf so the setting survives reboot.",
    ),
    "LNX-KRN-02": (
        "sysctl net.ipv4.conf.all.rp_filter",
        "Verify asymmetric routing is not used on multi-homed routers before enforcing strict rp_filter=1.",
    ),
    "LNX-UPD-01": (
        "systemctl status unattended-upgrades",
        "Schedule reboot windows cleanly if unattended security kernel updates are enabled.",
    ),
    "LNX-AUD-01": (
        "systemctl is-active auditd",
        "Configure log rotation (/etc/audit/auditd.conf) to avoid filling /var/log/audit.",
    ),
    "MAC-UPD-01": (
        "softwareupdate --schedule",
        "Enabling automatic update checks is non-disruptive.",
    ),
    "MAC-LOCK-01": (
        "defaults read com.apple.screensaver askForPassword",
        "Ensure users know their local login password before enforcing immediate lock.",
    ),
}

# Safe rollback guidance per check_id
ROLLBACK_GUIDANCE: dict[str, str] = {
    "WIN-PS-01": "Set-ExecutionPolicy -Scope LocalMachine -ExecutionPolicy RemoteSigned (or previous value)",
    "WIN-PS-02": "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Name EnableScriptBlockLogging -Value 0",
    "WIN-AUD-01": "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit' -Name ProcessCreationIncludeCmdLine_Enabled -Value 0",
    "WIN-LLMNR-01": "Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name EnableMulticast",
    "WIN-CRED-02": "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPL -Value 0 (reboot required)",
    "WIN-ASR-01": "Set-MpPreference -AttackSurfaceReductionRules_Ids <GUID> -AttackSurfaceReductionRules_Actions Disabled",
    "LNX-SSH-01": "Restore backed-up /etc/ssh/sshd_config && sudo sshd -t && sudo systemctl reload sshd",
    "LNX-SSH-02": "Restore backed-up /etc/ssh/sshd_config && sudo sshd -t && sudo systemctl reload sshd",
    "LNX-FW-01": "sudo ufw disable",
    "LNX-KRN-01": "sudo sysctl -w kernel.randomize_va_space=0",
    "LNX-KRN-02": "sudo sysctl -w net.ipv4.conf.all.rp_filter=0",
}


@dataclass(frozen=True)
class HardeningStep:
    priority: int
    check_id: str
    severity: str
    status: str
    title: str
    why_it_matters: str
    verify_cmd: str
    remediation_cmd: str
    rollback_cmd: str
    estimated_gain_pts: int
    caution: str
    mapping: str


def _estimate_gain(report: AuditReport, target_id: str) -> int:
    simulated: list[Finding] = []
    for f in report.findings:
        if f.check_id == target_id:
            simulated.append(
                Finding(
                    f.check_id, f.title, "PASS", f.severity, f.category, f.detail,
                    f.remediation_dry_run, f.cis, f.iso27001, f.nis2, f.mitre,
                )
            )
        else:
            simulated.append(f)
    return max(0, compute_hardening_index(simulated) - report.hardening_index)


def build_hardening_plan(report: AuditReport) -> list[HardeningStep]:
    """Build a prioritized list of hardening suggestions from WARNING and SUGGESTION findings."""
    actionable: list[Finding] = [
        f for f in report.findings if f.status in {"WARNING", "SUGGESTION"}
    ]
    actionable.sort(
        key=lambda f: (
            0 if f.status == "WARNING" else 1,
            SEVERITY_ORDER.get(f.severity, 9),
            -SEVERITY_WEIGHTS.get(f.severity, 1),
            f.check_id,
        )
    )
    steps: list[HardeningStep] = []
    for idx, f in enumerate(actionable, start=1):
        verify_cmd, caution = HARDENING_GUIDANCE.get(
            f.check_id,
            ("Review current configuration manually.", "Validate in staging before applying to production."),
        )
        rollback_cmd = ROLLBACK_GUIDANCE.get(
            f.check_id,
            "Revert configuration from backup / snapshot taken prior to change.",
        )
        mitre_part = f" | MITRE {f.mitre}" if f.mitre else ""
        steps.append(
            HardeningStep(
                priority=idx,
                check_id=f.check_id,
                severity=f.severity,
                status=f.status,
                title=f.title,
                why_it_matters=f.detail,
                verify_cmd=verify_cmd,
                remediation_cmd=f.remediation_dry_run,
                rollback_cmd=rollback_cmd,
                estimated_gain_pts=_estimate_gain(report, f.check_id),
                caution=caution,
                mapping=f"{f.cis} | ISO 27001 {f.iso27001} | NIS2 {f.nis2}{mitre_part}",
            )
        )
    return steps


def render_hardening_terminal(report: AuditReport) -> str:
    steps = build_hardening_plan(report)
    sep = "=" * 72
    lines = [
        sep,
        "  aegis-open — Hardening Plan (DRY-RUN / Human-in-the-Loop)",
        sep,
        f"  Host / OS       : {report.hostname_label} ({report.os_family})",
        f"  Current Index   : {report.hardening_index} / 100",
        f"  Actionable Steps: {len(steps)}",
        sep,
    ]
    if not steps:
        lines.append("\n  No WARNING or SUGGESTION items found. Host meets current baseline.\n")
        return "\n".join(lines)

    for s in steps:
        lines.append(
            f"\n  #{s.priority} [{s.check_id}] ({s.status} / {s.severity.upper()} | Est. +{s.estimated_gain_pts} pts) — {s.title}"
        )
        lines.append(f"      Why      : {s.why_it_matters}")
        lines.append(f"      Verify   : {s.verify_cmd}")
        lines.append(f"      Apply    : {s.remediation_cmd}")
        lines.append(f"      Rollback : {s.rollback_cmd}")
        lines.append(f"      Caution  : {s.caution}")
        lines.append(f"      Mapping  : {s.mapping}")

    lines.append("")
    lines.append("SAFETY NOTICE: No changes were applied. Test each step in staging before production.")
    return "\n".join(lines) + "\n"


def render_hardening_script(report: AuditReport) -> str:
    """Render a commented, safe-by-default dry-run script (.ps1 for Windows, .sh for Linux)."""
    steps = build_hardening_plan(report)
    is_win = report.os_family.lower() == "windows"
    if is_win:
        lines = [
            "# aegis-open Hardening Script (DRY-RUN ONLY — Commands are commented out by default)",
            f"# Target: {report.hostname_label} ({report.os_family}) | Current Index: {report.hardening_index}/100",
            "# Review every step, test in staging, and uncomment ONLY approved lines.",
            "",
        ]
    else:
        lines = [
            "#!/usr/bin/env bash",
            "# aegis-open Hardening Script (DRY-RUN ONLY — Commands are commented out by default)",
            f"# Target: {report.hostname_label} ({report.os_family}) | Current Index: {report.hardening_index}/100",
            "# Review every step, test in staging, and uncomment ONLY approved lines.",
            "set -euo pipefail",
            "",
        ]

    if not steps:
        lines.append("# No hardening actions required for this report.")
        return "\n".join(lines) + "\n"

    for s in steps:
        lines.append(f"# --- Step {s.priority}: [{s.check_id}] {s.title} ({s.severity.upper()} | Est. +{s.estimated_gain_pts} pts) ---")
        lines.append(f"# Why      : {s.why_it_matters}")
        lines.append(f"# Caution  : {s.caution}")
        lines.append(f"# Mapping  : {s.mapping}")
        lines.append(f"# Verify   : {s.verify_cmd}")
        lines.append(f"# Rollback : {s.rollback_cmd}")
        lines.append(f"# {s.remediation_cmd}")
        lines.append("")

    return "\n".join(lines) + "\n"
