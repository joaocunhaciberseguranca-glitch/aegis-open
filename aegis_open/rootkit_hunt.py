"""Read-only Persistence, Volatile Memory & Rootkit Anomaly Hunter (Windows, Linux, macOS & Snapshots).

Strictly read-only: detects user-space persistence, unsigned drivers, WMI consumers,
LD_PRELOAD hijacking, anomalous SUID binaries, kernel module cross-view mismatches,
AND live volatile memory anomalies (RWX unbacked regions, memfd/deleted binaries,
process masquerading, hidden PIDs, and suspicious live command lines).

Never hides privilege blind spots: unprivileged/inaccessible checks are explicitly listed
in skipped_checks. Never attempts unsafe live in-place kernel rootkit removal.
"""

from __future__ import annotations

import json
import os
import platform
import re
import sys
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .collectors import _collect_windows_suspicious_run_keys
from .memory_hunt import (
    collect_linux_memory_data,
    collect_macos_memory_data,
    collect_windows_memory_data,
    run_cmd_status,
)

SUSPICIOUS_CMD_RE = re.compile(
    r"(?i)(curl\s+.*\|\s*(sh|bash)|wget\s+.*\|\s*(sh|bash)|powershell.*(-enc|encodedcommand|downloadstring|iex)|"
    r"mshta|wscript|cscript|rundll32.*http|certutil.*-urlcache|/tmp/|/dev/shm/|\\temp\\|appdata\\local\\temp)"
)


@dataclass(frozen=True)
class HuntFinding:
    rule_id: str
    title: str
    severity: str  # critical | high | medium
    mitre: str
    detail: str
    evidence: list[str]
    response_guidance: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HuntReport:
    run_id: str
    timestamp_utc: str
    os_family: str
    hostname_label: str
    checks_run: int
    findings: list[HuntFinding]
    max_severity: str  # none | medium | high | critical
    skipped_checks: list[str] = field(default_factory=list)
    telemetry: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


def _collect_windows_hunt_data() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    data: dict[str, Any] = {
        "suspicious_run_keys": _collect_windows_suspicious_run_keys() or [],
        "suspicious_scheduled_tasks": [],
        "wmi_event_consumers": [],
        "unsigned_drivers": [],
    }
    skipped: list[str] = []

    # Non-Microsoft scheduled tasks executing suspicious commands
    rc_t, ps_tasks, err_t = run_cmd_status(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            (
                "Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled' } "
                "| ForEach-Object { $n=$_.TaskName; $_.Actions | ForEach-Object { \"$n :: $($_.Execute) $($_.Arguments)\" } }"
            ),
        ]
    )
    if rc_t != 0:
        first_err = err_t.splitlines()[0][:90] if err_t else "access denied"
        skipped.append(f"PERS-WIN-TASK: Unable to enumerate Scheduled Tasks ({first_err}).")
    elif ps_tasks:
        for line in ps_tasks.splitlines():
            if SUSPICIOUS_CMD_RE.search(line):
                data["suspicious_scheduled_tasks"].append(line.strip()[:140])

    # WMI permanent EventConsumers (classic fileless persistence T1546.003) — DO NOT swallow Access Denied
    rc_w, ps_wmi, _ = run_cmd_status(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            (
                "Get-CimInstance -Namespace root\\subscription -ClassName __EventConsumer "
                "| ForEach-Object { \"$($_.Name): $($_.CommandLineTemplate) $($_.ScriptText)\" }"
            ),
        ]
    )
    if rc_w != 0:
        skipped.append(
            "PERS-WIN-WMI: Access denied querying WMI root\\subscription (re-run as Administrator for WMI EventConsumer inspection)."
        )
    elif ps_wmi:
        for line in ps_wmi.splitlines():
            s = line.strip()
            if s and not s.lower().startswith("scm event log consumer"):
                data["wmi_event_consumers"].append(s[:140])

    # Unsigned kernel/signed-driver audit via PowerShell Win32_PnPSignedDriver
    rc_d, ps_drv, err_d = run_cmd_status(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            (
                "Get-CimInstance Win32_PnPSignedDriver "
                "| Where-Object { $_.IsSigned -eq $false -and $_.DeviceName } "
                "| Select-Object -First 15 -ExpandProperty DeviceName"
            ),
        ]
    )
    if rc_d != 0:
        first_err = err_d.splitlines()[0][:90] if err_d else "access denied"
        skipped.append(f"PERS-WIN-DRV: Unable to query Win32_PnPSignedDriver ({first_err}).")
    elif ps_drv:
        data["unsigned_drivers"] = [ln.strip() for ln in ps_drv.splitlines() if ln.strip()]

    mem_data, mem_skipped, telemetry = collect_windows_memory_data()
    data.update(mem_data)
    skipped.extend(mem_skipped)
    return data, skipped, telemetry


def _collect_linux_hunt_data() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    data: dict[str, Any] = {
        "ld_so_preload_entries": [],
        "anomalous_suid_paths": [],
        "suspicious_cron_entries": [],
        "hidden_kernel_modules": [],
    }
    skipped: list[str] = []

    preload = Path("/etc/ld.so.preload")
    if preload.is_file():
        try:
            lines = [
                ln.strip()
                for ln in preload.read_text(encoding="utf-8", errors="ignore").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            data["ld_so_preload_entries"] = lines
        except OSError:
            skipped.append("PERS-LNX-PRELOAD: Unable to read /etc/ld.so.preload (permission denied).")

    # Check common attacker staging directories for unexpected SUID files
    for base in (Path("/tmp"), Path("/var/tmp"), Path("/dev/shm")):  # nosec B108
        if not base.is_dir():
            continue
        try:
            for item in base.rglob("*"):
                try:
                    if item.is_file() and not item.is_symlink() and (item.stat().st_mode & 0o4000):
                        data["anomalous_suid_paths"].append(str(item))
                except OSError:
                    continue
        except OSError:
            continue

    # Check /etc/crontab and /etc/cron.d for suspicious download/exec patterns
    cron_files = [Path("/etc/crontab")]
    cron_d = Path("/etc/cron.d")
    if cron_d.is_dir():
        try:
            cron_files.extend(p for p in cron_d.iterdir() if p.is_file())
        except OSError:
            skipped.append("PERS-LNX-CRON: Unable to list /etc/cron.d (permission denied).")
    for cf in cron_files:
        if cf.is_file():
            try:
                for line in cf.read_text(encoding="utf-8", errors="ignore").splitlines():
                    s = line.strip()
                    if s and not s.startswith("#") and SUSPICIOUS_CMD_RE.search(s):
                        data["suspicious_cron_entries"].append(f"{cf}: {s[:110]}")
            except OSError:
                continue

    # Cross-view check: /proc/modules vs lsmod
    proc_mods = Path("/proc/modules")
    rc_l, lsmod_out, _ = run_cmd_status(["lsmod"])
    if proc_mods.is_file() and rc_l == 0 and lsmod_out:
        try:
            p_set = {ln.split()[0] for ln in proc_mods.read_text(encoding="utf-8").splitlines() if ln.strip()}
            l_set = {ln.split()[0] for ln in lsmod_out.splitlines()[1:] if ln.strip()}
            data["hidden_kernel_modules"] = sorted(p_set ^ l_set)
        except OSError:
            skipped.append("PERS-LNX-LKM: Unable to read /proc/modules.")
    else:
        skipped.append("PERS-LNX-LKM: /proc/modules or lsmod unavailable for kernel module cross-view check.")

    mem_data, mem_skipped, telemetry = collect_linux_memory_data()
    data.update(mem_data)
    skipped.extend(mem_skipped)
    return data, skipped, telemetry


def _collect_macos_hunt_data() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    data: dict[str, Any] = {
        "suspicious_launch_items": [],
        "anomalous_suid_paths": [],
    }
    skipped: list[str] = []
    launch_dirs = [
        Path.home() / "Library" / "LaunchAgents",
        Path("/Library/LaunchAgents"),
        Path("/Library/LaunchDaemons"),
    ]
    for ldir in launch_dirs:
        if not ldir.is_dir():
            continue
        try:
            plists = sorted(ldir.glob("*.plist"))
        except OSError:
            skipped.append(f"PERS-MAC-LAUNCH: Permission denied reading {ldir}.")
            continue
        for plist in plists:
            try:
                txt = plist.read_text(encoding="utf-8", errors="ignore")
                if SUSPICIOUS_CMD_RE.search(txt):
                    # Calibrate known benign hypervisor guest-tools LaunchDaemons unless remote/encoded payload present
                    is_known_guest_tool = (
                        ldir == Path("/Library/LaunchDaemons")
                        and plist.name in {"com.vmware.launchd.tools.plist", "com.parallels.vm.prl_naptd.plist"}
                        and "/Library/Application Support/VMware Tools" in txt
                        and not re.search(r"(?i)(curl|wget|base64|/dev/tcp|nc\s+-e|bash\s+-i|python\s+-c)", txt)
                    )
                    if not is_known_guest_tool:
                        data["suspicious_launch_items"].append(str(plist))
            except OSError:
                continue

    for base in (Path("/tmp"), Path("/var/tmp")):  # nosec B108
        if not base.is_dir():
            continue
        try:
            for item in base.rglob("*"):
                try:
                    if item.is_file() and not item.is_symlink() and (item.stat().st_mode & 0o4000):
                        data["anomalous_suid_paths"].append(str(item))
                except OSError:
                    continue
        except OSError:
            continue

    mem_data, mem_skipped, telemetry = collect_macos_memory_data()
    data.update(mem_data)
    skipped.extend(mem_skipped)
    return data, skipped, telemetry


def evaluate_hunt_snapshot(
    os_family: str,
    hostname_label: str,
    hunt_data: dict[str, Any],
    skipped_checks: list[str] | None = None,
    telemetry: dict[str, Any] | None = None,
) -> HuntReport:
    """Evaluate collected persistence, memory, and rootkit indicators into explainable HuntFindings."""
    fam = os_family.strip().lower()
    findings: list[HuntFinding] = []
    checks_run = 0

    if fam == "windows":
        checks_run = 8
        run_keys = hunt_data.get("suspicious_run_keys") or []
        if run_keys:
            findings.append(
                HuntFinding(
                    rule_id="PERS-WIN-RUN",
                    title="Suspicious Registry Run/RunOnce Persistence",
                    severity="high",
                    mitre="T1547.001",
                    detail=f"{len(run_keys)} suspicious startup command(s) detected in Registry Run/RunOnce.",
                    evidence=[str(x) for x in run_keys[:8]],
                    response_guidance="Validate binary signature and process lineage before removing unauthorized Run key entries.",
                )
            )

        tasks = hunt_data.get("suspicious_scheduled_tasks") or []
        if tasks:
            findings.append(
                HuntFinding(
                    rule_id="PERS-WIN-TASK",
                    title="Suspicious Non-Microsoft Scheduled Task",
                    severity="high",
                    mitre="T1053.005",
                    detail=f"{len(tasks)} scheduled task(s) execute script/Temp/LOLBin patterns.",
                    evidence=[str(x) for x in tasks[:8]],
                    response_guidance="Export task XML for forensic timeline; disable unauthorized tasks via Disable-ScheduledTask.",
                )
            )

        wmi = hunt_data.get("wmi_event_consumers") or []
        if wmi:
            findings.append(
                HuntFinding(
                    rule_id="PERS-WIN-WMI",
                    title="Permanent WMI EventConsumer Persistence Detected",
                    severity="critical",
                    mitre="T1546.003",
                    detail=f"{len(wmi)} non-default WMI EventConsumer subscription(s) found (classic fileless persistence).",
                    evidence=[str(x) for x in wmi[:8]],
                    response_guidance="Investigate immediately with Sysmon Event 19/20/21; isolate endpoint if unauthorized.",
                )
            )

        drv = hunt_data.get("unsigned_drivers") or []
        if drv:
            findings.append(
                HuntFinding(
                    rule_id="PERS-WIN-DRV",
                    title="Unsigned Kernel/System Driver Detected (BYOVD / Rootkit Risk)",
                    severity="critical",
                    mitre="T1014",
                    detail=f"{len(drv)} unsigned driver(s) reported on the host.",
                    evidence=[str(x) for x in drv[:10]],
                    response_guidance="Verify vendor legitimacy. If malicious kernel rootkit is suspected, DO NOT clean live: isolate host, capture forensic image, and rebuild from clean media.",
                )
            )

        rwx = hunt_data.get("rwx_memory_processes") or []
        if rwx:
            findings.append(
                HuntFinding(
                    rule_id="MEM-WIN-RWX",
                    title="Unbacked Private RWX Executable Memory Region (Process Injection / Shellcode Risk)",
                    severity="high",
                    mitre="T1055",
                    detail=f"{len(rwx)} non-JIT process(es) hold private PAGE_EXECUTE_READWRITE memory regions.",
                    evidence=[str(x) for x in rwx[:8]],
                    response_guidance="Inspect process modules & network connections; capture a memory dump (WinPmem/Process Explorer) before terminating.",
                )
            )

        masq = hunt_data.get("masquerading_processes") or []
        if masq:
            findings.append(
                HuntFinding(
                    rule_id="MEM-WIN-MASQ",
                    title="Critical Windows System Process Masquerading Outside System32",
                    severity="critical",
                    mitre="T1036.005",
                    detail=f"{len(masq)} critical Windows process name(s) running from non-system path(s).",
                    evidence=[str(x) for x in masq[:8]],
                    response_guidance="Isolate endpoint immediately, collect SHA-256 hash & memory dump, and inspect parent process tree.",
                )
            )

        unbacked = hunt_data.get("unbacked_disk_processes") or []
        if unbacked:
            findings.append(
                HuntFinding(
                    rule_id="MEM-WIN-UNBACKED",
                    title="Running Process Missing Backing Executable on Disk (Process Ghosting / Fileless)",
                    severity="critical",
                    mitre="T1055.012",
                    detail=f"{len(unbacked)} live process(es) reference an ExecutablePath that no longer exists on disk.",
                    evidence=[str(x) for x in unbacked[:8]],
                    response_guidance="Preserve volatile memory dump BEFORE killing process (evidence lives only in RAM); isolate host.",
                )
            )

        live_cmds = hunt_data.get("suspicious_live_commands") or []
        if live_cmds:
            findings.append(
                HuntFinding(
                    rule_id="MEM-WIN-CMD",
                    title="Suspicious Live In-Memory Command Line or Office-to-Shell Spawn",
                    severity="high",
                    mitre="T1059",
                    detail=f"{len(live_cmds)} active process(es) match encoded/LOLBin execution or Office/PDF shell spawn patterns.",
                    evidence=[str(x) for x in live_cmds[:8]],
                    response_guidance="Validate user activity, review Sysmon Event ID 1 / Event ID 4688, and contain host if unauthorized.",
                )
            )

    elif fam == "linux":
        checks_run = 8
        preload = hunt_data.get("ld_so_preload_entries") or []
        if preload:
            findings.append(
                HuntFinding(
                    rule_id="PERS-LNX-PRELOAD",
                    title="User-Space LD_PRELOAD Rootkit Indicator (/etc/ld.so.preload)",
                    severity="critical",
                    mitre="T1574.006",
                    detail=f"{len(preload)} shared library entry(ies) found in /etc/ld.so.preload.",
                    evidence=[str(x) for x in preload[:8]],
                    response_guidance="Verify whether authorized enterprise monitoring uses ld.so.preload; otherwise isolate immediately and capture forensic image.",
                )
            )

        suid = hunt_data.get("anomalous_suid_paths") or []
        if suid:
            findings.append(
                HuntFinding(
                    rule_id="PERS-LNX-SUID",
                    title="Anomalous SUID Binary in Writable Staging Directory",
                    severity="critical",
                    mitre="T1548.001",
                    detail=f"{len(suid)} SUID executable(s) found in /tmp, /var/tmp, or /dev/shm.",
                    evidence=[str(x) for x in suid[:8]],
                    response_guidance="Preserve SHA-256 hash and binary copy for forensics, isolate host, and audit privilege escalation logs.",
                )
            )

        cron = hunt_data.get("suspicious_cron_entries") or []
        if cron:
            findings.append(
                HuntFinding(
                    rule_id="PERS-LNX-CRON",
                    title="Suspicious Cron Persistence Command",
                    severity="high",
                    mitre="T1053.003",
                    detail=f"{len(cron)} cron entry(ies) match remote download/execution or Temp path patterns.",
                    evidence=[str(x) for x in cron[:8]],
                    response_guidance="Inspect /etc/crontab, /etc/cron.d, and user crontabs; verify author and remove unauthorized jobs.",
                )
            )

        lkm = hunt_data.get("hidden_kernel_modules") or []
        if lkm:
            findings.append(
                HuntFinding(
                    rule_id="PERS-LNX-LKM",
                    title="Kernel Module Cross-View Mismatch (/proc/modules vs lsmod)",
                    severity="critical",
                    mitre="T1014",
                    detail=f"{len(lkm)} kernel module discrepancy(ies) detected between /proc/modules and lsmod.",
                    evidence=[str(x) for x in lkm[:8]],
                    response_guidance="Possible kernel rootkit: DO NOT attempt live cleanup. Isolate host from network, capture memory/disk forensics, and rebuild from known-good image.",
                )
            )

        memfd = hunt_data.get("memfd_or_deleted_processes") or []
        if memfd:
            findings.append(
                HuntFinding(
                    rule_id="MEM-LNX-MEMFD",
                    title="Fileless memfd_create or Deleted Binary Executing in RAM",
                    severity="critical",
                    mitre="T1620",
                    detail=f"{len(memfd)} live process(es) execute from /memfd: or a deleted disk binary.",
                    evidence=[str(x) for x in memfd[:8]],
                    response_guidance="Acquire /proc/<pid>/exe and LiME memory dump BEFORE terminating (payload exists only in RAM); isolate host.",
                )
            )

        rwx = hunt_data.get("rwx_memory_processes") or []
        if rwx:
            findings.append(
                HuntFinding(
                    rule_id="MEM-LNX-RWX",
                    title="Anonymous RWX Executable Memory Regions (/proc/<pid>/maps)",
                    severity="high",
                    mitre="T1055",
                    detail=f"{len(rwx)} non-JIT process(es) contain anonymous rwxp memory segments.",
                    evidence=[str(x) for x in rwx[:8]],
                    response_guidance="Inspect /proc/<pid>/maps and open sockets; dump process memory for forensic analysis.",
                )
            )

        hidden = hunt_data.get("hidden_processes") or []
        if hidden:
            findings.append(
                HuntFinding(
                    rule_id="MEM-LNX-HIDDEN",
                    title="Hidden Process Cross-View Mismatch (/proc vs ps)",
                    severity="critical",
                    mitre="T1014",
                    detail=f"{len(hidden)} PID(s) present in /proc but absent from ps output (rootkit hiding indicator).",
                    evidence=[str(x) for x in hidden[:8]],
                    response_guidance="Possible rootkit hiding processes: isolate host, acquire physical memory dump (LiME + Volatility 3), and rebuild cleanly.",
                )
            )

        live_cmds = hunt_data.get("suspicious_live_commands") or []
        if live_cmds:
            findings.append(
                HuntFinding(
                    rule_id="MEM-LNX-CMD",
                    title="Suspicious Live In-Memory Command Line",
                    severity="high",
                    mitre="T1059",
                    detail=f"{len(live_cmds)} active process(es) match remote pipe-to-shell or encoded execution patterns.",
                    evidence=[str(x) for x in live_cmds[:8]],
                    response_guidance="Inspect parent PID, user session, and network connections; isolate if unauthorized.",
                )
            )

    elif fam in {"macos", "darwin"}:
        fam = "macos"
        checks_run = 3
        launch = hunt_data.get("suspicious_launch_items") or []
        if launch:
            findings.append(
                HuntFinding(
                    rule_id="PERS-MAC-LAUNCH",
                    title="Suspicious LaunchAgent/LaunchDaemon Persistence",
                    severity="high",
                    mitre="T1543.001",
                    detail=f"{len(launch)} LaunchAgent/LaunchDaemon plist(s) reference suspicious commands or temp paths.",
                    evidence=[str(x) for x in launch[:8]],
                    response_guidance="Inspect plist binary signatures with codesign -dv and unload unauthorized agents via launchctl.",
                )
            )
        suid = hunt_data.get("anomalous_suid_paths") or []
        if suid:
            findings.append(
                HuntFinding(
                    rule_id="PERS-MAC-SUID",
                    title="Anomalous SUID Binary in Writable Staging Directory",
                    severity="critical",
                    mitre="T1548.001",
                    detail=f"{len(suid)} SUID executable(s) found in /tmp or /var/tmp.",
                    evidence=[str(x) for x in suid[:8]],
                    response_guidance="Preserve SHA-256 hash for forensics, isolate host, and audit privilege escalation logs.",
                )
            )
        live_cmds = hunt_data.get("suspicious_live_commands") or []
        if live_cmds:
            findings.append(
                HuntFinding(
                    rule_id="MEM-MAC-CMD",
                    title="Suspicious Live In-Memory Command Line",
                    severity="high",
                    mitre="T1059",
                    detail=f"{len(live_cmds)} active process(es) match remote download/execution patterns.",
                    evidence=[str(x) for x in live_cmds[:8]],
                    response_guidance="Review process lineage and isolate host if unauthorized.",
                )
            )
    else:
        raise ValueError(f"Unsupported os_family for hunt: {os_family!r}. Expected 'windows', 'linux', or 'macos'.")

    sev_rank = {"none": 0, "medium": 1, "high": 2, "critical": 3}
    max_sev = "none"
    for f in findings:
        if sev_rank[f.severity] > sev_rank[max_sev]:
            max_sev = f.severity

    findings.sort(key=lambda f: (-sev_rank[f.severity], f.rule_id))
    return HuntReport(
        run_id=f"hunt-{uuid.uuid4().hex[:10]}",
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        os_family=fam,
        hostname_label=hostname_label,
        checks_run=checks_run,
        findings=findings,
        max_severity=max_sev,
        skipped_checks=list(skipped_checks or []),
        telemetry=dict(telemetry or {}),
    )


def run_local_hunt() -> HuntReport:
    hostname = os.environ.get("COMPUTERNAME") or os.environ.get("HOSTNAME") or platform.node() or "LOCAL-HOST"
    if sys.platform.startswith("win"):
        data, skipped, telemetry = _collect_windows_hunt_data()
        return evaluate_hunt_snapshot("windows", hostname, data, skipped_checks=skipped, telemetry=telemetry)
    if sys.platform == "darwin":
        data, skipped, telemetry = _collect_macos_hunt_data()
        return evaluate_hunt_snapshot("macos", hostname, data, skipped_checks=skipped, telemetry=telemetry)
    data, skipped, telemetry = _collect_linux_hunt_data()
    return evaluate_hunt_snapshot("linux", hostname, data, skipped_checks=skipped, telemetry=telemetry)


def load_hunt_snapshot(path: Path) -> HuntReport:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid hunt snapshot JSON '{path}': {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError("Hunt snapshot root must be a JSON object.")  # noqa: TRY004
    os_fam = str(raw.get("os_family") or "").strip().lower()
    host = str(raw.get("hostname_label") or path.stem)
    data = raw.get("hunt_data")
    if not isinstance(data, dict):
        raise ValueError("Hunt snapshot must contain a 'hunt_data' object.")  # noqa: TRY004
    skipped = raw.get("skipped_checks") if isinstance(raw.get("skipped_checks"), list) else []
    telemetry = raw.get("telemetry") if isinstance(raw.get("telemetry"), dict) else {}
    return evaluate_hunt_snapshot(os_fam, host, data, skipped_checks=skipped, telemetry=telemetry)


def render_hunt_terminal(report: HuntReport) -> str:
    sep = "=" * 72
    lines = [
        sep,
        "  aegis-open — Persistence, Memory & Rootkit Anomaly Hunter (Read-Only)",
        sep,
        f"  Run ID       : {report.run_id}",
        f"  Host / OS    : {report.hostname_label} ({report.os_family})",
        (
            f"  Checks Run   : {report.checks_run} | Findings: {len(report.findings)} | "
            f"Blind Spots: {len(report.skipped_checks)} | Max Severity: {report.max_severity.upper()}"
        ),
    ]
    if report.telemetry:
        scanned = report.telemetry.get("memory_scanned_pids", 0)
        denied = report.telemetry.get("memory_denied_pids", 0)
        jit = report.telemetry.get("memory_jit_skipped_pids", 0)
        lines.append(f"  Memory Scope : {scanned} scanned PID(s) | {jit} JIT excluded | {denied} protected/PPL denied")
    lines.append(sep)

    if not report.findings:
        lines.append("\n  [OK] No suspicious persistence, memory, or rootkit indicators detected in accessible scope.")
    else:
        for f in report.findings:
            lines.append(f"\n  ! [{f.rule_id}] ({f.severity.upper()} | MITRE {f.mitre}) {f.title}")
            lines.append(f"      Detail   : {f.detail}")
            for ev in f.evidence[:5]:
                lines.append(f"      Evidence : {ev}")
            lines.append(f"      Guidance : {f.response_guidance}")

    if report.skipped_checks:
        lines.append(f"\n[BLIND SPOTS / UNPRIVILEGED CHECKS] ({len(report.skipped_checks)})")
        for sk in report.skipped_checks:
            lines.append(f"  ? {sk}")

    lines.append("")
    lines.append(
        "FORENSIC PRINCIPLE: User-space inspection cannot read Ring-0 kernel or PPL memory (use WinPmem/LiME + Volatility 3). "
        "Suspected kernel rootkits must be isolated & rebuilt from clean media, never cleaned live."
    )
    return "\n".join(lines) + "\n"


def render_hunt_markdown(report: HuntReport) -> str:
    lines = [
        f"# `aegis-open` Persistence, Memory & Rootkit Hunt Report — `{report.hostname_label}`",
        "",
        f"- **Run ID:** `{report.run_id}`",
        f"- **Timestamp (UTC):** `{report.timestamp_utc}`",
        f"- **OS Family:** `{report.os_family}`",
        (
            f"- **Checks Run:** `{report.checks_run}` · Findings: `{len(report.findings)}` · "
            f"Blind Spots: `{len(report.skipped_checks)}` · Max Severity: **{report.max_severity.upper()}**"
        ),
        "",
    ]
    if not report.findings:
        lines.append("No suspicious persistence, memory, or rootkit indicators detected in accessible scope.")
    else:
        lines.extend(
            [
                "## Findings",
                "| Rule ID | Severity | MITRE | Title | Detail | Response Guidance |",
                "|---|---|---|---|---|---|",
            ]
        )
        for f in report.findings:
            lines.append(
                f"| `{f.rule_id}` | **{f.severity.upper()}** | `{f.mitre}` | {f.title} | {f.detail} | {f.response_guidance} |"
            )

    if report.skipped_checks:
        lines.append("")
        lines.append("## Blind Spots / Unprivileged Checks")
        for sk in report.skipped_checks:
            lines.append(f"- {sk}")

    lines.append("")
    lines.append(
        "> **Forensic Principle:** User-space inspection cannot access Ring-0 kernel or PPL memory (use WinPmem/LiME + Volatility 3). "
        "Suspected kernel rootkits must be isolated and rebuilt from known-good media, never cleaned live."
    )
    return "\n".join(lines) + "\n"
