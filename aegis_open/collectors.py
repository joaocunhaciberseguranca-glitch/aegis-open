"""Read-only OS configuration collectors (Windows & Linux) and offline JSON snapshot loader.

Strictly read-only: never modifies OS settings, firewall rules, or registry keys.
Uses platform.node() instead of socket to preserve zero-network core guarantee.
"""

from __future__ import annotations

import importlib.metadata
import json
import os
import platform
import re
import subprocess  # nosec B404
import sys
from pathlib import Path
from typing import Any

from .models import HostSnapshot

CMD_TIMEOUT_SECONDS = 8


def _safe_run(argv: list[str]) -> str | None:
    """Run a fixed read-only OS command safely (shell=False, bounded timeout)."""
    try:
        # Fixed read-only argv with shell=False and explicit timeout
        proc = subprocess.run(  # nosec B603
            argv,
            capture_output=True,
            text=True,
            timeout=CMD_TIMEOUT_SECONDS,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
        return None
    except (OSError, subprocess.SubprocessError):
        return None


def _collect_python_packages() -> list[dict[str, str]]:
    pkgs: list[dict[str, str]] = [
        {"name": "python", "version": platform.python_version()},
    ]
    try:
        for dist in importlib.metadata.distributions():
            name = dist.metadata.get("Name")
            if name and dist.version:
                pkgs.append({"name": name, "version": dist.version})
    except OSError:
        return pkgs
    return pkgs


def _read_win_reg_dword(subkey: str, value_name: str) -> int | None:
    if os.name != "nt":
        return None
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, value_name)
            return int(val)
    except OSError:
        return None


def _collect_windows_checks() -> dict[str, Any]:
    checks: dict[str, Any] = {
        "defender_realtime_enabled": None,
        "firewall_all_profiles_enabled": None,
        "smbv1_enabled": None,
        "rdp_enabled": None,
        "rdp_nla_required": None,
        "uac_enabled": None,
        "powershell_execution_policy": None,
        "bitlocker_enabled": None,
        "ps_scriptblock_logging": False,
        "cmdline_process_auditing": False,
        "sysmon_installed": False,
        "llmnr_disabled": False,
        "wdigest_disabled": None,
        "lsa_runasppl_enabled": False,
        "defender_asr_rules_count": None,
        "guest_account_disabled": None,
        "local_admins_count": None,
        "wildcard_listeners": None,
        "non_default_smb_shares": None,
        "suspicious_startup_entries": None,
        "installed_apps_count": None,
    }

    # UAC (fast read-only Registry)
    lua = _read_win_reg_dword(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
    if lua is not None:
        checks["uac_enabled"] = lua == 1

    # RDP & NLA (fast read-only Registry)
    deny_rdp = _read_win_reg_dword(r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections")
    if deny_rdp is not None:
        checks["rdp_enabled"] = deny_rdp == 0
    nla = _read_win_reg_dword(
        r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
        "UserAuthentication",
    )
    if nla is not None:
        checks["rdp_nla_required"] = nla == 1

    # SMBv1 (fast read-only Registry + PowerShell Get-SmbServerConfiguration fallback)
    smb1 = _read_win_reg_dword(r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1")
    if smb1 is not None:
        checks["smbv1_enabled"] = smb1 == 1
    else:
        mrx = _read_win_reg_dword(r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start")
        if mrx is not None:
            checks["smbv1_enabled"] = mrx != 4
        else:
            ps_smb = _safe_run(
                ["powershell", "-NoProfile", "-Command", "(Get-SmbServerConfiguration).EnableSMB1Protocol"]
            )
            if ps_smb in {"True", "False"}:
                checks["smbv1_enabled"] = ps_smb == "True"

    # Firewall (Domain/Standard/Public via Registry)
    fw_keys = [
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
    ]
    fw_vals = [_read_win_reg_dword(k, "EnableFirewall") for k in fw_keys]
    if all(v is not None for v in fw_vals):
        checks["firewall_all_profiles_enabled"] = all(v == 1 for v in fw_vals)

    # Defender Real-Time Protection (read-only Registry policy or PowerShell fallback)
    def_dis = _read_win_reg_dword(r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring")
    if def_dis is not None:
        checks["defender_realtime_enabled"] = def_dis == 0
    else:
        ps_def = _safe_run(
            ["powershell", "-NoProfile", "-Command", "(Get-MpComputerStatus).RealTimeProtectionEnabled"]
        )
        if ps_def in {"True", "False"}:
            checks["defender_realtime_enabled"] = ps_def == "True"

    # PowerShell ExecutionPolicy (read-only)
    ps_pol = _safe_run(["powershell", "-NoProfile", "-Command", "Get-ExecutionPolicy"])
    if ps_pol:
        checks["powershell_execution_policy"] = ps_pol.splitlines()[0].strip()

    # BitLocker (often requires Admin; degrades cleanly to None if unprivileged)
    bde = _safe_run(["manage-bde", "-status", "C:"])
    if bde:
        if re.search(r"Protection\s+On|Prote[çc][ãa]o\s+Ativada", bde, re.IGNORECASE):
            checks["bitlocker_enabled"] = True
        elif re.search(r"Protection\s+Off|Prote[çc][ãa]o\s+Desativada", bde, re.IGNORECASE):
            checks["bitlocker_enabled"] = False

    # PowerShell Script Block Logging (Event ID 4104)
    sb = _read_win_reg_dword(r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging")
    checks["ps_scriptblock_logging"] = sb == 1

    # Command-Line Process Auditing (Event ID 4688)
    cmd_aud = _read_win_reg_dword(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
        "ProcessCreationIncludeCmdLine_Enabled",
    )
    checks["cmdline_process_auditing"] = cmd_aud == 1

    # Managed Browser Password Manager Policy (Chrome/Edge — read-only HKLM policy, never reads user cookies/passwords)
    chrome_pm = _read_win_reg_dword(r"SOFTWARE\Policies\Google\Chrome", "PasswordManagerEnabled")
    edge_pm = _read_win_reg_dword(r"SOFTWARE\Policies\Microsoft\Edge", "PasswordManagerEnabled")
    if chrome_pm is not None or edge_pm is not None:
        checks["browser_password_manager_disabled"] = (chrome_pm == 0 if chrome_pm is not None else True) and (
            edge_pm == 0 if edge_pm is not None else True
        )

    # Sysmon service installed (Sysmon64 or Sysmon)
    sysmon64 = _read_win_reg_dword(r"SYSTEM\CurrentControlSet\Services\Sysmon64", "Start")
    sysmon32 = _read_win_reg_dword(r"SYSTEM\CurrentControlSet\Services\Sysmon", "Start")
    checks["sysmon_installed"] = (sysmon64 is not None) or (sysmon32 is not None)

    # LLMNR disabled (EnableMulticast == 0)
    llmnr = _read_win_reg_dword(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast")
    checks["llmnr_disabled"] = llmnr == 0

    # WDigest UseLogonCredential (absent or 0 on Windows 10/11 means disabled)
    wdigest = _read_win_reg_dword(r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential")
    checks["wdigest_disabled"] = (wdigest is None) or (wdigest == 0)

    # LSA Protection (RunAsPPL == 1 or 2)
    ppl = _read_win_reg_dword(r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL")
    checks["lsa_runasppl_enabled"] = ppl in {1, 2}

    # Defender ASR rules count
    asr_out = _safe_run(
        ["powershell", "-NoProfile", "-Command", "((Get-MpPreference).AttackSurfaceReductionRules_Ids | Measure-Object).Count"]
    )
    if asr_out and asr_out.isdigit():
        checks["defender_asr_rules_count"] = int(asr_out)

    # Built-in Guest account (SID ending -501)
    guest_out = _safe_run(
        ["powershell", "-NoProfile", "-Command", "(Get-LocalUser | Where-Object { $_.SID -like '*-501' }).Enabled"]
    )
    if guest_out in {"True", "False"}:
        checks["guest_account_disabled"] = guest_out == "False"

    # Local Administrators group member count (SID S-1-5-32-544, language-independent)
    adm_out = _safe_run(
        ["powershell", "-NoProfile", "-Command", "(Get-LocalGroupMember -SID S-1-5-32-544 | Measure-Object).Count"]
    )
    if adm_out and adm_out.isdigit():
        checks["local_admins_count"] = int(adm_out)

    # Wildcard TCP listeners (0.0.0.0)
    net_out = _safe_run(
        ["powershell", "-NoProfile", "-Command", "(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -eq '0.0.0.0' } | Select-Object -ExpandProperty LocalPort -Unique | Sort-Object) -join ','"]
    )
    if net_out is not None:
        ports = [f"0.0.0.0:{p.strip()}" for p in net_out.split(",") if p.strip().isdigit()]
        checks["wildcard_listeners"] = ports

    # Non-default SMB shares
    smb_out = _safe_run(
        ["powershell", "-NoProfile", "-Command", "(Get-SmbShare | Where-Object { $_.Name -notin @('ADMIN$','C$','D$','IPC$','print$') } | Select-Object -ExpandProperty Name) -join ','"]
    )
    if smb_out is not None:
        checks["non_default_smb_shares"] = [s.strip() for s in smb_out.split(",") if s.strip()]

    # Suspicious Startup Persistence (HKLM / HKCU Run & RunOnce via winreg)
    checks["suspicious_startup_entries"] = _collect_windows_suspicious_run_keys()

    # Installed Windows apps count via Uninstall Registry (fast, read-only)
    checks["installed_apps_count"] = len(_collect_windows_installed_apps())

    return checks


def _collect_windows_suspicious_run_keys() -> list[str] | None:
    if os.name != "nt":
        return None
    susp_re = re.compile(r"(?i)(\\temp\\|appdata\\local\\temp|powershell|pwsh|cmd\.exe\s+/c|wscript|cscript|mshta|rundll32.*http)")
    suspicious: list[str] = []
    try:
        import winreg

        roots = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        ]
        for hive, path in roots:
            try:
                with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as k:
                    i = 0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(k, i)
                            i += 1
                            if isinstance(val, str) and susp_re.search(val):
                                suspicious.append(f"{name}={val[:80]}")
                        except OSError:
                            break
            except OSError:
                continue
        return suspicious
    except OSError:
        return None


def _collect_windows_installed_apps() -> list[dict[str, str]]:
    if os.name != "nt":
        return []
    apps: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    try:
        import winreg

        paths = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ]
        for hive, base in paths:
            try:
                with winreg.OpenKey(hive, base, 0, winreg.KEY_READ) as root:
                    idx = 0
                    while True:
                        try:
                            subname = winreg.EnumKey(root, idx)
                            idx += 1
                        except OSError:
                            break
                        try:
                            with winreg.OpenKey(root, subname, 0, winreg.KEY_READ) as sk:
                                name, _ = winreg.QueryValueEx(sk, "DisplayName")
                                try:
                                    ver, _ = winreg.QueryValueEx(sk, "DisplayVersion")
                                except OSError:
                                    ver = ""
                                pair = (str(name).strip(), str(ver).strip())
                                if pair[0] and pair not in seen:
                                    seen.add(pair)
                                    apps.append({"name": pair[0], "version": pair[1]})
                        except OSError:
                            continue
            except OSError:
                continue
    except OSError:
        pass
    return apps


def _parse_sshd_option(text: str, key: str) -> str | None:
    pattern = re.compile(rf"^\s*{re.escape(key)}\s+(\S+)", re.IGNORECASE | re.MULTILINE)
    matches = pattern.findall(text)
    return matches[-1] if matches else None


def _collect_linux_checks() -> dict[str, Any]:
    checks: dict[str, Any] = {
        "ssh_permit_root_login": None,
        # Config check key name, not a credential
        "ssh_password_auth": None,  # nosec B105
        "firewall_active": None,
        "shadow_perms_safe": None,
        "wildcard_listeners": None,
        "kernel_aslr_full": None,
        "kernel_rp_filter_enabled": None,
        "kernel_tcp_syncookies": None,
        "unattended_upgrades_enabled": None,
        "auditd_active": None,
        "selinux_enforcing": None,
        "browser_password_manager_disabled": None,
    }

    sshd = Path("/etc/ssh/sshd_config")
    if sshd.is_file():
        try:
            txt = sshd.read_text(encoding="utf-8", errors="ignore")
            checks["ssh_permit_root_login"] = _parse_sshd_option(txt, "PermitRootLogin") or "prohibit-password"
            checks["ssh_password_auth"] = _parse_sshd_option(txt, "PasswordAuthentication") or "yes"
        except OSError:
            pass

    ufw = _safe_run(["ufw", "status"])
    if ufw:
        checks["firewall_active"] = "status: active" in ufw.lower()
    if checks["firewall_active"] is None:
        fwd = _safe_run(["firewall-cmd", "--state"])
        if fwd:
            checks["firewall_active"] = fwd.strip().lower() == "running"
    if checks["firewall_active"] is None:
        nft = _safe_run(["nft", "list", "ruleset"])
        if nft:
            checks["firewall_active"] = "chain " in nft.lower()

    shadow = Path("/etc/shadow")
    if shadow.exists():
        try:
            mode = shadow.stat().st_mode & 0o777
            checks["shadow_perms_safe"] = (mode & 0o007) == 0 and (mode & 0o022) == 0
        except OSError:
            pass

    ss_out = _safe_run(["ss", "-tuln"])
    if ss_out is not None:
        wildcards = re.findall(r"(?:0\.0\.0\.0|\*):(\d+)", ss_out)
        checks["wildcard_listeners"] = sorted({f"0.0.0.0:{p}" for p in wildcards})

    aslr_p = Path("/proc/sys/kernel/randomize_va_space")
    if aslr_p.is_file():
        try:
            checks["kernel_aslr_full"] = aslr_p.read_text(encoding="utf-8").strip() == "2"
        except OSError:
            pass

    rp_p = Path("/proc/sys/net/ipv4/conf/all/rp_filter")
    if rp_p.is_file():
        try:
            checks["kernel_rp_filter_enabled"] = rp_p.read_text(encoding="utf-8").strip() in {"1", "2"}
        except OSError:
            pass

    syn_p = Path("/proc/sys/net/ipv4/tcp_syncookies")
    if syn_p.is_file():
        try:
            checks["kernel_tcp_syncookies"] = syn_p.read_text(encoding="utf-8").strip() == "1"
        except OSError:
            pass

    # Managed Chrome/Chromium policy check (read-only policy JSON, never touches user profiles)
    for pol_dir in (Path("/etc/opt/chrome/policies/managed"), Path("/etc/chromium/policies/managed")):
        if pol_dir.is_dir():
            for jf in sorted(pol_dir.glob("*.json"))[:10]:
                try:
                    pdata = json.loads(jf.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(pdata, dict) and "PasswordManagerEnabled" in pdata:
                        checks["browser_password_manager_disabled"] = pdata["PasswordManagerEnabled"] is False
                        break
                except (OSError, json.JSONDecodeError):
                    continue

    auto_upd = Path("/etc/apt/apt.conf.d/20auto-upgrades")
    if auto_upd.is_file():
        try:
            checks["unattended_upgrades_enabled"] = 'Unattended-Upgrade "1"' in auto_upd.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            pass
    if checks["unattended_upgrades_enabled"] is None:
        dnf_auto = Path("/etc/dnf/automatic.conf")
        if dnf_auto.is_file():
            try:
                txt = dnf_auto.read_text(encoding="utf-8", errors="ignore")
                checks["unattended_upgrades_enabled"] = bool(
                    re.search(r"^\s*apply_updates\s*=\s*(yes|true|1)\b", txt, re.IGNORECASE | re.MULTILINE)
                )
            except OSError:
                pass
        else:
            dnf_timer = _safe_run(["systemctl", "is-active", "dnf-automatic.timer"])
            if dnf_timer is not None:
                checks["unattended_upgrades_enabled"] = dnf_timer.strip().lower() == "active"

    aud_out = _safe_run(["systemctl", "is-active", "auditd"])
    if aud_out is not None:
        checks["auditd_active"] = aud_out.strip().lower() == "active"

    selinux_enf = Path("/sys/fs/selinux/enforce")
    if selinux_enf.is_file():
        try:
            checks["selinux_enforcing"] = selinux_enf.read_text(encoding="utf-8").strip() == "1"
        except OSError:
            pass
    else:
        ge = _safe_run(["getenforce"])
        if ge:
            gl = ge.strip().lower()
            if gl in {"enforcing", "permissive", "disabled"}:
                checks["selinux_enforcing"] = gl == "enforcing"

    return checks


def _collect_linux_system_packages(limit: int = 500) -> list[dict[str, str]]:
    """Lightweight read-only package inventory for RHEL/Fedora (rpm) and Alpine (apk)."""
    pkgs: list[dict[str, str]] = []
    seen: set[str] = set()
    rpm_out = _safe_run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}\n"])
    if rpm_out:
        for line in rpm_out.splitlines()[:limit]:
            if "\t" in line:
                name, ver = line.split("\t", 1)
                nl = name.strip().lower()
                if nl and nl not in seen:
                    seen.add(nl)
                    pkgs.append({"name": nl, "version": ver.strip()})
        return pkgs
    apk_out = _safe_run(["apk", "info", "-v"])
    if apk_out:
        for line in apk_out.splitlines()[:limit]:
            m = re.match(r"^([A-Za-z0-9_.+-]+?)-(\d[^-\s]*)", line.strip())
            if m:
                nl = m.group(1).lower()
                if nl not in seen:
                    seen.add(nl)
                    pkgs.append({"name": nl, "version": m.group(2)})
    return pkgs


def _collect_macos_checks() -> dict[str, Any]:
    checks: dict[str, Any] = {
        "filevault_enabled": None,
        "firewall_enabled": None,
        "sip_enabled": None,
        "gatekeeper_enabled": None,
        "remote_login_enabled": None,
        "auto_updates_enabled": None,
        "screen_lock_enabled": None,
    }
    fv = _safe_run(["fdesetup", "status"])
    if fv:
        checks["filevault_enabled"] = "filevault is on" in fv.lower()
    fw = _safe_run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
    if fw:
        checks["firewall_enabled"] = "enabled" in fw.lower()
    sip = _safe_run(["csrutil", "status"])
    if sip:
        checks["sip_enabled"] = "enabled" in sip.lower()
    gk = _safe_run(["spctl", "--status"])
    if gk:
        checks["gatekeeper_enabled"] = "assessments enabled" in gk.lower()
    ssh = _safe_run(["systemsetup", "-getremotelogin"])
    if ssh:
        ssh_l = ssh.lower()
        if "remote login: on" in ssh_l:
            checks["remote_login_enabled"] = True
        elif "remote login: off" in ssh_l:
            checks["remote_login_enabled"] = False
    if checks["remote_login_enabled"] is None:
        # Unprivileged fallback: inspect TCP port 22 listener (avoids false 'off' when systemsetup needs sudo)
        ns = _safe_run(["netstat", "-anp", "tcp"])
        if ns:
            ssh_listening = any(
                "listen" in ln.lower() and (".22 " in ln or ":22 " in ln)
                for ln in ns.splitlines()
            )
            checks["remote_login_enabled"] = ssh_listening
        else:
            lc = _safe_run(["launchctl", "print", "system/com.openssh.sshd"])
            if lc:
                checks["remote_login_enabled"] = "state = running" in lc.lower() or "active count =" in lc.lower()
    upd = _safe_run(["softwareupdate", "--schedule"])
    if upd:
        checks["auto_updates_enabled"] = "turned on" in upd.lower()
    lock = _safe_run(["defaults", "read", "com.apple.screensaver", "askForPassword"])
    if lock:
        checks["screen_lock_enabled"] = lock.strip() == "1"
    brw_pm = _safe_run(["defaults", "read", "com.google.Chrome", "PasswordManagerEnabled"])
    if brw_pm:
        checks["browser_password_manager_disabled"] = brw_pm.strip().lower() in {"0", "false"}
    return checks


def collect_local_snapshot() -> HostSnapshot:
    """Collect a read-only HostSnapshot from the local Windows, Linux, or macOS host."""
    try:
        hostname = platform.node() or os.environ.get("COMPUTERNAME") or os.environ.get("HOSTNAME") or "LOCAL-HOST"
        os_version = f"{platform.system()} {platform.release()}".strip()
    except (OSError, subprocess.SubprocessError):
        hostname = os.environ.get("COMPUTERNAME") or os.environ.get("HOSTNAME") or "LOCAL-HOST"
        os_version = sys.platform
    if sys.platform.startswith("win"):
        return HostSnapshot(
            os_family="windows",
            hostname_label=hostname,
            os_version=os_version,
            checks=_collect_windows_checks(),
            packages=_collect_python_packages(),
        )
    if sys.platform == "darwin":
        return HostSnapshot(
            os_family="macos",
            hostname_label=hostname,
            os_version=os_version,
            checks=_collect_macos_checks(),
            packages=_collect_python_packages(),
        )
    linux_pkgs = _collect_python_packages() + _collect_linux_system_packages()
    return HostSnapshot(
        os_family="linux",
        hostname_label=hostname,
        os_version=os_version,
        checks=_collect_linux_checks(),
        packages=linux_pkgs,
    )


def load_snapshot_file(path: Path) -> HostSnapshot:
    """Load and validate an offline HostSnapshot JSON file."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid snapshot JSON file '{path}': {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError("Snapshot JSON root must be an object.")  # noqa: TRY004

    os_family = str(raw.get("os_family", "")).strip().lower()
    if os_family not in {"windows", "linux", "macos"}:
        raise ValueError("Snapshot JSON must contain 'os_family' set to 'windows', 'linux', or 'macos'.")

    checks = raw.get("checks")
    if not isinstance(checks, dict):
        raise ValueError("Snapshot JSON must contain a 'checks' object.")  # noqa: TRY004

    packages = raw.get("packages", [])
    if not isinstance(packages, list):
        raise ValueError("Snapshot JSON 'packages' field must be a list.")  # noqa: TRY004

    return HostSnapshot(
        os_family=os_family,
        hostname_label=str(raw.get("hostname_label") or path.stem),
        os_version=str(raw.get("os_version") or os_family),
        checks=checks,
        packages=[p for p in packages if isinstance(p, dict)],
    )
