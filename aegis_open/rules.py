"""Deterministic Secure-by-Default rules engine (Windows & Linux) with CIS/ISO 27001/NIS2 mapping."""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

from .models import AuditReport, Finding, HostSnapshot, compute_hardening_index


def _parse_ver(version: str) -> tuple[int, ...]:
    parts = [int(p) for p in re.findall(r"\d+", version)]
    return tuple(parts) if parts else (0,)


# Offline built-in baseline of known insecure/EOL package floors (zero-network default)
OFFLINE_MIN_VERSIONS: dict[str, tuple[tuple[int, ...], str]] = {
    "werkzeug": ((3, 1, 9), "PYSEC-2026-4312 fixed in werkzeug>=3.1.9"),
    "openssl": ((3, 0, 0), "OpenSSL <3.0 is EOL / unsupported"),
    "python": ((3, 10, 0), "Python <3.10 is approaching/past EOL"),
    "flask": ((3, 0, 0), "Upgrade Flask to >=3.0.0"),
    "cryptography": ((42, 0, 0), "Upgrade cryptography to >=42.0.0"),
}


def _evaluate_windows(checks: dict[str, object]) -> list[Finding]:
    out: list[Finding] = []

    # WIN-DEF-01: Windows Defender Real-Time Protection
    val = checks.get("defender_realtime_enabled")
    if val is None:
        out.append(Finding("WIN-DEF-01", "Windows Defender Real-Time Protection", "SKIPPED", "critical", "endpoint", "Unable to read Defender status (insufficient privileges or service unavailable).", "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled", "CIS 10.1", "A.8.7", "Art. 21(2)(a)"))
    elif val is True:
        out.append(Finding("WIN-DEF-01", "Windows Defender Real-Time Protection", "PASS", "critical", "endpoint", "Real-Time Protection is active.", "No action required.", "CIS 10.1", "A.8.7", "Art. 21(2)(a)"))
    else:
        out.append(Finding("WIN-DEF-01", "Windows Defender Real-Time Protection", "WARNING", "critical", "endpoint", "Real-Time Protection is disabled.", "Set-MpPreference -DisableRealtimeMonitoring $false", "CIS 10.1", "A.8.7", "Art. 21(2)(a)"))

    # WIN-FW-01: Windows Firewall (all profiles)
    val = checks.get("firewall_all_profiles_enabled")
    if val is None:
        out.append(Finding("WIN-FW-01", "Windows Firewall (Domain/Private/Public)", "SKIPPED", "high", "network", "Unable to read Windows Firewall profiles.", "Get-NetFirewallProfile | Select-Object Name, Enabled", "CIS 4.5", "A.8.20", "Art. 21(2)(a)"))
    elif val is True:
        out.append(Finding("WIN-FW-01", "Windows Firewall (Domain/Private/Public)", "PASS", "high", "network", "All Windows Firewall profiles are enabled.", "No action required.", "CIS 4.5", "A.8.20", "Art. 21(2)(a)"))
    else:
        out.append(Finding("WIN-FW-01", "Windows Firewall (Domain/Private/Public)", "WARNING", "high", "network", "One or more Windows Firewall profiles are disabled.", "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True", "CIS 4.5", "A.8.20", "Art. 21(2)(a)"))

    # WIN-SMB-01: SMBv1 disabled
    val = checks.get("smbv1_enabled")
    if val is None:
        out.append(Finding("WIN-SMB-01", "Legacy SMBv1 Protocol Disabled", "SKIPPED", "critical", "network", "Unable to query SMBv1 state.", "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol", "CIS 4.8", "A.8.9", "Art. 21(2)(e)"))
    elif val is False:
        out.append(Finding("WIN-SMB-01", "Legacy SMBv1 Protocol Disabled", "PASS", "critical", "network", "SMBv1 protocol is disabled.", "No action required.", "CIS 4.8", "A.8.9", "Art. 21(2)(e)"))
    else:
        out.append(Finding("WIN-SMB-01", "Legacy SMBv1 Protocol Disabled", "WARNING", "critical", "network", "SMBv1 is enabled (high ransomware / WannaCry-class lateral movement risk).", "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart", "CIS 4.8", "A.8.9", "Art. 21(2)(e)"))

    # WIN-RDP-01: RDP disabled or NLA required
    rdp_on = checks.get("rdp_enabled")
    nla_on = checks.get("rdp_nla_required")
    if rdp_on is None:
        out.append(Finding("WIN-RDP-01", "Remote Desktop (RDP) & Network Level Authentication", "SKIPPED", "high", "access", "Unable to query RDP configuration.", "Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections", "CIS 4.8", "A.8.5", "Art. 21(2)(i)"))
    elif rdp_on is False:
        out.append(Finding("WIN-RDP-01", "Remote Desktop (RDP) & Network Level Authentication", "PASS", "high", "access", "Remote Desktop (RDP) is disabled.", "No action required.", "CIS 4.8", "A.8.5", "Art. 21(2)(i)"))
    elif nla_on is True:
        out.append(Finding("WIN-RDP-01", "Remote Desktop (RDP) & Network Level Authentication", "PASS", "high", "access", "RDP is enabled with Network Level Authentication (NLA) enforced.", "No action required.", "CIS 4.8", "A.8.5", "Art. 21(2)(i)"))
    elif nla_on is False:
        out.append(Finding("WIN-RDP-01", "Remote Desktop (RDP) & Network Level Authentication", "WARNING", "high", "access", "RDP is enabled WITHOUT Network Level Authentication (NLA) — prime Initial Access Broker target; enforce NLA + phishing-resistant MFA (Passkeys/FIDO2/Windows Hello).", "Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1", "CIS 4.8", "A.8.5", "Art. 21(2)(j)"))
    else:
        out.append(Finding("WIN-RDP-01", "Remote Desktop (RDP) & Network Level Authentication", "SKIPPED", "high", "access", "RDP is enabled but NLA status could not be verified.", "Verify UserAuthentication=1 under RDP-Tcp.", "CIS 4.8", "A.8.5", "Art. 21(2)(i)"))

    # WIN-UAC-01: User Account Control (UAC)
    val = checks.get("uac_enabled")
    if val is None:
        out.append(Finding("WIN-UAC-01", "User Account Control (UAC) Enabled", "SKIPPED", "high", "privilege", "Unable to read EnableLUA registry key.", "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA", "CIS 5.4", "A.8.2", "Art. 21(2)(i)"))
    elif val is True:
        out.append(Finding("WIN-UAC-01", "User Account Control (UAC) Enabled", "PASS", "high", "privilege", "UAC (EnableLUA=1) is enabled.", "No action required.", "CIS 5.4", "A.8.2", "Art. 21(2)(i)"))
    else:
        out.append(Finding("WIN-UAC-01", "User Account Control (UAC) Enabled", "WARNING", "high", "privilege", "UAC is disabled (silent privilege elevation risk).", "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 1", "CIS 5.4", "A.8.2", "Art. 21(2)(i)"))

    # WIN-PS-01: PowerShell Execution Policy
    ps_pol = checks.get("powershell_execution_policy")
    if ps_pol is None:
        out.append(Finding("WIN-PS-01", "PowerShell Execution Policy Hardening", "SKIPPED", "medium", "execution", "Unable to read PowerShell ExecutionPolicy.", "Get-ExecutionPolicy -List", "CIS 2.7", "A.8.9", "Art. 21(2)(a)"))
    elif str(ps_pol).lower() in {"unrestricted", "bypass"}:
        out.append(Finding("WIN-PS-01", "PowerShell Execution Policy Hardening", "SUGGESTION", "medium", "execution", f"PowerShell ExecutionPolicy is '{ps_pol}' (overly permissive).", "Set-ExecutionPolicy -Scope LocalMachine -ExecutionPolicy RemoteSigned", "CIS 2.7", "A.8.9", "Art. 21(2)(a)"))
    else:
        out.append(Finding("WIN-PS-01", "PowerShell Execution Policy Hardening", "PASS", "medium", "execution", f"PowerShell ExecutionPolicy is '{ps_pol}'.", "No action required.", "CIS 2.7", "A.8.9", "Art. 21(2)(a)"))

    # WIN-ENC-01: BitLocker / Disk Encryption
    val = checks.get("bitlocker_enabled")
    if val is None:
        out.append(Finding("WIN-ENC-01", "System Drive Encryption (BitLocker)", "SKIPPED", "high", "data_protection", "Unable to verify BitLocker status (requires Administrator privileges).", "manage-bde -status C:", "CIS 3.6", "A.8.24", "Art. 21(2)(h)"))
    elif val is True:
        out.append(Finding("WIN-ENC-01", "System Drive Encryption (BitLocker)", "PASS", "high", "data_protection", "BitLocker protection is active on the system drive.", "No action required.", "CIS 3.6", "A.8.24", "Art. 21(2)(h)"))
    else:
        out.append(Finding("WIN-ENC-01", "System Drive Encryption (BitLocker)", "WARNING", "high", "data_protection", "BitLocker protection is NOT active on the system drive.", "Enable-BitLocker -MountPoint 'C:' -TpmProtector -UsedSpaceOnly", "CIS 3.6", "A.8.24", "Art. 21(2)(h)"))

    # WIN-PS-02: PowerShell Script Block Logging (Event ID 4104)
    val = checks.get("ps_scriptblock_logging")
    if val is None:
        out.append(Finding("WIN-PS-02", "PowerShell Script Block Logging (Event ID 4104)", "SKIPPED", "medium", "logging", "Unable to read PowerShell ScriptBlockLogging policy.", "Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging'", "CIS 8.5", "A.8.15", "Art. 21(2)(b)"))
    elif val is True:
        out.append(Finding("WIN-PS-02", "PowerShell Script Block Logging (Event ID 4104)", "PASS", "medium", "logging", "PowerShell Script Block Logging is enabled.", "No action required.", "CIS 8.5", "A.8.15", "Art. 21(2)(b)"))
    else:
        out.append(Finding("WIN-PS-02", "PowerShell Script Block Logging (Event ID 4104)", "SUGGESTION", "medium", "logging", "PowerShell Script Block Logging is not explicitly enabled (reduces detection of obfuscated scripts).", "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Force | Out-Null; Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Name EnableScriptBlockLogging -Value 1", "CIS 8.5", "A.8.15", "Art. 21(2)(b)"))

    # WIN-AUD-01: Command-line auditing in Process Creation (Event ID 4688)
    val = checks.get("cmdline_process_auditing")
    if val is None:
        out.append(Finding("WIN-AUD-01", "Command-Line Process Auditing (Event ID 4688)", "SKIPPED", "medium", "logging", "Unable to read ProcessCreationIncludeCmdLine_Enabled policy.", "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit'", "CIS 8.5", "A.8.15", "Art. 21(2)(b)"))
    elif val is True:
        out.append(Finding("WIN-AUD-01", "Command-Line Process Auditing (Event ID 4688)", "PASS", "medium", "logging", "Process creation command-line auditing is enabled.", "No action required.", "CIS 8.5", "A.8.15", "Art. 21(2)(b)"))
    else:
        out.append(Finding("WIN-AUD-01", "Command-Line Process Auditing (Event ID 4688)", "SUGGESTION", "medium", "logging", "Command-line arguments are not logged in Windows Security Event 4688.", 'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f', "CIS 8.5", "A.8.15", "Art. 21(2)(b)"))

    # WIN-SYS-01: Sysmon telemetry installed
    val = checks.get("sysmon_installed")
    if val is None:
        out.append(Finding("WIN-SYS-01", "Sysmon Endpoint Telemetry Installed", "SKIPPED", "low", "logging", "Unable to check Sysmon service presence.", "Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue", "CIS 8.5", "A.8.15", "Art. 21(2)(b)"))
    elif val is True:
        out.append(Finding("WIN-SYS-01", "Sysmon Endpoint Telemetry Installed", "PASS", "low", "logging", "Sysmon service is installed (enhanced ProcessCreate/LSASS visibility).", "No action required.", "CIS 8.5", "A.8.15", "Art. 21(2)(b)"))
    else:
        out.append(Finding("WIN-SYS-01", "Sysmon Endpoint Telemetry Installed", "SUGGESTION", "low", "logging", "Sysmon is not installed (recommended for high-fidelity process and LSASS detection).", "Download Sysinternals Sysmon and run: Sysmon64.exe -accepteula -i sysmon-config.xml", "CIS 8.5", "A.8.15", "Art. 21(2)(b)"))

    # WIN-LLMNR-01: LLMNR disabled (mitigates local credential spoofing / Responder)
    val = checks.get("llmnr_disabled")
    if val is None:
        out.append(Finding("WIN-LLMNR-01", "LLMNR Multicast Name Resolution Disabled", "SKIPPED", "medium", "network", "Unable to read DNSClient EnableMulticast policy.", "Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name EnableMulticast", "CIS 4.8", "A.8.20", "Art. 21(2)(a)", "T1557.001"))
    elif val is True:
        out.append(Finding("WIN-LLMNR-01", "LLMNR Multicast Name Resolution Disabled", "PASS", "medium", "network", "LLMNR is disabled (EnableMulticast=0).", "No action required.", "CIS 4.8", "A.8.20", "Art. 21(2)(a)", "T1557.001"))
    else:
        out.append(Finding("WIN-LLMNR-01", "LLMNR Multicast Name Resolution Disabled", "SUGGESTION", "medium", "network", "LLMNR is not explicitly disabled (exposes LAN hosts to Responder/NTLMv2 spoofing).", "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Force | Out-Null; Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name EnableMulticast -Value 0", "CIS 4.8", "A.8.20", "Art. 21(2)(a)", "T1557.001"))

    # WIN-CRED-01: WDigest cleartext credential caching disabled
    val = checks.get("wdigest_disabled")
    if val is None:
        out.append(Finding("WIN-CRED-01", "WDigest Cleartext Credential Caching Disabled", "SKIPPED", "high", "credentials", "Unable to query WDigest UseLogonCredential.", "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest' -Name UseLogonCredential", "CIS 5.2", "A.8.5", "Art. 21(2)(i)", "T1003.001"))
    elif val is True:
        out.append(Finding("WIN-CRED-01", "WDigest Cleartext Credential Caching Disabled", "PASS", "high", "credentials", "WDigest cleartext credential caching is disabled.", "No action required.", "CIS 5.2", "A.8.5", "Art. 21(2)(i)", "T1003.001"))
    else:
        out.append(Finding("WIN-CRED-01", "WDigest Cleartext Credential Caching Disabled", "WARNING", "high", "credentials", "WDigest UseLogonCredential=1 caches plaintext credentials in LSASS memory.", "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest' -Name UseLogonCredential -Value 0", "CIS 5.2", "A.8.5", "Art. 21(2)(i)", "T1003.001"))

    # WIN-CRED-02: LSA Protection (RunAsPPL)
    val = checks.get("lsa_runasppl_enabled")
    if val is None:
        out.append(Finding("WIN-CRED-02", "LSA Protection (RunAsPPL) Enabled", "SKIPPED", "high", "credentials", "Unable to query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa RunAsPPL.", "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPL", "CIS 10.5", "A.8.7", "Art. 21(2)(i)", "T1003.001"))
    elif val is True:
        out.append(Finding("WIN-CRED-02", "LSA Protection (RunAsPPL) Enabled", "PASS", "high", "credentials", "LSA Protection (RunAsPPL) is enabled (hardens LSASS against memory dumping).", "No action required.", "CIS 10.5", "A.8.7", "Art. 21(2)(i)", "T1003.001"))
    else:
        out.append(Finding("WIN-CRED-02", "LSA Protection (RunAsPPL) Enabled", "SUGGESTION", "high", "credentials", "LSA Protection (RunAsPPL) is not enabled (recommended to protect LSASS from Mimikatz-style dumps).", "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPL -Value 1", "CIS 10.5", "A.8.7", "Art. 21(2)(i)", "T1003.001"))

    # WIN-ASR-01: Defender Attack Surface Reduction (ASR) rules
    asr_count = checks.get("defender_asr_rules_count")
    if asr_count is None:
        out.append(Finding("WIN-ASR-01", "Windows Defender Attack Surface Reduction (ASR) Rules", "SKIPPED", "medium", "endpoint", "Unable to query Defender ASR rules count.", "(Get-MpPreference).AttackSurfaceReductionRules_Ids", "CIS 10.5", "A.8.7", "Art. 21(2)(a)", "T1566.001"))
    elif isinstance(asr_count, int) and asr_count > 0:
        out.append(Finding("WIN-ASR-01", "Windows Defender Attack Surface Reduction (ASR) Rules", "PASS", "medium", "endpoint", f"{asr_count} Defender ASR rule(s) configured.", "No action required.", "CIS 10.5", "A.8.7", "Art. 21(2)(a)", "T1566.001"))
    else:
        out.append(Finding("WIN-ASR-01", "Windows Defender Attack Surface Reduction (ASR) Rules", "SUGGESTION", "medium", "endpoint", "No Defender Attack Surface Reduction (ASR) rules are configured.", "Start in AuditMode: Add-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 -AttackSurfaceReductionRules_Actions AuditMode", "CIS 10.5", "A.8.7", "Art. 21(2)(a)", "T1566.001"))

    # WIN-ACC-01: Built-in Guest account disabled
    val = checks.get("guest_account_disabled")
    if val is None:
        out.append(Finding("WIN-ACC-01", "Built-in Guest Account Disabled", "SKIPPED", "high", "identity", "Unable to query local Guest account status.", "Get-LocalUser | Where-Object { $_.SID -like '*-501' } | Select-Object Name, Enabled", "CIS 5.1", "A.8.2", "Art. 21(2)(i)", "T1078.003"))
    elif val is True:
        out.append(Finding("WIN-ACC-01", "Built-in Guest Account Disabled", "PASS", "high", "identity", "Built-in Guest account is disabled.", "No action required.", "CIS 5.1", "A.8.2", "Art. 21(2)(i)", "T1078.003"))
    else:
        out.append(Finding("WIN-ACC-01", "Built-in Guest Account Disabled", "WARNING", "high", "identity", "Built-in Guest account is ENABLED.", "Get-LocalUser | Where-Object { $_.SID -like '*-501' } | Disable-LocalUser", "CIS 5.1", "A.8.2", "Art. 21(2)(i)", "T1078.003"))

    # WIN-ACC-02: Local Administrators group minimized
    admins = checks.get("local_admins_count")
    if admins is None:
        out.append(Finding("WIN-ACC-02", "Local Administrators Group Minimized", "SKIPPED", "medium", "identity", "Unable to enumerate local Administrators group.", "Get-LocalGroupMember -SID S-1-5-32-544", "CIS 5.4", "A.8.2", "Art. 21(2)(i)", "T1078.003"))
    elif isinstance(admins, int) and admins <= 2:
        out.append(Finding("WIN-ACC-02", "Local Administrators Group Minimized", "PASS", "medium", "identity", f"Local Administrators group has {admins} member(s) (<=2).", "No action required.", "CIS 5.4", "A.8.2", "Art. 21(2)(i)", "T1078.003"))
    else:
        out.append(Finding("WIN-ACC-02", "Local Administrators Group Minimized", "SUGGESTION", "medium", "identity", f"Local Administrators group has {admins} members (review least-privilege access).", "Review members via: Get-LocalGroupMember -SID S-1-5-32-544 and remove unnecessary accounts.", "CIS 5.4", "A.8.2", "Art. 21(2)(i)", "T1078.003"))

    # WIN-NET-01: Wildcard TCP listeners (0.0.0.0)
    listeners = checks.get("wildcard_listeners")
    if listeners is None:
        out.append(Finding("WIN-NET-01", "Exposed Windows Wildcard TCP Listeners (0.0.0.0)", "SKIPPED", "medium", "network", "Unable to inspect listening TCP ports.", "Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort", "CIS 4.8", "A.8.20", "Art. 21(2)(a)", "T1046"))
    elif isinstance(listeners, list) and len(listeners) > 0:
        sample = ", ".join(str(x) for x in listeners[:6])
        out.append(Finding("WIN-NET-01", "Exposed Windows Wildcard TCP Listeners (0.0.0.0)", "SUGGESTION", "medium", "network", f"Listening on all interfaces ({len(listeners)} port(s)): {sample}.", "Confirm firewall rules restrict inbound access or bind internal services to 127.0.0.1.", "CIS 4.8", "A.8.20", "Art. 21(2)(a)", "T1046"))
    else:
        out.append(Finding("WIN-NET-01", "Exposed Windows Wildcard TCP Listeners (0.0.0.0)", "PASS", "medium", "network", "No unexpected wildcard TCP listeners detected.", "No action required.", "CIS 4.8", "A.8.20", "Art. 21(2)(a)", "T1046"))

    # WIN-SMB-02: Non-default SMB shares
    shares = checks.get("non_default_smb_shares")
    if shares is None:
        out.append(Finding("WIN-SMB-02", "Non-Default SMB File Shares Audit", "SKIPPED", "medium", "network", "Unable to query SMB shares.", "Get-SmbShare", "CIS 3.3", "A.8.3", "Art. 21(2)(i)", "T1021.002"))
    elif isinstance(shares, list) and len(shares) > 0:
        sample = ", ".join(str(x) for x in shares[:6])
        out.append(Finding("WIN-SMB-02", "Non-Default SMB File Shares Audit", "SUGGESTION", "medium", "network", f"Non-default SMB share(s) found: {sample}.", "Audit share permissions via: Get-SmbShareAccess -Name '<ShareName>' and remove unused shares.", "CIS 3.3", "A.8.3", "Art. 21(2)(i)", "T1021.002"))
    else:
        out.append(Finding("WIN-SMB-02", "Non-Default SMB File Shares Audit", "PASS", "medium", "network", "No non-default SMB shares exposed.", "No action required.", "CIS 3.3", "A.8.3", "Art. 21(2)(i)", "T1021.002"))

    # WIN-RUN-01: Suspicious Startup Persistence (Run / RunOnce keys)
    susp_run = checks.get("suspicious_startup_entries")
    if susp_run is None:
        out.append(Finding("WIN-RUN-01", "Startup Persistence Keys Review (Run/RunOnce)", "SKIPPED", "high", "persistence", "Unable to inspect Registry Run keys.", "Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'", "CIS 2.5", "A.8.7", "Art. 21(2)(b)", "T1547.001"))
    elif isinstance(susp_run, list) and len(susp_run) > 0:
        sample = "; ".join(str(x) for x in susp_run[:4])
        out.append(Finding("WIN-RUN-01", "Startup Persistence Keys Review (Run/RunOnce)", "WARNING", "high", "persistence", f"Suspicious startup command(s) detected: {sample}.", "Inspect the listed Registry Run/RunOnce values and remove unauthorized persistence entries.", "CIS 2.5", "A.8.7", "Art. 21(2)(b)", "T1547.001"))
    else:
        out.append(Finding("WIN-RUN-01", "Startup Persistence Keys Review (Run/RunOnce)", "PASS", "high", "persistence", "No suspicious script/Temp startup persistence entries detected in Run/RunOnce keys.", "No action required.", "CIS 2.5", "A.8.7", "Art. 21(2)(b)", "T1547.001"))

    # WIN-APP-01: Windows Installed Software Inventory Coverage
    app_count = checks.get("installed_apps_count")
    if app_count is None:
        out.append(Finding("WIN-APP-01", "Windows Installed Software Inventory Coverage", "SKIPPED", "low", "software", "Unable to read Uninstall Registry keys.", "winget list", "CIS 2.1", "A.5.9", "Art. 21(2)(e)", "T1190"))
    else:
        out.append(Finding("WIN-APP-01", "Windows Installed Software Inventory Coverage", "PASS", "low", "software", f"Inventoried {app_count} installed Windows application(s) from Uninstall Registry.", "Run 'winget upgrade' periodically to identify OS/third-party security updates.", "CIS 2.1", "A.5.9", "Art. 21(2)(e)", "T1190"))

    # WIN-BRW-01: Managed Browser Password Manager Policy (Chrome/Edge — anti-Infostealer)
    if checks.get("browser_password_manager_disabled") is not None:
        brw = checks.get("browser_password_manager_disabled")
        if brw is True:
            out.append(Finding("WIN-BRW-01", "Managed Browser Credential Policy (Anti-Infostealer)", "PASS", "medium", "browser", "Managed browser policy disables built-in browser password saving.", "No action required.", "CIS 5.2", "A.8.5", "Art. 21(2)(i)", "T1555.003"))
        else:
            out.append(Finding("WIN-BRW-01", "Managed Browser Credential Policy (Anti-Infostealer)", "SUGGESTION", "medium", "browser", "Managed browser policy allows saving passwords in local browser store (top Infostealer target).", "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome' -Force; Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome' -Name PasswordManagerEnabled -Type DWord -Value 0", "CIS 5.2", "A.8.5", "Art. 21(2)(i)", "T1555.003"))

    return out


def _evaluate_linux(checks: dict[str, object]) -> list[Finding]:
    out: list[Finding] = []

    # LNX-SSH-01: PermitRootLogin
    val = checks.get("ssh_permit_root_login")
    if val is None:
        out.append(Finding("LNX-SSH-01", "SSH Direct Root Login Disabled", "SKIPPED", "high", "access", "sshd_config not present or unreadable.", "sudo grep -i '^PermitRootLogin' /etc/ssh/sshd_config", "CIS 4.8", "A.8.2", "Art. 21(2)(i)", "T1021.004"))
    elif str(val).lower() in {"no", "prohibit-password", "without-password"}:
        out.append(Finding("LNX-SSH-01", "SSH Direct Root Login Disabled", "PASS", "high", "access", f"PermitRootLogin is set to '{val}'.", "No action required.", "CIS 4.8", "A.8.2", "Art. 21(2)(i)", "T1021.004"))
    else:
        out.append(Finding("LNX-SSH-01", "SSH Direct Root Login Disabled", "WARNING", "high", "access", f"SSH PermitRootLogin is '{val}' (allows direct root login).", "Set 'PermitRootLogin no' in /etc/ssh/sshd_config && sudo sshd -t && sudo systemctl reload sshd", "CIS 4.8", "A.8.2", "Art. 21(2)(i)", "T1021.004"))

    # LNX-SSH-02: PasswordAuthentication
    val = checks.get("ssh_password_auth")
    if val is None:
        out.append(Finding("LNX-SSH-02", "SSH Key-Only Authentication", "SKIPPED", "medium", "access", "sshd_config PasswordAuthentication not readable.", "sudo grep -i '^PasswordAuthentication' /etc/ssh/sshd_config", "CIS 6.3", "A.8.5", "Art. 21(2)(j)", "T1110"))
    elif str(val).lower() == "no":
        out.append(Finding("LNX-SSH-02", "SSH Key-Only Authentication", "PASS", "medium", "access", "SSH PasswordAuthentication is disabled (key-based auth).", "No action required.", "CIS 6.3", "A.8.5", "Art. 21(2)(j)", "T1110"))
    else:
        out.append(Finding("LNX-SSH-02", "SSH Key-Only / FIDO2 Passkey Authentication", "SUGGESTION", "medium", "access", f"SSH PasswordAuthentication is '{val}' (prefer FIDO2/Passkey SSH keys 'ed25519-sk' + phishing-resistant MFA).", "After verifying SSH key/FIDO2 login (ssh-keygen -t ed25519-sk), set 'PasswordAuthentication no' in /etc/ssh/sshd_config", "CIS 6.3", "A.8.5", "Art. 21(2)(j)", "T1110"))

    # LNX-FW-01: Host Firewall
    val = checks.get("firewall_active")
    if val is None:
        out.append(Finding("LNX-FW-01", "Linux Host Firewall Active (ufw/nftables)", "SKIPPED", "high", "network", "Unable to query ufw/nftables status.", "sudo ufw status verbose", "CIS 4.4", "A.8.20", "Art. 21(2)(a)", "T1046"))
    elif val is True:
        out.append(Finding("LNX-FW-01", "Linux Host Firewall Active (ufw/nftables)", "PASS", "high", "network", "Host firewall is active.", "No action required.", "CIS 4.4", "A.8.20", "Art. 21(2)(a)", "T1046"))
    else:
        out.append(Finding("LNX-FW-01", "Linux Host Firewall Active (ufw/nftables)", "WARNING", "high", "network", "Host firewall appears inactive.", "sudo ufw default deny incoming && sudo ufw allow ssh && sudo ufw enable", "CIS 4.4", "A.8.20", "Art. 21(2)(a)", "T1046"))

    # LNX-PERM-01: /etc/shadow permissions
    val = checks.get("shadow_perms_safe")
    if val is None:
        out.append(Finding("LNX-PERM-01", "/etc/shadow File Permissions", "SKIPPED", "critical", "filesystem", "Unable to stat /etc/shadow.", "stat -c '%a %U:%G' /etc/shadow", "CIS 3.3", "A.8.3", "Art. 21(2)(i)", "T1003.008"))
    elif val is True:
        out.append(Finding("LNX-PERM-01", "/etc/shadow File Permissions", "PASS", "critical", "filesystem", "/etc/shadow permissions are restricted (no world access).", "No action required.", "CIS 3.3", "A.8.3", "Art. 21(2)(i)", "T1003.008"))
    else:
        out.append(Finding("LNX-PERM-01", "/etc/shadow File Permissions", "WARNING", "critical", "filesystem", "/etc/shadow has overly permissive file mode.", "sudo chmod 640 /etc/shadow && sudo chown root:shadow /etc/shadow", "CIS 3.3", "A.8.3", "Art. 21(2)(i)", "T1003.008"))

    # LNX-NET-01: Wildcard 0.0.0.0 listeners
    listeners = checks.get("wildcard_listeners")
    if listeners is None:
        out.append(Finding("LNX-NET-01", "Exposed Wildcard Network Listeners (0.0.0.0)", "SKIPPED", "medium", "network", "Unable to inspect listening sockets.", "ss -tulnp", "CIS 4.8", "A.8.20", "Art. 21(2)(a)", "T1046"))
    elif isinstance(listeners, list) and len(listeners) > 0:
        sample = ", ".join(str(x) for x in listeners[:5])
        out.append(Finding("LNX-NET-01", "Exposed Wildcard Network Listeners (0.0.0.0)", "SUGGESTION", "medium", "network", f"Services listening on all interfaces: {sample}.", "Bind internal services to 127.0.0.1 or dedicated management VLAN interfaces.", "CIS 4.8", "A.8.20", "Art. 21(2)(a)", "T1046"))
    else:
        out.append(Finding("LNX-NET-01", "Exposed Wildcard Network Listeners (0.0.0.0)", "PASS", "medium", "network", "No unexpected wildcard listeners detected.", "No action required.", "CIS 4.8", "A.8.20", "Art. 21(2)(a)", "T1046"))

    # LNX-KRN-01: Kernel ASLR enabled (randomize_va_space == 2)
    val = checks.get("kernel_aslr_full")
    if val is None:
        out.append(Finding("LNX-KRN-01", "Linux Kernel Full ASLR (randomize_va_space=2)", "SKIPPED", "high", "kernel", "Unable to read /proc/sys/kernel/randomize_va_space.", "sysctl kernel.randomize_va_space", "CIS 4.1", "A.8.9", "Art. 21(2)(a)", "T1068"))
    elif val is True:
        out.append(Finding("LNX-KRN-01", "Linux Kernel Full ASLR (randomize_va_space=2)", "PASS", "high", "kernel", "Full ASLR is active (randomize_va_space=2).", "No action required.", "CIS 4.1", "A.8.9", "Art. 21(2)(a)", "T1068"))
    else:
        out.append(Finding("LNX-KRN-01", "Linux Kernel Full ASLR (randomize_va_space=2)", "WARNING", "high", "kernel", "Full ASLR is NOT enabled (weakens memory exploit mitigation).", "sudo sysctl -w kernel.randomize_va_space=2", "CIS 4.1", "A.8.9", "Art. 21(2)(a)", "T1068"))

    # LNX-KRN-02: Reverse Path Filtering (rp_filter)
    val = checks.get("kernel_rp_filter_enabled")
    if val is None:
        out.append(Finding("LNX-KRN-02", "IPv4 Reverse Path Filtering (rp_filter)", "SKIPPED", "medium", "network", "Unable to read /proc/sys/net/ipv4/conf/all/rp_filter.", "sysctl net.ipv4.conf.all.rp_filter", "CIS 4.1", "A.8.20", "Art. 21(2)(a)", "T1557"))
    elif val is True:
        out.append(Finding("LNX-KRN-02", "IPv4 Reverse Path Filtering (rp_filter)", "PASS", "medium", "network", "IPv4 reverse path filtering is enabled (anti-IP-spoofing).", "No action required.", "CIS 4.1", "A.8.20", "Art. 21(2)(a)", "T1557"))
    else:
        out.append(Finding("LNX-KRN-02", "IPv4 Reverse Path Filtering (rp_filter)", "SUGGESTION", "medium", "network", "IPv4 rp_filter is disabled.", "sudo sysctl -w net.ipv4.conf.all.rp_filter=1", "CIS 4.1", "A.8.20", "Art. 21(2)(a)", "T1557"))

    # LNX-UPD-01: Unattended security upgrades (apt unattended-upgrades / RHEL dnf-automatic)
    val = checks.get("unattended_upgrades_enabled")
    if val is None:
        out.append(Finding("LNX-UPD-01", "Automatic Security Updates (unattended-upgrades / dnf-automatic)", "SKIPPED", "medium", "patching", "Unable to inspect automatic security updates configuration.", "systemctl status unattended-upgrades || systemctl status dnf-automatic.timer", "CIS 7.3", "A.8.8", "Art. 21(2)(e)", "T1190"))
    elif val is True:
        out.append(Finding("LNX-UPD-01", "Automatic Security Updates (unattended-upgrades / dnf-automatic)", "PASS", "medium", "patching", "Automatic security updates are configured.", "No action required.", "CIS 7.3", "A.8.8", "Art. 21(2)(e)", "T1190"))
    else:
        out.append(Finding("LNX-UPD-01", "Automatic Security Updates (unattended-upgrades / dnf-automatic)", "SUGGESTION", "medium", "patching", "Automatic security updates do not appear enabled.", "Debian/Ubuntu: sudo apt-get install -y unattended-upgrades | RHEL/Rocky: sudo dnf install -y dnf-automatic && sudo systemctl enable --now dnf-automatic.timer", "CIS 7.3", "A.8.8", "Art. 21(2)(e)", "T1190"))

    # LNX-AUD-01: Linux auditd daemon active
    val = checks.get("auditd_active")
    if val is None:
        out.append(Finding("LNX-AUD-01", "Linux Audit Daemon (auditd) Active", "SKIPPED", "medium", "logging", "Unable to query auditd service state.", "systemctl is-active auditd", "CIS 8.5", "A.8.15", "Art. 21(2)(b)", "T1562.001"))
    elif val is True:
        out.append(Finding("LNX-AUD-01", "Linux Audit Daemon (auditd) Active", "PASS", "medium", "logging", "auditd service is active.", "No action required.", "CIS 8.5", "A.8.15", "Art. 21(2)(b)", "T1562.001"))
    else:
        out.append(Finding("LNX-AUD-01", "Linux Audit Daemon (auditd) Active", "SUGGESTION", "medium", "logging", "auditd service is not active (reduced kernel/syscall forensics).", "sudo apt-get install -y auditd && sudo systemctl enable --now auditd", "CIS 8.5", "A.8.15", "Art. 21(2)(b)", "T1562.001"))

    # LNX-MAC-01: Enterprise Linux SELinux Enforcing Mode (evaluated when SELinux is present on host/snapshot)
    if checks.get("selinux_enforcing") is not None:
        sel = checks.get("selinux_enforcing")
        if sel is True:
            out.append(Finding("LNX-MAC-01", "Enterprise Linux SELinux Enforcing Mode", "PASS", "high", "kernel", "SELinux Mandatory Access Control is in Enforcing mode.", "No action required.", "CIS 4.1", "A.8.9", "Art. 21(2)(a)", "T1068"))
        else:
            out.append(Finding("LNX-MAC-01", "Enterprise Linux SELinux Enforcing Mode", "WARNING", "high", "kernel", "SELinux is NOT in Enforcing mode (Permissive or Disabled).", "sudo setenforce 1 && set SELINUX=enforcing in /etc/selinux/config", "CIS 4.1", "A.8.9", "Art. 21(2)(a)", "T1068"))

    # LNX-KRN-03: TCP SYN Cookies (anti-SYN flood DoS — evaluated when present on Linux host/snapshot)
    if checks.get("kernel_tcp_syncookies") is not None:
        syn = checks.get("kernel_tcp_syncookies")
        if syn is True:
            out.append(Finding("LNX-KRN-03", "IPv4 TCP SYN Cookies (Anti-SYN Flood)", "PASS", "medium", "network", "net.ipv4.tcp_syncookies=1 is enabled.", "No action required.", "CIS 3.3.8", "A.8.20", "Art. 21(2)(a)", "T1498"))
        else:
            out.append(Finding("LNX-KRN-03", "IPv4 TCP SYN Cookies (Anti-SYN Flood)", "WARNING", "medium", "network", "net.ipv4.tcp_syncookies is disabled (elevated SYN flood exposure).", "sudo sysctl -w net.ipv4.tcp_syncookies=1", "CIS 3.3.8", "A.8.20", "Art. 21(2)(a)", "T1498"))

    # LNX-BRW-01: Managed Browser Password Manager Policy (anti-Infostealer)
    if checks.get("browser_password_manager_disabled") is not None:
        brw = checks.get("browser_password_manager_disabled")
        if brw is True:
            out.append(Finding("LNX-BRW-01", "Managed Browser Credential Policy (Anti-Infostealer)", "PASS", "medium", "browser", "Managed browser policy disables built-in browser password saving.", "No action required.", "CIS 5.2", "A.8.5", "Art. 21(2)(i)", "T1555.003"))
        else:
            out.append(Finding("LNX-BRW-01", "Managed Browser Credential Policy (Anti-Infostealer)", "SUGGESTION", "medium", "browser", "Managed browser policy allows saving passwords in local browser store (high-value Infostealer target).", "Set {\"PasswordManagerEnabled\": false} in /etc/opt/chrome/policies/managed/aegis.json and use a dedicated password manager.", "CIS 5.2", "A.8.5", "Art. 21(2)(i)", "T1555.003"))

    return out


def _evaluate_packages(packages: list[dict[str, str]]) -> list[Finding]:
    if not packages:
        return []
    flagged: list[str] = []
    for pkg in packages:
        name = str(pkg.get("name", "")).strip().lower()
        ver = str(pkg.get("version", "")).strip()
        if name in OFFLINE_MIN_VERSIONS:
            min_v, reason = OFFLINE_MIN_VERSIONS[name]
            if _parse_ver(ver) < min_v:
                flagged.append(f"{name}=={ver} ({reason})")
    if flagged:
        return [
            Finding(
                check_id="SW-EOL-01",
                title="Offline Vulnerable / Outdated Software Baseline",
                status="WARNING",
                severity="high",
                category="software",
                detail="Flagged packages: " + "; ".join(flagged),
                remediation_dry_run="Review and upgrade flagged packages in staging, then run pip-audit / OS patch manager.",
                cis="CIS 7.1",
                iso27001="A.8.8",
                nis2="Art. 21(2)(e)",
            )
        ]
    return [
        Finding(
            check_id="SW-EOL-01",
            title="Offline Vulnerable / Outdated Software Baseline",
            status="PASS",
            severity="high",
            category="software",
            detail=f"Checked {len(packages)} package(s) against offline baseline: 0 known risky floors triggered.",
            remediation_dry_run="No action required (still run full SCA / pip-audit periodically).",
            cis="CIS 7.1",
            iso27001="A.8.8",
            nis2="Art. 21(2)(e)",
        )
    ]


def _evaluate_macos(checks: dict[str, object]) -> list[Finding]:
    out: list[Finding] = []

    val = checks.get("filevault_enabled")
    if val is None:
        out.append(Finding("MAC-FV-01", "macOS FileVault Disk Encryption", "SKIPPED", "high", "data_protection", "Unable to query fdesetup status.", "fdesetup status", "CIS 3.6", "A.8.24", "Art. 21(2)(h)"))
    elif val is True:
        out.append(Finding("MAC-FV-01", "macOS FileVault Disk Encryption", "PASS", "high", "data_protection", "FileVault full-disk encryption is ON.", "No action required.", "CIS 3.6", "A.8.24", "Art. 21(2)(h)"))
    else:
        out.append(Finding("MAC-FV-01", "macOS FileVault Disk Encryption", "WARNING", "high", "data_protection", "FileVault disk encryption is OFF.", "sudo fdesetup enable", "CIS 3.6", "A.8.24", "Art. 21(2)(h)"))

    val = checks.get("firewall_enabled")
    if val is None:
        out.append(Finding("MAC-FW-01", "macOS Application Firewall", "SKIPPED", "high", "network", "Unable to query socketfilterfw status.", "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate", "CIS 4.5", "A.8.20", "Art. 21(2)(a)"))
    elif val is True:
        out.append(Finding("MAC-FW-01", "macOS Application Firewall", "PASS", "high", "network", "macOS Application Firewall is enabled.", "No action required.", "CIS 4.5", "A.8.20", "Art. 21(2)(a)"))
    else:
        out.append(Finding("MAC-FW-01", "macOS Application Firewall", "WARNING", "high", "network", "macOS Application Firewall is disabled.", "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on", "CIS 4.5", "A.8.20", "Art. 21(2)(a)"))

    val = checks.get("sip_enabled")
    if val is None:
        out.append(Finding("MAC-SIP-01", "System Integrity Protection (SIP)", "SKIPPED", "critical", "endpoint", "Unable to query csrutil status.", "csrutil status", "CIS 4.1", "A.8.9", "Art. 21(2)(a)"))
    elif val is True:
        out.append(Finding("MAC-SIP-01", "System Integrity Protection (SIP)", "PASS", "critical", "endpoint", "System Integrity Protection (SIP) is enabled.", "No action required.", "CIS 4.1", "A.8.9", "Art. 21(2)(a)"))
    else:
        out.append(Finding("MAC-SIP-01", "System Integrity Protection (SIP)", "WARNING", "critical", "endpoint", "System Integrity Protection (SIP) is DISABLED.", "Reboot into macOS Recovery and run: csrutil enable", "CIS 4.1", "A.8.9", "Art. 21(2)(a)"))

    val = checks.get("gatekeeper_enabled")
    if val is None:
        out.append(Finding("MAC-GK-01", "macOS Gatekeeper Enforcement", "SKIPPED", "high", "execution", "Unable to query spctl status.", "spctl --status", "CIS 2.5", "A.8.7", "Art. 21(2)(a)"))
    elif val is True:
        out.append(Finding("MAC-GK-01", "macOS Gatekeeper Enforcement", "PASS", "high", "execution", "Gatekeeper assessments are enabled.", "No action required.", "CIS 2.5", "A.8.7", "Art. 21(2)(a)"))
    else:
        out.append(Finding("MAC-GK-01", "macOS Gatekeeper Enforcement", "WARNING", "high", "execution", "Gatekeeper is disabled (unsigned apps can execute freely).", "sudo spctl --master-enable", "CIS 2.5", "A.8.7", "Art. 21(2)(a)"))

    val = checks.get("remote_login_enabled")
    if val is None:
        out.append(Finding("MAC-SSH-01", "macOS Remote Login (SSH) Exposure", "SKIPPED", "medium", "access", "Unable to query Remote Login (SSH) state without elevated privileges.", "sudo systemsetup -getremotelogin", "CIS 4.8", "A.8.9", "Art. 21(2)(i)", "T1021.004"))
    elif val is False:
        out.append(Finding("MAC-SSH-01", "macOS Remote Login (SSH) Exposure", "PASS", "medium", "access", "Remote Login (SSH) is off.", "No action required.", "CIS 4.8", "A.8.9", "Art. 21(2)(i)", "T1021.004"))
    else:
        out.append(Finding("MAC-SSH-01", "macOS Remote Login (SSH) Exposure", "SUGGESTION", "medium", "access", "Remote Login (SSH) is enabled on this workstation.", "Disable if unused (System Settings -> Sharing -> Remote Login OFF), or harden with Passkeys/FIDO2 SSH keys (ssh-keygen -t ed25519-sk) and PasswordAuthentication no.", "CIS 4.8", "A.8.9", "Art. 21(2)(i)", "T1021.004"))

    val = checks.get("auto_updates_enabled")
    if val is None:
        out.append(Finding("MAC-UPD-01", "macOS Automatic Security Updates", "SKIPPED", "medium", "patching", "Unable to query softwareupdate --schedule.", "softwareupdate --schedule", "CIS 7.3", "A.8.8", "Art. 21(2)(e)", "T1190"))
    elif val is True:
        out.append(Finding("MAC-UPD-01", "macOS Automatic Security Updates", "PASS", "medium", "patching", "Automatic software update checks are enabled.", "No action required.", "CIS 7.3", "A.8.8", "Art. 21(2)(e)", "T1190"))
    else:
        out.append(Finding("MAC-UPD-01", "macOS Automatic Security Updates", "SUGGESTION", "medium", "patching", "Automatic software updates are turned off.", "sudo softwareupdate --schedule on", "CIS 7.3", "A.8.8", "Art. 21(2)(e)", "T1190"))

    val = checks.get("screen_lock_enabled")
    if val is None:
        out.append(Finding("MAC-LOCK-01", "macOS Screen Lock Password Required", "SKIPPED", "medium", "access", "Unable to read screensaver askForPassword preference.", "defaults read com.apple.screensaver askForPassword", "CIS 4.3", "A.7.7", "Art. 21(2)(i)", "T1078"))
    elif val is True:
        out.append(Finding("MAC-LOCK-01", "macOS Screen Lock Password Required", "PASS", "medium", "access", "Password is required after sleep or screen saver.", "No action required.", "CIS 4.3", "A.7.7", "Art. 21(2)(i)", "T1078"))
    else:
        out.append(Finding("MAC-LOCK-01", "macOS Screen Lock Password Required", "SUGGESTION", "medium", "access", "Screen lock password requirement is not enabled.", "defaults write com.apple.screensaver askForPassword -int 1", "CIS 4.3", "A.7.7", "Art. 21(2)(i)", "T1078"))

    # MAC-BRW-01: Managed Browser Password Manager Policy (anti-Infostealer)
    if checks.get("browser_password_manager_disabled") is not None:
        brw = checks.get("browser_password_manager_disabled")
        if brw is True:
            out.append(Finding("MAC-BRW-01", "Managed Browser Credential Policy (Anti-Infostealer)", "PASS", "medium", "browser", "Managed browser policy disables built-in browser password saving.", "No action required.", "CIS 5.2", "A.8.5", "Art. 21(2)(i)", "T1555.003"))
        else:
            out.append(Finding("MAC-BRW-01", "Managed Browser Credential Policy (Anti-Infostealer)", "SUGGESTION", "medium", "browser", "Browser password saving is enabled in policy (high-value Infostealer target).", "defaults write com.google.Chrome PasswordManagerEnabled -bool false", "CIS 5.2", "A.8.5", "Art. 21(2)(i)", "T1555.003"))

    return out


def evaluate_snapshot(snapshot: HostSnapshot) -> AuditReport:
    """Evaluate a HostSnapshot against deterministic Secure-by-Default rules."""
    os_fam = snapshot.os_family.strip().lower()
    if os_fam == "windows":
        findings = _evaluate_windows(snapshot.checks)
    elif os_fam == "linux":
        findings = _evaluate_linux(snapshot.checks)
    elif os_fam == "macos":
        findings = _evaluate_macos(snapshot.checks)
    else:
        raise ValueError(f"Unsupported os_family: {snapshot.os_family!r}. Expected 'windows', 'linux', or 'macos'.")

    findings.extend(_evaluate_packages(snapshot.packages))

    warnings_count = sum(1 for f in findings if f.status == "WARNING")
    suggestions_count = sum(1 for f in findings if f.status == "SUGGESTION")
    passed_count = sum(1 for f in findings if f.status == "PASS")
    skipped_count = sum(1 for f in findings if f.status == "SKIPPED")

    return AuditReport(
        run_id=f"aegis-{uuid.uuid4().hex[:10]}",
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        os_family=os_fam,
        hostname_label=snapshot.hostname_label,
        hardening_index=compute_hardening_index(findings),
        warnings_count=warnings_count,
        suggestions_count=suggestions_count,
        passed_count=passed_count,
        skipped_count=skipped_count,
        findings=findings,
    )
