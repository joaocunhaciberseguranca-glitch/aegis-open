"""Live DFIR Triage & ISO/IEC 27037 Forensic Bundle Exporter (Windows, Linux & macOS).

100% Python 3.9+ stdlib, zero network, strictly read-only on inspected targets.
Detects hidden/evasion artifacts left by RaaS, Infostealers, and IABs:
- DFIR-MAGIC-01  : Executable masquerading (PE MZ / ELF / Mach-O hidden behind doc/image extension, T1036)
- DFIR-ADS-01    : Windows NTFS Alternate Data Streams (non-Zone.Identifier hidden streams, T1564.004)
- DFIR-TIME-01   : Future timestomping anomalies (T1070.006)
- DFIR-ANTIFOR-01: Anti-forensics & pre-ransomware indicators (Event Log clearing 1102/104, vssadmin/shadow
                   copy deletion T1490, shell history -> /dev/null T1070.003)
- DFIR-UID0-01   : Unauthorized extra UID 0 superuser accounts in /etc/passwd (IAB backdoor, T1136)

Also builds sealed ISO/IEC 27037 forensic bundles (.zip + manifest.sha256 + chain_of_custody.json +
autopsy_hashset.txt) ready for Autopsy, Volatility 3 case folders, or NIS2 24h/72h incident reporting.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import platform
import re
import struct
import sys
import time
import uuid
import zipfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .memory_hunt import run_cmd_status

NON_EXEC_EXTENSIONS = frozenset(
    {
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".rtf",
        ".odt",
        ".txt",
        ".csv",
        ".log",
        ".json",
        ".xml",
        ".yaml",
        ".yml",
        ".ini",
        ".conf",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".bmp",
        ".webp",
        ".svg",
        ".mp3",
        ".mp4",
        ".wav",
    }
)

BENIGN_NTFS_STREAMS = frozenset(
    {
        ":$data",
        "zone.identifier",
        "smartscreen",
        "encryptable",
        "oecustomproperty",
        "favicon",
        "dropbox.attributes",
    }
)

PRE_RANSOM_CMD_RE = re.compile(
    r"(?i)(vssadmin(\.exe)?\s+delete\s+shadows|"
    r"wmic(\.exe)?\s+shadowcopy\s+delete|"
    r"wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)|"
    r"bcdedit(\.exe)?\s+/set\s+.*recoveryenabled\s+no|"
    r"wevtutil(\.exe)?\s+cl\s+(security|system|application|microsoft-windows-sysmon))"
)

LOLBIN_CMD_RE = re.compile(
    r"(?i)(powershell(\.exe)?\s+.*-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|"
    r"certutil(\.exe)?\s+.*-urlcache|"
    r"mshta(\.exe)?\s+https?://|"
    r"rundll32(\.exe)?\s+.*https?://|"
    r"bitsadmin(\.exe)?\s+/transfer|"
    r"(curl|wget)\s+[^\n|]{4,160}\|\s*(ba)?sh\b|"
    r"osascript\s+-e\s+.*(curl|do\s+shell\s+script.*http))"
)

SHA256_HEX_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
MACH_O_MAGICS = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
MACH_O_FAT_BE_MAGICS = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
MACH_O_FAT_LE_MAGICS = (b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca")


def _detect_os_family(system_name: str | None = None) -> str:
    """Normalize platform.system() without matching 'win' inside 'darwin'."""
    name = (system_name if system_name is not None else platform.system()).lower()
    if name.startswith("win"):
        return "windows"
    if name == "darwin" or "mac" in name:
        return "macos"
    return "linux"


@dataclass(frozen=True)
class DFIRFinding:
    rule_id: str
    title: str
    severity: str  # critical | high | medium
    mitre: str
    detail: str
    evidence: list[str]
    guidance: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DFIRTriageReport:
    run_id: str
    timestamp_utc: str
    os_family: str
    hostname_label: str
    scanned_paths: list[str]
    scanned_files: int
    findings: list[DFIRFinding]
    skipped_checks: list[str]
    suspicious_hashes: list[str]
    max_severity: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65_536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def detect_executable_magic(header: bytes) -> str | None:
    """Return executable type if header matches a genuine PE, ELF, or Mach-O binary."""
    if len(header) < 4:
        return None
    if header[:4] == b"\x7fELF":
        return "ELF (Linux executable)"
    if header[:4] in MACH_O_MAGICS:
        return "Mach-O (macOS executable)"
    # macOS Universal ("Fat") Mach-O binaries share 0xCAFEBABE with Java .class files;
    # nfat_arch is a small architecture count (1..20), whereas Java class major_version >= 45.
    if len(header) >= 8:
        if header[:4] in MACH_O_FAT_BE_MAGICS:
            nfat_arch = struct.unpack_from(">I", header, 4)[0]
            if 1 <= nfat_arch <= 20:
                return "Mach-O Universal/Fat (macOS executable)"
        elif header[:4] in MACH_O_FAT_LE_MAGICS:
            nfat_arch = struct.unpack_from("<I", header, 4)[0]
            if 1 <= nfat_arch <= 20:
                return "Mach-O Universal/Fat (macOS executable)"
    # Validate genuine PE header via e_lfanew -> 'PE\x00\x00' to avoid false positives on text starting with 'MZ'
    if header[:2] == b"MZ" and len(header) >= 64:
        pe_offset = struct.unpack_from("<I", header, 60)[0]
        if 64 <= pe_offset <= len(header) - 4 and header[pe_offset : pe_offset + 4] == b"PE\x00\x00":
            return "PE/MZ (Windows executable)"
    return None


def _default_triage_paths() -> list[Path]:
    home = Path.home()
    candidates = [home / "Downloads", home / "Desktop"]
    return [p for p in candidates if p.is_dir()]


def _check_windows_ads(targets: list[Path], max_items: int = 200) -> tuple[list[str], list[str]]:
    """Inspect Windows NTFS Alternate Data Streams (read-only) excluding benign Zone.Identifier."""
    if not sys.platform.startswith("win"):
        return [], []
    ads_hits: list[str] = []
    skipped: list[str] = []
    for root in targets[:4]:
        if not root.exists():
            continue
        safe_path = str(root.resolve()).replace("'", "''")
        ps = (
            f"Get-ChildItem -LiteralPath '{safe_path}' -File -ErrorAction SilentlyContinue "
            f"| Select-Object -First {int(max_items)} "
            "| ForEach-Object { Get-Item -LiteralPath $_.FullName -Stream * -ErrorAction SilentlyContinue } "
            "| Select-Object FileName, Stream, Length | ConvertTo-Json -Compress"
        )
        rc, out, err = run_cmd_status(["powershell", "-NoProfile", "-Command", ps], timeout=12)
        if rc != 0:
            skipped.append(f"DFIR-ADS-01: NTFS ADS scan failed on {root.name} ({err[:80] or 'access denied'}).")
            continue
        if not out:
            continue
        try:
            rows = json.loads(out)
        except json.JSONDecodeError:
            continue
        if isinstance(rows, dict):
            rows = [rows]
        for row in rows:
            if not isinstance(row, dict):
                continue
            stream_name = str(row.get("Stream") or "").strip()
            if not stream_name or stream_name.lower() in BENIGN_NTFS_STREAMS:
                continue
            fname = str(row.get("FileName") or "")
            length = int(row.get("Length") or 0)
            ads_hits.append(f"{fname}:{stream_name} ({length} bytes)")
    return ads_hits[:20], skipped


def _check_ssh_and_iab_hygiene(os_family: str) -> tuple[list[DFIRFinding], list[str]]:
    """Detect Initial Access Broker (IAB) persistence: suspicious SSH authorized_keys, weak key perms & extra admins."""
    findings: list[DFIRFinding] = []
    skipped: list[str] = []

    ssh_dir = Path.home() / ".ssh"
    if ssh_dir.is_dir():
        ssh_issues: list[str] = []
        auth_keys = ssh_dir / "authorized_keys"
        if auth_keys.is_file():
            try:
                if os.name == "posix" and (auth_keys.stat().st_mode & 0o022) != 0:
                    ssh_issues.append(f"{auth_keys} is group/world writable (mode={oct(auth_keys.stat().st_mode & 0o777)})")
                for idx, ln in enumerate(auth_keys.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
                    s = ln.strip()
                    if not s or s.startswith("#"):
                        continue
                    if re.search(r'(?i)command\s*=\s*"[^"]*(curl|wget|bash|sh\s+-c|python|nc\s)', s):
                        ssh_issues.append(f"{auth_keys}:{idx} contains suspicious forced command= option")
            except OSError:
                skipped.append("DFIR-SSH-01: Unable to read ~/.ssh/authorized_keys.")

        if os.name == "posix":
            for p in sorted(ssh_dir.glob("id_*")):
                if p.suffix == ".pub" or not p.is_file() or p.is_symlink():
                    continue
                try:
                    mode = p.stat().st_mode & 0o777
                    if (mode & 0o077) != 0:
                        ssh_issues.append(f"Private key {p.name} has overly permissive mode {oct(mode)} (expected 0o600)")
                except OSError:
                    continue

        if ssh_issues:
            findings.append(
                DFIRFinding(
                    rule_id="DFIR-SSH-01",
                    title="SSH Key Persistence / Private Key Permission Risk (IAB Vector)",
                    severity="high",
                    mitre="T1098.004",
                    detail=f"{len(ssh_issues)} SSH key hygiene/persistence anomaly(ies) found under ~/.ssh.",
                    evidence=ssh_issues[:10],
                    guidance="Audit ~/.ssh/authorized_keys for unauthorized IAB keys, chmod 600 private keys, and prefer FIDO2/Passkey SSH keys (ed25519-sk).",
                )
            )

    if os_family in {"linux", "macos"}:
        grp = Path("/etc/group")
        if grp.is_file():
            try:
                priv_members: list[str] = []
                for ln in grp.read_text(encoding="utf-8", errors="ignore").splitlines():
                    parts = ln.split(":")
                    if len(parts) >= 4 and parts[0] in {"sudo", "wheel"} and parts[3].strip():
                        members = [m.strip() for m in parts[3].split(",") if m.strip() and m.strip() != "root"]
                        if len(members) > 3:
                            priv_members.append(f"{parts[0]}: {','.join(members[:8])} ({len(members)} users)")
                if priv_members:
                    findings.append(
                        DFIRFinding(
                            rule_id="DFIR-IAB-ADMIN-01",
                            title="Excessive Privileged Sudo/Wheel Group Members (IAB Review)",
                            severity="medium",
                            mitre="T1136",
                            detail="More than 3 non-root users belong to privileged sudo/wheel groups.",
                            evidence=priv_members,
                            guidance="Verify every privileged account against HR/IT inventory and remove stale or unauthorized accounts.",
                        )
                    )
            except OSError:
                pass
    return findings, skipped


def _check_host_antiforensics(os_family: str) -> tuple[list[DFIRFinding], list[str]]:
    """Read-only host checks for log clearing, pre-ransomware shadow copy commands, LOLBins, SSH/IAB & UID 0."""
    findings: list[DFIRFinding] = []
    skipped: list[str] = []

    iab_findings, iab_skipped = _check_ssh_and_iab_hygiene(os_family)
    findings.extend(iab_findings)
    skipped.extend(iab_skipped)

    if os_family in {"linux", "macos"}:
        # 1. Shell history symlinked to /dev/null (T1070.003) & LOLBin command history inspection (T1218)
        null_hist: list[str] = []
        lolbin_hits: list[str] = []
        home = Path.home()
        for hname in (".bash_history", ".zsh_history"):
            hp = home / hname
            try:
                if hp.is_symlink() and os.readlink(hp) == "/dev/null":
                    null_hist.append(f"{hp} -> /dev/null")
                    continue
                if hp.is_file():
                    for line in hp.read_text(encoding="utf-8", errors="ignore").splitlines()[-400:]:
                        if "aegis_open" in line.lower() or "aegis-open" in line.lower():
                            continue
                        if LOLBIN_CMD_RE.search(line):
                            lolbin_hits.append(f"{hname}: {line.strip()[:120]}")
            except OSError:
                continue
        if null_hist:
            findings.append(
                DFIRFinding(
                    rule_id="DFIR-ANTIFOR-01",
                    title="Shell History Redirected to /dev/null (Anti-Forensics)",
                    severity="high",
                    mitre="T1070.003",
                    detail="User shell history file is symlinked to /dev/null to suppress command forensics.",
                    evidence=null_hist,
                    guidance="Inspect shell rc files, recent logins (last/auth.log), and process telemetry.",
                )
            )
        if lolbin_hits:
            findings.append(
                DFIRFinding(
                    rule_id="DFIR-LOLBIN-01",
                    title="Suspicious Living-off-the-Land (LOLBin) Command in Shell History",
                    severity="high",
                    mitre="T1218",
                    detail=f"{len(lolbin_hits)} remote pipe-to-shell or obfuscated LOLBin command(s) detected in shell history.",
                    evidence=lolbin_hits[:10],
                    guidance="Confirm whether these commands were authorized admin tasks; otherwise investigate post-exploitation activity.",
                )
            )

        # 2. Extra UID 0 superuser accounts in /etc/passwd (IAB backdoor, T1136)
        passwd = Path("/etc/passwd")
        if passwd.is_file():
            try:
                extra_uid0: list[str] = []
                for line in passwd.read_text(encoding="utf-8", errors="ignore").splitlines():
                    parts = line.split(":")
                    if len(parts) >= 3 and parts[2] == "0" and parts[0] not in {"root", "toor"}:
                        extra_uid0.append(f"{parts[0]} (UID 0)")
                if extra_uid0:
                    findings.append(
                        DFIRFinding(
                            rule_id="DFIR-UID0-01",
                            title="Unauthorized Extra UID 0 Superuser Account in /etc/passwd",
                            severity="critical",
                            mitre="T1136",
                            detail=f"{len(extra_uid0)} non-root account(s) share UID 0 superuser privileges.",
                            evidence=extra_uid0,
                            guidance="Lock unauthorized UID 0 accounts immediately and investigate Initial Access Broker compromise.",
                        )
                    )
            except OSError:
                skipped.append("DFIR-UID0-01: Unable to read /etc/passwd.")

    elif os_family == "windows":
        # 1. Check PowerShell ConsoleHost_history.txt for pre-ransomware shadow copy / log clearing commands
        ps_hist = (
            Path(os.environ.get("APPDATA", ""))
            / "Microsoft"
            / "Windows"
            / "PowerShell"
            / "PSReadLine"
            / "ConsoleHost_history.txt"
        )
        pre_ransom_hits: list[str] = []
        win_lolbin_hits: list[str] = []
        if ps_hist.is_file():
            try:
                for line in ps_hist.read_text(encoding="utf-8", errors="ignore").splitlines()[-500:]:
                    low = line.lower()
                    if "aegis_open" in low or "aegis-open" in low:
                        continue
                    if PRE_RANSOM_CMD_RE.search(line):
                        pre_ransom_hits.append(f"PSReadLine: {line.strip()[:120]}")
                    elif LOLBIN_CMD_RE.search(line):
                        win_lolbin_hits.append(f"PSReadLine: {line.strip()[:120]}")
            except OSError:
                skipped.append("DFIR-ANTIFOR-01: Unable to read PSReadLine ConsoleHost_history.txt.")

        if win_lolbin_hits:
            findings.append(
                DFIRFinding(
                    rule_id="DFIR-LOLBIN-01",
                    title="Suspicious Living-off-the-Land (LOLBin) Command in PowerShell History",
                    severity="high",
                    mitre="T1218",
                    detail=f"{len(win_lolbin_hits)} obfuscated/LOLBin command(s) (encoded PowerShell, certutil, mshta, bitsadmin) found in PowerShell history.",
                    evidence=win_lolbin_hits[:10],
                    guidance="Inspect full PowerShell Event ID 4104 logs and confirm whether commands were authorized.",
                )
            )

        # 2. Check recent Security Event 1102 / System Event 104 (Event Log cleared in last 7 days)
        # Note: Get-WinEvent raises an exception when 0 matching events exist; only flag genuine access denial.
        ps_evt = (
            "$since = (Get-Date).AddDays(-7); "
            "$ev = @(); "
            "try { $ev += Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102; StartTime=$since} -MaxEvents 5 -ErrorAction Stop } "
            "catch { if ($_.Exception -is [System.UnauthorizedAccessException] -or $_.FullyQualifiedErrorId -match 'UnauthorizedAccess') { 'DENIED_SEC' } }; "
            "try { $ev += Get-WinEvent -FilterHashtable @{LogName='System'; Id=104; StartTime=$since} -MaxEvents 5 -ErrorAction Stop } "
            "catch { if ($_.Exception -is [System.UnauthorizedAccessException] -or $_.FullyQualifiedErrorId -match 'UnauthorizedAccess') { 'DENIED_SYS' } }; "
            "$ev | ForEach-Object { if ($_ -is [string]) { $_ } else { \"$($_.TimeCreated.ToString('o')) | $($_.LogName) ID=$($_.Id)\" } }"
        )
        rc, out, _ = run_cmd_status(["powershell", "-NoProfile", "-Command", ps_evt], timeout=10)
        cleared_events: list[str] = []
        if rc == 0 and out:
            for ln in out.splitlines():
                s = ln.strip()
                if s == "DENIED_SEC":
                    skipped.append("DFIR-ANTIFOR-01: Security Event Log (ID 1102) requires Administrator privileges.")
                elif s == "DENIED_SYS":
                    skipped.append("DFIR-ANTIFOR-01: System Event Log (ID 104) could not be queried.")
                elif "ID=1102" in s or "ID=104" in s:
                    cleared_events.append(s)

        if pre_ransom_hits:
            findings.append(
                DFIRFinding(
                    rule_id="DFIR-PRERANSOM-01",
                    title="Pre-Ransomware / Shadow Copy Deletion Command in Shell History",
                    severity="critical",
                    mitre="T1490",
                    detail=f"{len(pre_ransom_hits)} pre-ransomware/inhibit-recovery command(s) detected in PowerShell history.",
                    evidence=pre_ransom_hits[:10],
                    guidance="Isolate endpoint immediately, verify offline/immutable backups (3-2-1-1), and capture forensic memory/disk images.",
                )
            )
        if cleared_events:
            findings.append(
                DFIRFinding(
                    rule_id="DFIR-ANTIFOR-01",
                    title="Windows Event Log Cleared Recently (Event ID 1102 / 104)",
                    severity="critical",
                    mitre="T1070.001",
                    detail=f"{len(cleared_events)} audit/system log clearing event(s) observed in the last 7 days.",
                    evidence=cleared_events[:10],
                    guidance="Investigate unauthorized log wiping immediately and cross-check central SIEM/Wazuh logs.",
                )
            )

    return findings, skipped


def run_dfir_triage(
    scan_paths: list[Path] | None = None,
    *,
    check_host_antiforensics: bool = True,
    max_files: int = 2000,
) -> DFIRTriageReport:
    """Run read-only live DFIR triage for masquerading binaries, NTFS ADS, timestomping, and anti-forensics."""
    os_family = _detect_os_family()
    hostname_label = platform.node() or "unknown-host"
    targets = scan_paths if scan_paths is not None else _default_triage_paths()

    findings: list[DFIRFinding] = []
    skipped: list[str] = []
    suspicious_hashes: set[str] = set()
    magic_hits: list[str] = []
    future_time_hits: list[str] = []
    scanned_files = 0
    future_cutoff = time.time() + 86_400.0  # >24h in future

    for root in targets:
        if not root.exists():
            skipped.append(f"Path not found: {root}")
            continue
        file_iter = [root] if root.is_file() else sorted(root.rglob("*"))
        for item in file_iter:
            if scanned_files >= max_files:
                break
            try:
                if not item.is_file() or item.is_symlink():
                    continue
                scanned_files += 1
                st = item.stat()
                if st.st_mtime > future_cutoff:
                    dt_str = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
                    future_time_hits.append(f"{item} (mtime={dt_str})")

                if item.suffix.lower() in NON_EXEC_EXTENSIONS and st.st_size >= 64:
                    with open(item, "rb") as fh:
                        header = fh.read(1024)
                    exec_kind = detect_executable_magic(header)
                    if exec_kind:
                        digest = _sha256_file(item)
                        suspicious_hashes.add(digest)
                        magic_hits.append(f"{item} -> {exec_kind} [sha256={digest[:16]}...]")
            except OSError:
                continue

    if magic_hits:
        findings.append(
            DFIRFinding(
                rule_id="DFIR-MAGIC-01",
                title="Executable Binary Masquerading Behind Document/Image Extension",
                severity="critical",
                mitre="T1036",
                detail=f"{len(magic_hits)} file(s) carry real executable magic bytes behind a non-executable extension.",
                evidence=magic_hits[:15],
                guidance="Do NOT execute. Preserve SHA-256 hash in forensic-bundle, quarantine file, and check Autopsy/VirusTotal.",
            )
        )

    if future_time_hits:
        findings.append(
            DFIRFinding(
                rule_id="DFIR-TIME-01",
                title="Anomalous Future File Timestamp Detected (Possible Timestomping)",
                severity="medium",
                mitre="T1070.006",
                detail=f"{len(future_time_hits)} file(s) have modification timestamps more than 24 hours in the future.",
                evidence=future_time_hits[:15],
                guidance="Compare NTFS $STANDARD_INFORMATION vs $FILE_NAME timestamps (MFT / Autopsy) to confirm timestomping.",
            )
        )

    if os_family == "windows" and targets:
        ads_hits, ads_skipped = _check_windows_ads(targets)
        skipped.extend(ads_skipped)
        if ads_hits:
            findings.append(
                DFIRFinding(
                    rule_id="DFIR-ADS-01",
                    title="Hidden Windows NTFS Alternate Data Stream (ADS) Detected",
                    severity="high",
                    mitre="T1564.004",
                    detail=f"{len(ads_hits)} non-standard NTFS Alternate Data Stream(s) found.",
                    evidence=ads_hits[:15],
                    guidance="Inspect stream contents with 'Get-Content -Stream <name>' in an isolated forensic session before removal.",
                )
            )

    if check_host_antiforensics:
        af_findings, af_skipped = _check_host_antiforensics(os_family)
        findings.extend(af_findings)
        skipped.extend(af_skipped)

    sev_rank = {"none": 0, "medium": 1, "high": 2, "critical": 3}
    max_sev = "none"
    for f in findings:
        if sev_rank[f.severity] > sev_rank[max_sev]:
            max_sev = f.severity

    return DFIRTriageReport(
        run_id=f"dfir-{uuid.uuid4().hex[:10]}",
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        os_family=os_family,
        hostname_label=hostname_label,
        scanned_paths=[str(p.resolve()) for p in targets if p.exists()],
        scanned_files=scanned_files,
        findings=findings,
        skipped_checks=skipped,
        suspicious_hashes=sorted(suspicious_hashes),
        max_severity=max_sev,
    )


def create_forensic_bundle(
    out_zip: Path,
    artifact_paths: list[Path],
    *,
    case_id: str,
    notes: str = "",
) -> dict[str, Any]:
    """Create a sealed ISO/IEC 27037 forensic bundle (.zip + manifest.sha256 + chain_of_custody.json + autopsy_hashset.txt)."""
    clean_case = re.sub(r"[^A-Za-z0-9._-]", "_", (case_id or "INC-LOCAL").strip())[:64] or "INC-LOCAL"
    valid_files = [p.resolve() for p in artifact_paths if p.is_file()]
    if not valid_files:
        raise ValueError("At least one existing artifact file is required to build a forensic bundle.")

    try:
        raw_op = getpass.getuser()
    except (OSError, KeyError, ImportError):
        raw_op = "unknown"
    operator_tag = "op_" + hashlib.sha256(raw_op.encode("utf-8", errors="replace")).hexdigest()[:12]

    created_utc = datetime.now(timezone.utc).isoformat()
    bundle_id = f"bundle-{uuid.uuid4().hex[:10]}"
    manifest_lines: list[str] = []
    evidence_entries: list[dict[str, Any]] = []
    autopsy_hashes: set[str] = set()
    used_names: set[str] = set()

    out_path = out_zip.resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(out_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for src in valid_files:
            arc_base = src.name
            idx = 1
            while arc_base in used_names:
                arc_base = f"{src.stem}_{idx}{src.suffix}"
                idx += 1
            used_names.add(arc_base)
            arc_name = f"artifacts/{arc_base}"

            digest = _sha256_file(src)
            size_bytes = src.stat().st_size
            zf.write(src, arcname=arc_name)
            manifest_lines.append(f"{digest}  {arc_name}")
            evidence_entries.append(
                {
                    "archive_path": arc_name,
                    "original_name": src.name,
                    "size_bytes": size_bytes,
                    "sha256": digest,
                }
            )
            autopsy_hashes.add(digest)

            # Extract any embedded SHA-256 hashes from JSON/text reports for Autopsy Hash Set interoperability
            if src.suffix.lower() in {".json", ".txt", ".md", ".sarif"} and size_bytes <= 5 * 1024 * 1024:
                try:
                    content = src.read_text(encoding="utf-8", errors="ignore")
                    for h in SHA256_HEX_RE.findall(content):
                        autopsy_hashes.add(h.lower())
                except OSError:
                    continue

        coc = {
            "standard_alignment": "ISO/IEC 27037 (Digital Evidence Identification, Collection & Preservation)",
            "bundle_id": bundle_id,
            "case_id": clean_case,
            "created_utc": created_utc,
            "tool": f"aegis-open {__version__}",
            "os_family": _detect_os_family(),
            "hostname_sha256_prefix": hashlib.sha256(
                (platform.node() or "unknown").encode("utf-8", errors="replace")
            ).hexdigest()[:12],
            "operator_tag": operator_tag,
            "notes": notes,
            "artifact_count": len(evidence_entries),
            "artifacts": evidence_entries,
        }
        coc_json = json.dumps(coc, indent=2, sort_keys=True) + "\n"
        manifest_text = "\n".join(manifest_lines) + "\n"
        autopsy_text = (
            f"# aegis-open {__version__} Autopsy / DFIR SHA-256 Hash Set (case={clean_case}, utc={created_utc})\n"
            + "\n".join(sorted(autopsy_hashes))
            + "\n"
        )
        zf.writestr("chain_of_custody.json", coc_json)
        zf.writestr("manifest.sha256", manifest_text)
        zf.writestr("autopsy_hashset.txt", autopsy_text)

    bundle_sha256 = _sha256_file(out_path)
    return {
        "bundle_id": bundle_id,
        "case_id": clean_case,
        "bundle_path": str(out_path),
        "bundle_sha256": bundle_sha256,
        "artifact_count": len(evidence_entries),
        "autopsy_hash_count": len(autopsy_hashes),
        "created_utc": created_utc,
    }


def render_triage_terminal(report: DFIRTriageReport) -> str:
    sep = "=" * 72
    lines = [
        sep,
        f"  aegis-open v{__version__} — Live DFIR Triage & Anti-RaaS Inspector (Read-Only)",
        sep,
        f"  Run ID        : {report.run_id}",
        f"  Host / OS     : {report.hostname_label} ({report.os_family})",
        f"  Scanned Files : {report.scanned_files} | Findings: {len(report.findings)} | Blind Spots: {len(report.skipped_checks)} | Max: {report.max_severity.upper()}",
        sep,
        "",
    ]
    if not report.findings:
        lines.append("  [OK] No executable masquerading, NTFS ADS, timestomping, or anti-forensics indicators detected.")
    else:
        for f in report.findings:
            lines.append(f"  ! [{f.rule_id}] ({f.severity.upper()} | MITRE {f.mitre}) {f.title}")
            lines.append(f"      Detail   : {f.detail}")
            for ev in f.evidence[:5]:
                lines.append(f"      Evidence : {ev}")
            lines.append(f"      Guidance : {f.guidance}")
            lines.append("")
    if report.skipped_checks:
        lines.append(f"[BLIND SPOTS / UNPRIVILEGED] ({len(report.skipped_checks)})")
        for s in report.skipped_checks:
            lines.append(f"  ? {s}")
        lines.append("")
    lines.append("DFIR NOTE: Preserve findings with 'aegis-open forensic-bundle' (ISO/IEC 27037 + Autopsy Hash Set).")
    return "\n".join(lines)


def render_triage_markdown(report: DFIRTriageReport) -> str:
    lines = [
        "# aegis-open — Live DFIR Triage Report",
        "",
        f"- **Run ID:** `{report.run_id}`",
        f"- **Timestamp (UTC):** `{report.timestamp_utc}`",
        f"- **Host / OS:** `{report.hostname_label}` (`{report.os_family}`)",
        f"- **Scanned Files:** `{report.scanned_files}` | **Findings:** `{len(report.findings)}` | **Max Severity:** `{report.max_severity.upper()}`",
        "",
    ]
    if not report.findings:
        lines.append("No DFIR evasion or anti-forensics indicators detected in scanned scope.")
    else:
        lines.append("## Findings")
        for f in report.findings:
            lines.append(f"- **[{f.rule_id}] ({f.severity.upper()} | {f.mitre})** {f.title}: {f.detail}")
            for ev in f.evidence[:5]:
                lines.append(f"  - Evidence: `{ev}`")
            lines.append(f"  - Guidance: {f.guidance}")
    return "\n".join(lines) + "\n"
