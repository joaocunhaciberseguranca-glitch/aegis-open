"""Zero-Config Dynamic Auto-Allowlist & User Allowlist Manager (aegis-open allowlist).

Protects regular citizens and production servers from accidental self-lockout or false positives
with ZERO manual configuration required:
- Automatically discovers local default gateway(s), OS-configured DNS resolvers, active SSH client IP,
  and protects loopback/link-local/multicast/well-known public DNS resolvers.
- Filters everyday Office/browser temp files (~$*, .tmp, .crdownload, .part, .DS_Store, Thumbs.db)
  in FIM baselines so normal user edits never trigger false ransomware alarms.
- Persists user-defined trusted IPs, domains, and paths in ~/.aegis_open/allowlist.json.

100% Python 3.9+ stdlib, zero external dependencies, zero network calls (AST-verified).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from .storage import _restrict_permissions, default_db_path

# Well-known public DNS resolvers that should NEVER be blocked by automated/guarded IPS
PUBLIC_SAFE_DNS_IPS = frozenset(
    {
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
    }
)

# Everyday OS / Office / Browser temporary files ignored by FIM to prevent end-user false positives
TEMP_IGNORE_PREFIXES = ("~$", ".~lock.", ".goutputstream-")
TEMP_IGNORE_SUFFIXES = (
    ".tmp",
    ".temp",
    ".swp",
    ".swx",
    ".crdownload",
    ".part",
    ".download",
    ".partial",
    ".bak~",
)
TEMP_IGNORE_EXACT = frozenset({".ds_store", "thumbs.db", "desktop.ini"})

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
)


def default_allowlist_path() -> Path:
    return default_db_path().parent / "allowlist.json"


def _valid_ip(candidate: str) -> str | None:
    try:
        ip = ipaddress.ip_address(candidate.strip())
        if ip.is_unspecified:
            return None
        return str(ip)
    except ValueError:
        return None


def _safe_cmd_out(argv: list[str], timeout: int = 4) -> str:
    if not argv or not shutil.which(argv[0]):
        return ""
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )  # nosec B603
        return (proc.stdout or "").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def discover_local_safe_ips() -> dict[str, str]:
    """Read-only discovery of local gateway, DNS resolvers, and active SSH client IP.

    Returns a dict mapping canonical IP string -> human-readable protection reason.
    Never makes any network calls or raises on unprivileged/sandboxed hosts.
    """
    safe: dict[str, str] = {ip: "Public DNS resolver (safe default)" for ip in PUBLIC_SAFE_DNS_IPS}

    # 1. Active SSH remote client IP (prevents admin self-lockout!)
    ssh_conn = os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_CLIENT") or ""
    if ssh_conn:
        first_tok = ssh_conn.strip().split()[0]
        vip = _valid_ip(first_tok)
        if vip:
            safe[vip] = "Active SSH management client (anti-lockout)"

    # 2. OS-configured DNS resolvers & default gateway (read-only)
    if sys.platform.startswith("linux"):
        resolv = Path("/etc/resolv.conf")
        if resolv.is_file():
            try:
                for line in resolv.read_text(encoding="utf-8", errors="ignore").splitlines():
                    s = line.strip()
                    if s.startswith("nameserver"):
                        parts = s.split()
                        if len(parts) >= 2:
                            vip = _valid_ip(parts[1])
                            if vip:
                                safe[vip] = "Local OS DNS resolver (/etc/resolv.conf)"
            except OSError:
                pass
        route_out = _safe_cmd_out(["ip", "route", "show", "default"])
        for m in re.finditer(r"\bvia\s+([0-9a-fA-F:.]+)", route_out):
            vip = _valid_ip(m.group(1))
            if vip:
                safe[vip] = "Local default gateway (ip route)"
    elif sys.platform == "darwin":
        gw_out = _safe_cmd_out(["route", "-n", "get", "default"])
        for line in gw_out.splitlines():
            if "gateway:" in line.lower():
                vip = _valid_ip(line.split(":", 1)[1].strip())
                if vip:
                    safe[vip] = "Local default gateway (macOS route)"
        dns_out = _safe_cmd_out(["scutil", "--dns"])
        for m in re.finditer(r"nameserver\[\d+\]\s*:\s*([0-9a-fA-F:.]+)", dns_out):
            vip = _valid_ip(m.group(1))
            if vip:
                safe[vip] = "Local OS DNS resolver (macOS scutil)"
    elif sys.platform.startswith("win"):
        route_out = _safe_cmd_out(["route", "PRINT", "0.0.0.0"])  # nosec B104
        for line in route_out.splitlines():
            toks = line.split()
            if len(toks) >= 3 and toks[0] == "0.0.0.0" and toks[1] == "0.0.0.0":  # nosec B104
                vip = _valid_ip(toks[2])
                if vip:
                    safe[vip] = "Local default gateway (Windows route)"
        ipcfg = _safe_cmd_out(["ipconfig", "/all"])
        in_dns = False
        for line in ipcfg.splitlines():
            low_ln = line.lower()
            if "dns servers" in low_ln or "servidores dns" in low_ln or "serveurs dns" in low_ln or "dns-server" in low_ln:
                in_dns = True
                for m in _IPV4_RE.findall(line):
                    vip = _valid_ip(m)
                    if vip:
                        safe[vip] = "Local OS DNS resolver (Windows ipconfig)"
            elif in_dns:
                if ":" in line and not line.strip().startswith(":"):
                    in_dns = False
                else:
                    for m in _IPV4_RE.findall(line):
                        vip = _valid_ip(m)
                        if vip:
                            safe[vip] = "Local OS DNS resolver (Windows ipconfig)"

    return safe


def is_ip_protected(
    ip_str: str,
    *,
    auto_safe_ips: dict[str, str] | None = None,
    user_ips: set[str] | None = None,
    allow_lan: bool = False,
) -> tuple[bool, str]:
    """Return (True, reason) if an IP must NEVER be blocked by Guarded IPS."""
    vip = _valid_ip(ip_str)
    if not vip:
        return True, "Invalid or unspecified IP address"
    ip_obj = ipaddress.ip_address(vip)

    if ip_obj.is_loopback:
        return True, "Loopback address (127.0.0.0/8 or ::1)"
    if ip_obj.is_link_local:
        return True, "Link-local address"
    if ip_obj.is_multicast or vip == "255.255.255.255":
        return True, "Multicast or broadcast address"

    if user_ips and vip in user_ips:
        return True, "User-configured allowlist"
    if user_ips:
        for entry in user_ips:
            if "/" in entry:
                try:
                    if ip_obj in ipaddress.ip_network(entry, strict=False):
                        return True, f"User-configured allowlist CIDR ({entry})"
                except ValueError:
                    pass

    if auto_safe_ips and vip in auto_safe_ips:
        return True, auto_safe_ips[vip]

    if not allow_lan and any(ip_obj in net for net in _PRIVATE_NETS):
        return True, "RFC1918 private LAN address (protected unless --allow-lan-containment)"

    return False, ""


def is_temp_or_excluded_path(path: Path, user_excluded_paths: list[str] | None = None) -> bool:
    """Return True for benign Office/browser temp files or user-allowlisted directories/files."""
    name_low = path.name.lower()
    if name_low in TEMP_IGNORE_EXACT:
        return True
    if any(name_low.startswith(px) for px in TEMP_IGNORE_PREFIXES):
        return True
    if any(name_low.endswith(sx) for sx in TEMP_IGNORE_SUFFIXES):
        return True
    if user_excluded_paths:
        resolved_str = str(path.resolve()).replace("\\", "/").lower()
        for ex in user_excluded_paths:
            ex_norm = str(Path(ex).expanduser().resolve()).replace("\\", "/").lower().rstrip("/")
            if resolved_str == ex_norm or resolved_str.startswith(ex_norm + "/"):
                return True
    return False


class UserAllowlistStore:
    """Simple JSON allowlist (~/.aegis_open/allowlist.json) for trusted IPs, domains, and paths."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = (path or default_allowlist_path()).resolve()

    def load(self) -> dict[str, list[str]]:
        base: dict[str, list[str]] = {"ips": [], "domains": [], "paths": []}
        if not self.path.is_file():
            return base
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return base
        if not isinstance(raw, dict):
            return base
        for k in ("ips", "domains", "paths"):
            vals = raw.get(k)
            if isinstance(vals, list):
                base[k] = sorted({str(v).strip() for v in vals if str(v).strip()})
        return base

    def save(self, data: dict[str, list[str]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _restrict_permissions(self.path.parent)
        clean = {
            k: sorted({str(v).strip() for v in data.get(k, []) if str(v).strip()})
            for k in ("ips", "domains", "paths")
        }
        with open(self.path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(clean, indent=2, ensure_ascii=False) + "\n")
        _restrict_permissions(self.path)

    def add(self, *, ip: str | None = None, domain: str | None = None, path_str: str | None = None) -> dict[str, list[str]]:
        data = self.load()
        if ip:
            entry = ip.strip()
            if "/" in entry:
                ipaddress.ip_network(entry, strict=False)
            else:
                ipaddress.ip_address(entry)
            if entry not in data["ips"]:
                data["ips"].append(entry)
        if domain:
            d = domain.strip().lower().strip(".")
            if d and d not in data["domains"]:
                data["domains"].append(d)
        if path_str:
            p = str(Path(path_str).expanduser().resolve())
            if p not in data["paths"]:
                data["paths"].append(p)
        self.save(data)
        return self.load()

    def remove(self, *, ip: str | None = None, domain: str | None = None, path_str: str | None = None) -> dict[str, list[str]]:
        data = self.load()
        if ip:
            data["ips"] = [x for x in data["ips"] if x != ip.strip()]
        if domain:
            d = domain.strip().lower().strip(".")
            data["domains"] = [x for x in data["domains"] if x != d]
        if path_str:
            p = str(Path(path_str).expanduser().resolve())
            data["paths"] = [x for x in data["paths"] if x != p and x != path_str.strip()]
        self.save(data)
        return self.load()


def render_allowlist_terminal(user_data: dict[str, list[str]], auto_safe: dict[str, str], path: Path) -> str:
    sep = "=" * 72
    lines = [
        sep,
        "  aegis-open — Zero-Config Auto-Allowlist & User Exclusions",
        sep,
        f"  User Allowlist File : {path}",
        f"  Auto-Protected IPs  : {len(auto_safe)} (gateway, OS DNS, SSH client, public DNS)",
        f"  User Trusted IPs    : {', '.join(user_data.get('ips') or []) or 'none'}",
        f"  User Trusted Domains: {', '.join(user_data.get('domains') or []) or 'none'}",
        f"  User Excluded Paths : {', '.join(user_data.get('paths') or []) or 'none'}",
        sep,
        "[AUTO-PROTECTED INFRASTRUCTURE (NEVER BLOCKED BY GUARDED IPS)]",
    ]
    for ip, reason in sorted(auto_safe.items())[:12]:
        lines.append(f"  + {ip:22s} — {reason}")
    return "\n".join(lines) + "\n"
