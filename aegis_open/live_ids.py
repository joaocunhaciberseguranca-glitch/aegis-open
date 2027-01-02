"""Zero-Suricata Cross-OS Live Host IDS Collector (aegis-open ndr --live).

Read-only collection of active network connections and recent authentication failures using
OS-native utilities and /proc — ZERO raw-packet drivers, ZERO external dependencies, ZERO network
calls (AST-verified). Feeds NormalizedEvents straight into the behavioral NDR engine.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from .ndr_models import NormalizedEvent

_IPV4_PORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})[:.](\d+)$")
_SSH_FAIL_RE = re.compile(
    r"(?:Failed password|Invalid user|authentication failure).*?(?:from|rhost=)\s*([0-9a-fA-F:.]+)",
    re.IGNORECASE,
)


def _safe_run_lines(argv: list[str], timeout: int = 5) -> list[str]:
    if not argv or not shutil.which(argv[0]):
        return []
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
        return (proc.stdout or "").splitlines()
    except (OSError, subprocess.SubprocessError):
        return []


def _parse_ip_port(token: str) -> tuple[str, int | None]:
    tok = token.strip()
    if tok in {"*", "*:*", "0.0.0.0:0", "[::]:0"}:
        return "", None
    if tok.startswith("[") and "]:" in tok:
        ip_part, port_part = tok[1:].rsplit("]:", 1)
        try:
            ipaddress.ip_address(ip_part)
            return ip_part, int(port_part)
        except ValueError:
            return "", None
    m = _IPV4_PORT_RE.match(tok)
    if m:
        try:
            ipaddress.ip_address(m.group(1))
            return m.group(1), int(m.group(2))
        except ValueError:
            return "", None
    return "", None


def parse_netstat_lines(lines: list[str], now_utc: str, epoch_ts: float) -> list[NormalizedEvent]:
    """Parse cross-OS netstat / ss output into NormalizedEvent flow records (pure & unit-testable)."""
    events: list[NormalizedEvent] = []
    for raw in lines:
        s = raw.strip()
        if not s:
            continue
        toks = s.split()
        if len(toks) < 4:
            continue
        proto_low = toks[0].lower()
        if not (proto_low.startswith(("tcp", "udp")) or proto_low in {"estab", "syn-sent", "syn-recv"}):
            continue

        # Identify local & remote addr:port tokens cleanly across Windows/Linux/macOS netstat & ss
        addr_pairs: list[tuple[str, int]] = []
        for t in toks[1:6]:
            ip_s, port_i = _parse_ip_port(t)
            if ip_s and port_i is not None and port_i > 0:
                addr_pairs.append((ip_s, port_i))
        if len(addr_pairs) < 2:
            continue
        local_ip, _local_port = addr_pairs[0]
        remote_ip, remote_port = addr_pairs[1]
        if remote_ip in {"0.0.0.0", "::", "127.0.0.1", "::1"}:  # nosec B104
            continue

        events.append(
            NormalizedEvent(
                source="suricata",  # Reuse flow semantics seamlessly in behavioral NDR engine
                event_type="flow",
                timestamp_utc=now_utc,
                epoch_ts=epoch_ts,
                src_ip=local_ip,
                dst_ip=remote_ip,
                dst_port=remote_port,
                proto="UDP" if "udp" in proto_low else "TCP",
                rule_name="live-host-socket",
            )
        )
    return events


def parse_auth_failure_lines(lines: list[str], now_utc: str, epoch_ts: float) -> list[NormalizedEvent]:
    """Parse Linux auth.log / journalctl SSH failure lines into NormalizedEvent auth_fail records."""
    events: list[NormalizedEvent] = []
    for idx, raw in enumerate(lines):
        m = _SSH_FAIL_RE.search(raw)
        if not m:
            continue
        src = m.group(1).strip()
        try:
            ipaddress.ip_address(src)
        except ValueError:
            continue
        events.append(
            NormalizedEvent(
                source="wazuh",
                event_type="auth_fail",
                timestamp_utc=now_utc,
                epoch_ts=epoch_ts + (idx * 0.01),
                src_ip=src,
                dst_ip="127.0.0.1",
                dst_port=22,
                proto="TCP",
                severity="medium",
                rule_name="SSH Authentication Failed (live host log)",
            )
        )
    return events


def collect_live_host_events(*, max_auth_lines: int = 400) -> tuple[list[NormalizedEvent], dict[str, int]]:
    """Collect read-only active sockets & recent failed auth events on Windows, Linux, or macOS."""
    now = datetime.now(timezone.utc)
    now_utc = now.isoformat()
    epoch_ts = now.timestamp()
    events: list[NormalizedEvent] = []
    sources: dict[str, int] = {}

    if sys.platform.startswith("win"):
        sock_lines = _safe_run_lines(["netstat", "-ano", "-p", "TCP"])
        sock_evs = parse_netstat_lines(sock_lines, now_utc, epoch_ts)
        events.extend(sock_evs)
        if sock_evs:
            sources["live-sockets"] = len(sock_evs)
        # Optional Security Log 4625 (gracefully empty if unprivileged)
        ev_lines = _safe_run_lines(
            [
                "wevtutil",
                "qe",
                "Security",
                "/q:*[System[(EventID=4625)]]",
                "/c:40",
                "/rd:true",
                "/f:text",
            ],
            timeout=5,
        )
        win_auth_evs: list[NormalizedEvent] = []
        for idx, line in enumerate(ev_lines):
            if "source network address:" in line.lower():
                cand = line.split(":", 1)[1].strip()
                try:
                    ipaddress.ip_address(cand)
                    if cand not in {"127.0.0.1", "::1", "-"}:
                        win_auth_evs.append(
                            NormalizedEvent(
                                source="wazuh",
                                event_type="auth_fail",
                                timestamp_utc=now_utc,
                                epoch_ts=epoch_ts + (idx * 0.01),
                                src_ip=cand,
                                dst_ip="127.0.0.1",
                                dst_port=3389,
                                proto="TCP",
                                severity="medium",
                                rule_name="Windows Logon Failure (Event 4625)",
                            )
                        )
                except ValueError:
                    pass
        if win_auth_evs:
            events.extend(win_auth_evs)
            sources["live-auth"] = len(win_auth_evs)
    elif sys.platform == "darwin":
        sock_lines = _safe_run_lines(["netstat", "-an", "-p", "tcp"])
        sock_evs = parse_netstat_lines(sock_lines, now_utc, epoch_ts)
        events.extend(sock_evs)
        if sock_evs:
            sources["live-sockets"] = len(sock_evs)
    else:
        # Linux: ss first, fallback to netstat
        sock_lines = _safe_run_lines(["ss", "-ntu", "state", "established"])
        if not sock_lines:
            sock_lines = _safe_run_lines(["netstat", "-ntu"])
        sock_evs = parse_netstat_lines(sock_lines, now_utc, epoch_ts)
        events.extend(sock_evs)
        if sock_evs:
            sources["live-sockets"] = len(sock_evs)
        # Recent auth failures from /var/log/auth.log or /var/log/secure (read-only if accessible)
        auth_lines: list[str] = []
        for lp in (Path("/var/log/auth.log"), Path("/var/log/secure")):
            if lp.is_file():
                try:
                    auth_lines = lp.read_text(encoding="utf-8", errors="ignore").splitlines()[-max_auth_lines:]
                    break
                except OSError:
                    continue
        if auth_lines:
            auth_evs = parse_auth_failure_lines(auth_lines, now_utc, epoch_ts)
            if auth_evs:
                events.extend(auth_evs)
                sources["live-auth"] = len(auth_evs)

    return events, sources
