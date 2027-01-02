"""Offline local desktop notifications & structured SIEM NDJSON alert logger.

100% Python 3.9+ stdlib, zero network egress, injection-safe subprocess arguments.
- End users (Windows / macOS / Linux Desktop): native OS notifications on CRITICAL alerts.
- Enterprises / SOC: append-only JSONL (--alert-log) ready for Wazuh / Splunk / Elastic / Fluent Bit.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from .storage import _restrict_permissions

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _clean_text(text: str, max_len: int = 220) -> str:
    cleaned = _CONTROL_CHARS_RE.sub(" ", str(text or "")).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


DEFAULT_ALERT_LOG_MAX_BYTES = 5 * 1024 * 1024  # 5 MB active + 5 MB backup = 10 MB hard ceiling


def append_alert_jsonl(
    alert_log_path: Path,
    payload: dict[str, Any],
    *,
    max_bytes: int = DEFAULT_ALERT_LOG_MAX_BYTES,
) -> None:
    """Append a structured alert JSON line with automatic size-capped log rotation (<= 10 MB total)."""
    out = alert_log_path.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        if out.is_file() and out.stat().st_size >= max_bytes:
            backup = out.with_name(out.name + ".1")
            out.replace(backup)
            _restrict_permissions(backup)
    except OSError:
        pass
    line = json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n"
    with open(out, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(line)
    _restrict_permissions(out)


def send_local_desktop_notification(
    title: str,
    message: str,
    *,
    severity: str = "critical",
    timeout: int = 5,
) -> bool:
    """Send an offline, native OS desktop notification without any network calls.

    Returns True if the local OS notification command succeeded, False on headless hosts or failure.
    All user-facing text is passed via argv or environment variables (never interpolated into code).
    """
    clean_title = _clean_text(title, max_len=80) or "aegis-open Security Alert"
    clean_msg = _clean_text(message, max_len=240) or "Critical security event detected."

    try:
        if sys.platform == "darwin":
            if not shutil.which("osascript"):
                return False
            sound = "Basso" if severity.lower() == "critical" else "Pop"
            script_lines = [
                "on run argv",
                f'display notification (item 2 of argv) with title (item 1 of argv) sound name "{sound}"',
                "end run",
            ]
            cmd = ["osascript"]
            for ln in script_lines:
                cmd.extend(["-e", ln])
            cmd.extend(["--", clean_title, clean_msg])
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)  # nosec B603
            return proc.returncode == 0

        if sys.platform.startswith("win"):
            ps_exe = shutil.which("powershell") or shutil.which("pwsh")
            if not ps_exe:
                return False
            env = dict(os.environ)
            env["AEGIS_NOTIFY_TITLE"] = clean_title
            env["AEGIS_NOTIFY_MSG"] = clean_msg
            env["AEGIS_NOTIFY_ICON"] = "Error" if severity.lower() == "critical" else "Warning"
            ps_script = (
                "Add-Type -AssemblyName System.Windows.Forms; "
                "$n = New-Object System.Windows.Forms.NotifyIcon; "
                "$n.Icon = [System.Drawing.SystemIcons]::Shield; "
                "$n.BalloonTipIcon = $env:AEGIS_NOTIFY_ICON; "
                "$n.BalloonTipTitle = $env:AEGIS_NOTIFY_TITLE; "
                "$n.BalloonTipText = $env:AEGIS_NOTIFY_MSG; "
                "$n.Visible = $true; "
                "$n.ShowBalloonTip(8000); "
                "Start-Sleep -Milliseconds 600; "
                "$n.Dispose()"
            )
            proc = subprocess.run(  # nosec B603
                [ps_exe, "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return proc.returncode == 0

        # Linux / BSD Desktop (notify-send)
        ns_exe = shutil.which("notify-send")
        if not ns_exe:
            return False
        urgency = "critical" if severity.lower() == "critical" else "normal"
        proc = subprocess.run(  # nosec B603
            [ns_exe, "-u", urgency, "--", clean_title, clean_msg],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
