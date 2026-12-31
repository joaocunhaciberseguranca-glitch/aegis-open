"""Read-only live volatile memory & running-process anomaly collectors (Windows, Linux, macOS).

100% Python stdlib, zero network, strictly read-only.
Inspects user-space process virtual memory regions (Win32 VirtualQueryEx / Linux /proc/*/maps),
fileless memfd/deleted binaries, critical process masquerading, and suspicious live command lines.
Explicitly tracks access-denied (SYSTEM/PPL/root) processes so blind spots are never hidden.
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import subprocess  # nosec B404
import sys
from pathlib import Path
from typing import Any

SUSPICIOUS_PROC_CMD_RE = re.compile(
    r"(?i)(curl\s+.*\|\s*(sh|bash)|wget\s+.*\|\s*(sh|bash)|"
    r"powershell(\.exe)?\s+.*(-enc\b|-encodedcommand\b|downloadstring|frombase64string|\biex\b)|"
    r"\bmshta(\.exe)?\b|\bcertutil(\.exe)?\b.*-urlcache|\brundll32(\.exe)?\b.*http)"
)

OFFICE_PARENTS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
    "acrord32.exe",
    "acrobat.exe",
}

SUSPICIOUS_SHELL_CHILDREN = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
}

CRITICAL_SYSTEM_BINARIES = {
    "lsass.exe",
    "svchost.exe",
    "csrss.exe",
    "services.exe",
    "wininit.exe",
    "smss.exe",
    "winlogon.exe",
    "lsm.exe",
}

# Known legitimate JIT / V8 / CLR / JVM / Python runtimes that routinely allocate private RWX pages
KNOWN_JIT_PROCESSES = {
    "chrome.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "node.exe",
    "node",
    "bun.exe",
    "bun",
    "deno.exe",
    "deno",
    "python.exe",
    "pythonw.exe",
    "python",
    "python3",
    "java.exe",
    "javaw.exe",
    "java",
    "dotnet.exe",
    "dotnet",
    "powershell.exe",
    "pwsh.exe",
    "pwsh",
    "code.exe",
    "electron.exe",
    "antigravity.exe",
    "teams.exe",
    "ms-teams.exe",
    "discord.exe",
    "slack.exe",
    "spotify.exe",
    "steamwebhelper.exe",
    "devenv.exe",
    "chromium",
    "chrome",
    "firefox",
    "firefox-esr",
    "beam.smp",
    "ruby",
    "php",
    "mono",
    "wmiprvse.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "widgets.exe",
    "widgetservice.exe",
    "whatsapp.exe",
    "copilot.exe",
    "m365copilot.exe",
}


def run_cmd_status(cmd: list[str], timeout: int = 12) -> tuple[int, str, str]:
    """Run a local read-only command and return (returncode, stdout, stderr) without swallowing errors."""
    try:
        proc = subprocess.run(  # nosec B603
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, "", str(exc)


# High-value Windows processes frequently abused as Process Injection targets (T1055)
INJECTION_TARGET_PROCESSES = {
    "notepad.exe",
    "svchost.exe",
    "explorer.exe",
    "dllhost.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "werfault.exe",
    "spoolsv.exe",
    "msiexec.exe",
    "cmd.exe",
    "taskhostw.exe",
    "conhost.exe",
    "lsass.exe",
    "services.exe",
    "winlogon.exe",
}

SUSPICIOUS_RWX_PATH_MARKERS = (
    "\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\appdata\\local\\temp\\",
    "\\programdata\\",
)

BENIGN_JIT_PATH_MARKERS = (
    "\\windows\\system32\\driverstore\\filerepository\\",
    "\\program files\\windowsapps\\",
    "\\cef\\",
    "\\electron\\",
    "\\webview2\\",
)

JIT_SIBLING_RUNTIME_FILES = (
    "libcef.dll",
    "coreclr.dll",
    "clr.dll",
    "v8.dll",
    "node.dll",
    "jvm.dll",
    "ffmpeg.dll",
)


def _is_likely_benign_rwx_process(proc_name: str, img_path: str, total_rwx_bytes: int) -> bool:
    """Distinguish legitimate JIT/CEF/DriverStore/tiny-thunk allocators from high-signal RWX injection."""
    name_l = proc_name.lower()
    norm_path = img_path.lower().replace("/", "\\")

    # Never suppress classic injection targets or binaries executing from attacker staging paths
    if name_l in INJECTION_TARGET_PROCESSES:
        return False
    if any(marker in norm_path for marker in SUSPICIOUS_RWX_PATH_MARKERS):
        return False

    # Exclude signed WHQL DriverStore services, UWP WindowsApps, and CEF/Electron/WebView2 embeds
    if any(marker in norm_path for marker in BENIGN_JIT_PATH_MARKERS):
        return True

    # Check if executable ships with sibling CEF/CLR/V8/JVM runtime DLLs or .NET runtimeconfig
    if img_path:
        try:
            parent = Path(img_path).parent
            if any((parent / dll).exists() for dll in JIT_SIBLING_RUNTIME_FILES):
                return True
            if any(parent.glob("*.runtimeconfig.json")) or any(parent.glob("*.deps.json")):
                return True
        except OSError:
            return False

    # Tiny (< 64 KB) RWX thunks inside standard Program Files binaries are typically benign C++/Delphi trampolines
    return ("\\program files\\" in norm_path or "\\program files (x86)\\" in norm_path) and total_rwx_bytes < 65_536


def _scan_windows_rwx_virtual_memory(max_pids: int = 400, max_regions_per_pid: int = 4096) -> dict[str, Any]:
    """Use Win32 VirtualQueryEx (read-only metadata) to detect private RWX memory in non-JIT processes."""
    result: dict[str, Any] = {
        "rwx_anomalies": [],
        "scanned_pids": 0,
        "denied_pids": 0,
        "jit_skipped_pids": 0,
    }
    if not sys.platform.startswith("win"):
        return result

    import ctypes.wintypes as wt

    process_query_info = 0x0400
    mem_commit = 0x1000
    mem_private = 0x20000
    page_rwx = {0x40, 0x80}  # PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY

    class MemoryBasicInfo(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p),
            ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", wt.DWORD),
            ("RegionSize", ctypes.c_size_t),
            ("State", wt.DWORD),
            ("Protect", wt.DWORD),
            ("Type", wt.DWORD),
        ]

    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
    except OSError:
        return result

    k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k32.OpenProcess.restype = wt.HANDLE
    k32.CloseHandle.argtypes = [wt.HANDLE]
    k32.CloseHandle.restype = wt.BOOL
    k32.VirtualQueryEx.argtypes = [
        wt.HANDLE,
        ctypes.c_void_p,
        ctypes.POINTER(MemoryBasicInfo),
        ctypes.c_size_t,
    ]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.QueryFullProcessImageNameW.argtypes = [
        wt.HANDLE,
        wt.DWORD,
        wt.LPWSTR,
        ctypes.POINTER(wt.DWORD),
    ]
    k32.QueryFullProcessImageNameW.restype = wt.BOOL

    pid_arr = (wt.DWORD * 2048)()
    bytes_needed = wt.DWORD()
    if not psapi.EnumProcesses(ctypes.byref(pid_arr), ctypes.sizeof(pid_arr), ctypes.byref(bytes_needed)):
        return result

    own_pid = os.getpid()
    pids = [int(pid_arr[i]) for i in range(bytes_needed.value // ctypes.sizeof(wt.DWORD)) if int(pid_arr[i]) > 4]

    for pid in pids[:max_pids]:
        if pid == own_pid:
            continue
        handle = k32.OpenProcess(process_query_info, False, pid)
        if not handle:
            result["denied_pids"] += 1
            continue
        try:
            buf = ctypes.create_unicode_buffer(512)
            size = wt.DWORD(len(buf))
            img_path = ""
            if k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                img_path = buf.value
            proc_name = Path(img_path).name.lower() if img_path else f"pid-{pid}"
            if proc_name in KNOWN_JIT_PROCESSES:
                result["jit_skipped_pids"] += 1
                continue

            result["scanned_pids"] += 1
            addr = 0
            mbi = MemoryBasicInfo()
            mbi_size = ctypes.sizeof(mbi)
            rwx_regions = 0
            total_rwx_bytes = 0

            for _ in range(max_regions_per_pid):
                ret = k32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), mbi_size)
                if ret == 0:
                    break
                if mbi.State == mem_commit and mbi.Type == mem_private and mbi.Protect in page_rwx:
                    rwx_regions += 1
                    total_rwx_bytes += int(mbi.RegionSize)
                step = int(mbi.RegionSize)
                if step <= 0:
                    break
                next_addr = addr + step
                if next_addr <= addr:
                    break
                addr = next_addr

            if rwx_regions > 0:
                if _is_likely_benign_rwx_process(proc_name, img_path, total_rwx_bytes):
                    result["jit_skipped_pids"] += 1
                    continue
                kb = max(1, total_rwx_bytes // 1024)
                label = f"{proc_name} (PID {pid}): {rwx_regions} private RWX region(s), {kb} KB"
                if img_path:
                    label = f"{label} [{img_path}]"
                result["rwx_anomalies"].append(label[:180])
        finally:
            k32.CloseHandle(handle)

    return result


def collect_windows_memory_data() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    """Collect live Windows volatile memory and running-process security indicators."""
    data: dict[str, Any] = {
        "rwx_memory_processes": [],
        "masquerading_processes": [],
        "unbacked_disk_processes": [],
        "suspicious_live_commands": [],
    }
    skipped: list[str] = []
    telemetry: dict[str, Any] = {
        "memory_scanned_pids": 0,
        "memory_denied_pids": 0,
        "memory_jit_skipped_pids": 0,
    }

    rwx_info = _scan_windows_rwx_virtual_memory()
    data["rwx_memory_processes"] = rwx_info["rwx_anomalies"]
    telemetry["memory_scanned_pids"] = rwx_info["scanned_pids"]
    telemetry["memory_denied_pids"] = rwx_info["denied_pids"]
    telemetry["memory_jit_skipped_pids"] = rwx_info["jit_skipped_pids"]

    if rwx_info["denied_pids"] > 0:
        skipped.append(
            f"MEM-WIN-RWX: {rwx_info['denied_pids']} protected/SYSTEM/PPL process(es) could not be opened "
            f"(scanned {rwx_info['scanned_pids']} accessible process(es), {rwx_info['jit_skipped_pids']} JIT runtime(s) excluded)."
        )

    rc, out, err = run_cmd_status(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            (
                "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine "
                "| ConvertTo-Json -Compress"
            ),
        ],
        timeout=15,
    )
    if rc != 0 or not out:
        first_err = err.splitlines()[0][:90] if err else "no output"
        skipped.append(f"MEM-WIN-PROC: Unable to query live Win32_Process table ({first_err}).")
        return data, skipped, telemetry

    try:
        raw = json.loads(out)
    except json.JSONDecodeError:
        skipped.append("MEM-WIN-PROC: Failed to parse Win32_Process JSON output.")
        return data, skipped, telemetry

    procs = raw if isinstance(raw, list) else [raw]
    pid_to_name = {
        int(p["ProcessId"]): str(p.get("Name") or "").lower()
        for p in procs
        if isinstance(p, dict) and p.get("ProcessId") is not None
    }
    own_pid = os.getpid()

    for p in procs:
        if not isinstance(p, dict):
            continue
        pid = int(p.get("ProcessId") or 0)
        if pid == own_pid:
            continue
        ppid = int(p.get("ParentProcessId") or 0)
        name = str(p.get("Name") or "").strip()
        name_l = name.lower()
        exe_path = str(p.get("ExecutablePath") or "").strip()
        cmdline = str(p.get("CommandLine") or "").strip()

        # 1. Critical Windows system binary masquerading outside System32/SysWOW64
        if name_l in CRITICAL_SYSTEM_BINARIES and exe_path:
            norm = exe_path.lower().replace("/", "\\")
            if "\\windows\\system32\\" not in norm and "\\windows\\syswow64\\" not in norm:
                data["masquerading_processes"].append(f"{name} (PID {pid}) running from {exe_path}")

        # 2. Running process whose backing executable file no longer exists on disk
        if exe_path and not Path(exe_path).exists():
            data["unbacked_disk_processes"].append(f"{name} (PID {pid}) missing backing file {exe_path}")

        # 3. Suspicious live command line or Office/PDF -> shell parent-child chain
        parent_name = pid_to_name.get(ppid, "")
        if parent_name in OFFICE_PARENTS and name_l in SUSPICIOUS_SHELL_CHILDREN:
            data["suspicious_live_commands"].append(
                f"Office/PDF spawn: {parent_name} (PID {ppid}) -> {name} (PID {pid}): {cmdline[:100]}"
            )
        elif cmdline and "aegis_open" not in cmdline.lower() and SUSPICIOUS_PROC_CMD_RE.search(cmdline):
            data["suspicious_live_commands"].append(f"{name} (PID {pid}): {cmdline[:120]}")

    return data, skipped, telemetry


LINUX_BENIGN_DESKTOP_RWX_PROCS = frozenset(
    {
        "gnome-shell",
        "gnome-session-i",
        "gnome-session-b",
        "ptyxis",
        "gjs",
        "gjs-console",
        "mutter",
        "webkitwebproces",
        "xwayland",
        "xdg-desktop-por",
        "nautilus",
    }
)

LINUX_TRUSTED_BIN_PREFIXES = ("/usr/bin/", "/usr/libexec/", "/usr/lib/", "/snap/")


def _is_likely_benign_linux_rwx_process(comm: str, exe_target: str) -> bool:
    """Suppress known GNOME/GTK4/GLib/Mesa JIT closures ONLY when backed by trusted system paths."""
    if comm.lower() not in LINUX_BENIGN_DESKTOP_RWX_PROCS:
        return False
    if not exe_target or exe_target.startswith("/memfd:") or exe_target.endswith(" (deleted)"):
        return False
    return exe_target.startswith(LINUX_TRUSTED_BIN_PREFIXES)


def collect_linux_memory_data() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    """Collect live Linux /proc volatile memory, memfd fileless, RWX, and hidden PID indicators."""
    data: dict[str, Any] = {
        "memfd_or_deleted_processes": [],
        "rwx_memory_processes": [],
        "hidden_processes": [],
        "suspicious_live_commands": [],
    }
    skipped: list[str] = []
    telemetry: dict[str, Any] = {
        "memory_scanned_pids": 0,
        "memory_denied_pids": 0,
        "memory_jit_skipped_pids": 0,
    }

    proc_root = Path("/proc")
    if not proc_root.is_dir():
        skipped.append("MEM-LNX: /proc filesystem not available.")
        return data, skipped, telemetry

    own_pid = os.getpid()
    proc_pids_pass1: set[int] = set()

    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        proc_pids_pass1.add(pid)
        if pid == own_pid:
            continue

        comm = ""
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip().lower()
        except OSError:
            comm = f"pid-{pid}"

        # 1. Fileless memfd_create or deleted binary executing in RAM
        exe_target = ""
        try:
            exe_target = os.readlink(entry / "exe")
            if exe_target.startswith("/memfd:") or exe_target.endswith(" (deleted)"):
                data["memfd_or_deleted_processes"].append(f"{comm} (PID {pid}) -> {exe_target}")
        except PermissionError:
            telemetry["memory_denied_pids"] += 1
        except (FileNotFoundError, ProcessLookupError, OSError):
            # Linux kernel threads (kworker, ksoftirqd, etc.) have no user-space /proc/<pid>/exe (ENOENT)
            exe_target = ""

        # 2. Suspicious live cmdline
        try:
            raw_cmd = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
            if raw_cmd and "aegis_open" not in raw_cmd.lower() and SUSPICIOUS_PROC_CMD_RE.search(raw_cmd):
                data["suspicious_live_commands"].append(f"{comm} (PID {pid}): {raw_cmd[:120]}")
        except OSError:
            raw_cmd = ""

        # 3. Anonymous rwxp memory regions in /proc/<pid>/maps
        if comm in KNOWN_JIT_PROCESSES:
            telemetry["memory_jit_skipped_pids"] += 1
            continue
        try:
            maps_text = (entry / "maps").read_text(encoding="utf-8", errors="ignore")
            telemetry["memory_scanned_pids"] += 1
            anon_rwx = 0
            for line in maps_text.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[1] == "rwxp":
                    backing = parts[5] if len(parts) >= 6 else ""
                    if not backing or backing.startswith("[anon"):
                        anon_rwx += 1
            if anon_rwx > 0:
                if _is_likely_benign_linux_rwx_process(comm, exe_target):
                    telemetry["memory_jit_skipped_pids"] += 1
                else:
                    data["rwx_memory_processes"].append(f"{comm} (PID {pid}): {anon_rwx} anonymous rwxp region(s)")
        except PermissionError:
            telemetry["memory_denied_pids"] += 1
        except (FileNotFoundError, ProcessLookupError, OSError):
            continue

    if telemetry["memory_denied_pids"] > 0:
        skipped.append(
            f"MEM-LNX-RWX: {telemetry['memory_denied_pids']} root/protected /proc read(s) denied "
            f"(scanned {telemetry['memory_scanned_pids']} process(es); re-run with sudo for full coverage)."
        )

    # 4. Cross-view /proc vs ps (2-pass confirmation to avoid short-lived process races)
    rc, ps_out, _ = run_cmd_status(["ps", "-e", "-o", "pid="])
    if rc == 0 and ps_out:
        ps_pids = {int(tok) for tok in ps_out.split() if tok.isdigit()}
        candidates = proc_pids_pass1 - ps_pids
        confirmed_hidden = [pid for pid in sorted(candidates) if (proc_root / str(pid)).is_dir()]
        data["hidden_processes"] = [f"PID {pid} visible in /proc but absent from ps" for pid in confirmed_hidden[:10]]
    else:
        skipped.append("MEM-LNX-HIDDEN: Unable to execute 'ps' for cross-view comparison.")

    return data, skipped, telemetry


def collect_macos_memory_data() -> tuple[dict[str, Any], list[str], dict[str, Any]]:
    """Collect live macOS running-process command-line indicators."""
    data: dict[str, Any] = {"suspicious_live_commands": []}
    skipped: list[str] = [
        "MEM-MAC-RWX: macOS SIP/task_for_pid restricts user-space process memory inspection without root/entitlements."
    ]
    telemetry: dict[str, Any] = {"memory_scanned_pids": 0, "memory_denied_pids": 0, "memory_jit_skipped_pids": 0}

    rc, out, _ = run_cmd_status(["ps", "-axo", "pid=,comm=,args="])
    if rc == 0 and out:
        lines = out.splitlines()
        telemetry["memory_scanned_pids"] = len(lines)
        for line in lines:
            if "aegis_open" not in line.lower() and SUSPICIOUS_PROC_CMD_RE.search(line):
                data["suspicious_live_commands"].append(line.strip()[:140])
    else:
        skipped.append("MEM-MAC-CMD: Unable to query running processes via ps.")

    return data, skipped, telemetry
