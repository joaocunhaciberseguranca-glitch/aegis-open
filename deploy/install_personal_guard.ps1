# aegis-open v1.2.0 — One-Click Personal Anti-Ransomware Guard Installer (Windows 10/11)
# Read-only on user documents (plants 3 synthetic opt-in canaries in Documents, initializes FIM 2.0,
# and registers a silent background Task Scheduler job with native offline Windows notifications).
# Usage: powershell -ExecutionPolicy Bypass -File .\deploy\install_personal_guard.ps1

param(
    [string]$WatchDir = "$env:USERPROFILE\Documents",
    [string]$BaselineName = "personal-docs-guard",
    [int]$IntervalSeconds = 30
)

$ErrorActionPreference = "Stop"
$aegisExe = (Get-Command aegis-open -ErrorAction SilentlyContinue).Source
if (-not $aegisExe) {
    Write-Host "[INFO] Installing aegis-open from PyPI (zero external dependencies)..."
    python -m pip install --user --upgrade aegis-open
    $aegisExe = "python"
    $baseArgs = "-m aegis_open.cli"
} else {
    $baseArgs = ""
}

$logPath = "$env:USERPROFILE\.aegis_open\alerts.jsonl"
Write-Host "[1/2] Planting opt-in anti-ransomware canaries and creating SHA-256 + Magic-Byte FIM baseline on: $WatchDir"
if ($aegisExe -eq "python") {
    python -m aegis_open.cli fim init --name $BaselineName --paths "$WatchDir" --create-canaries
    $taskArgs = "-m aegis_open.cli fim watch --name $BaselineName --interval $IntervalSeconds --notify --alert-log `"$logPath`""
} else {
    & $aegisExe fim init --name $BaselineName --paths "$WatchDir" --create-canaries
    $taskArgs = "fim watch --name $BaselineName --interval $IntervalSeconds --notify --alert-log `"$logPath`""
}

Write-Host "[2/2] Registering background Windows Scheduled Task 'AegisOpenPersonalGuard' (runs silently at logon)..."
$action = New-ScheduledTaskAction -Execute $aegisExe -Argument $taskArgs
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 5)
Register-ScheduledTask -TaskName "AegisOpenPersonalGuard" -Action $action -Trigger $trigger -Settings $settings -Description "aegis-open offline anti-ransomware FIM 2.0 watcher with native Windows notifications" -Force | Out-Null

Write-Host "[DONE] Personal Anti-Ransomware Guard installed!"
Write-Host "  - Start now : Start-ScheduledTask -TaskName AegisOpenPersonalGuard"
Write-Host "  - Uninstall : Unregister-ScheduledTask -TaskName AegisOpenPersonalGuard -Confirm:`$false"
