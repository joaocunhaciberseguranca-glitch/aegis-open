#!/usr/bin/env bash
# aegis-open v1.2.0 — One-Click Personal Anti-Ransomware Guard Installer (macOS LaunchAgent & Linux systemd --user)
# Plants 3 synthetic opt-in canaries in ~/Documents, builds FIM 2.0 Magic-Byte + Entropy baseline,
# and registers a lightweight background watcher with native offline OS notifications (--notify).
set -euo pipefail

WATCH_DIR="${1:-$HOME/Documents}"
BASELINE_NAME="${2:-personal-docs-guard}"
INTERVAL="${3:-30}"
ALERT_LOG="$HOME/.aegis_open/alerts.jsonl"

AEGIS_BIN="$(command -v aegis-open || true)"
if [ -z "$AEGIS_BIN" ]; then
  if [ -x "$HOME/Library/Python/3.9/bin/aegis-open" ]; then
    AEGIS_BIN="$HOME/Library/Python/3.9/bin/aegis-open"
  elif [ -x "$HOME/.local/bin/aegis-open" ]; then
    AEGIS_BIN="$HOME/.local/bin/aegis-open"
  else
    echo "[ERROR] aegis-open not found in PATH. Install first: python3 -m pip install --user aegis-open (macOS) or pipx install aegis-open (Linux)."
    exit 1
  fi
fi

mkdir -p "$WATCH_DIR" "$HOME/.aegis_open"
echo "[1/2] Initializing FIM 2.0 baseline + opt-in deception canaries on: $WATCH_DIR"
"$AEGIS_BIN" fim init --name "$BASELINE_NAME" --paths "$WATCH_DIR" --create-canaries

OS_NAME="$(uname -s)"
if [ "$OS_NAME" = "Darwin" ]; then
  PLIST="$HOME/Library/LaunchAgents/io.aegisopen.fimwatch.plist"
  mkdir -p "$HOME/Library/LaunchAgents"
  cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.aegisopen.fimwatch</string>
  <key>ProgramArguments</key>
  <array>
    <string>$AEGIS_BIN</string>
    <string>fim</string>
    <string>watch</string>
    <string>--name</string>
    <string>$BASELINE_NAME</string>
    <string>--interval</string>
    <string>$INTERVAL</string>
    <string>--notify</string>
    <string>--alert-log</string>
    <string>$ALERT_LOG</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
EOF
  launchctl unload "$PLIST" 2>/dev/null || true
  launchctl load "$PLIST"
  echo "[DONE] macOS LaunchAgent installed and started: $PLIST"
  echo "  - Uninstall: launchctl unload $PLIST && rm -f $PLIST"
else
  UNIT_DIR="$HOME/.config/systemd/user"
  mkdir -p "$UNIT_DIR"
  cat > "$UNIT_DIR/aegis-fim-watch.service" <<EOF
[Unit]
Description=aegis-open Personal Anti-Ransomware FIM 2.0 Watcher
After=default.target

[Service]
Type=simple
ExecStart=$AEGIS_BIN fim watch --name $BASELINE_NAME --interval $INTERVAL --notify --alert-log $ALERT_LOG
Restart=on-failure
RestartSec=10

[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload
  systemctl --user enable --now aegis-fim-watch.service
  echo "[DONE] Linux user systemd service enabled: aegis-fim-watch.service"
  echo "  - Uninstall: systemctl --user disable --now aegis-fim-watch.service"
fi
