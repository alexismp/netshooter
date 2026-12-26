#!/usr/bin/env bash
# Installs a macOS LaunchAgent so NetShooter runs continuously across logins/days.
set -euo pipefail

PLIST="$HOME/Library/LaunchAgents/com.netshooter.monitor.plist"
PROJECT_DIR="/Users/alexismp/dev/netshooter"

mkdir -p "$HOME/Library/LaunchAgents" "$PROJECT_DIR/data"

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.netshooter.monitor</string>
    <key>ProgramArguments</key>
    <array>
        <string>$PROJECT_DIR/.venv/bin/netshooter</string>
        <string>serve</string>
    </array>
    <key>WorkingDirectory</key>
    <string>$PROJECT_DIR</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>$PROJECT_DIR/data/netshooter.stdout.log</string>
    <key>StandardErrorPath</key>
    <string>$PROJECT_DIR/data/netshooter.stderr.log</string>
</dict>
</plist>
EOF

launchctl unload "$PLIST" 2>/dev/null || true
launchctl load "$PLIST"
echo "NetShooter LaunchAgent installed and started: http://localhost:8765"
echo "To stop: launchctl unload $PLIST"
