#!/usr/bin/env bash
# Copyright 2026 The NetShooter Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
# Installs or uninstalls the macOS LaunchAgent that automatically disables Wi-Fi while docked on Ethernet.
# Usage:
#   ./scripts/install_auto_wifi.sh            # Install & enable now
#   ./scripts/install_auto_wifi.sh uninstall  # Disable & remove LaunchAgent

set -euo pipefail

PLIST="$HOME/Library/LaunchAgents/com.netshooter.autowifi.plist"
SCRIPT="/Users/alexismp/dev/netshooter/scripts/auto_wifi_toggle.sh"

if [[ "${1:-install}" == "uninstall" ]]; then
  launchctl unload "$PLIST" 2>/dev/null || true
  rm -f "$PLIST"
  /usr/sbin/networksetup -setairportpower en0 on 2>/dev/null || true
  echo "Removed com.netshooter.autowifi LaunchAgent and ensured Wi-Fi is ON."
  exit 0
fi

chmod +x "$SCRIPT"
mkdir -p "$HOME/Library/LaunchAgents" /Users/alexismp/dev/netshooter/data

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.netshooter.autowifi</string>
    <key>ProgramArguments</key>
    <array>
        <string>$SCRIPT</string>
        <string>sync</string>
    </array>
    <key>WatchPaths</key>
    <array>
        <string>/var/run/resolv.conf</string>
        <string>/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist</string>
        <string>/Library/Preferences/SystemConfiguration/preferences.plist</string>
    </array>
    <key>StartInterval</key>
    <integer>15</integer>
    <key>RunAtLoad</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/Users/alexismp/dev/netshooter/data/auto_wifi.stdout.log</string>
    <key>StandardErrorPath</key>
    <string>/Users/alexismp/dev/netshooter/data/auto_wifi.stderr.log</string>
</dict>
</plist>
EOF

launchctl unload "$PLIST" 2>/dev/null || true
launchctl load "$PLIST"
echo "Installed and activated com.netshooter.autowifi!"
"$SCRIPT" status
