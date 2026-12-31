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
# Installs a macOS LaunchAgent so NetShooter runs continuously across logins/days.
set -euo pipefail

PLIST="$HOME/Library/LaunchAgents/com.netshooter.monitor.plist"
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN_PATH="$PROJECT_DIR/bin/netshooter"

mkdir -p "$HOME/Library/LaunchAgents" "$PROJECT_DIR/data"

if [[ ! -x "$BIN_PATH" ]]; then
  echo "Building NetShooter Go binary..."
  (cd "$PROJECT_DIR" && go build -o "$BIN_PATH" ./cmd/netshooter)
fi

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.netshooter.monitor</string>
    <key>ProgramArguments</key>
    <array>
        <string>$BIN_PATH</string>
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
