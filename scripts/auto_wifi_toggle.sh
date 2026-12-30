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
# Automatically disables macOS Wi-Fi (en0) when a wired Ethernet interface has an active IPv4 link,
# and re-enables Wi-Fi automatically when Ethernet is disconnected.
#
# Manual override commands:
#   ./scripts/auto_wifi_toggle.sh pause   # Pause automation (re-enables Wi-Fi)
#   ./scripts/auto_wifi_toggle.sh resume  # Resume automation immediately
#   ./scripts/auto_wifi_toggle.sh status  # Show current wired/Wi-Fi state

set -euo pipefail

WIFI_IFACE="${NETSHOOTER_WIFI_IFACE:-en0}"
OVERRIDE_FILE="$HOME/.netshooter_wifi_override"
LOG_FILE="/Users/alexismp/dev/netshooter/data/auto_wifi.log"
mkdir -p "$(dirname "$LOG_FILE")"

log() {
  printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE"
}

active_ethernet_iface() {
  # Inspect all non-Wi-Fi en* hardware ports (USB LAN, AX88179A, Ethernet Adapter, etc.)
  local dev
  while IFS= read -r dev; do
    [[ -z "$dev" || "$dev" == "$WIFI_IFACE" ]] && continue
    local info
    info="$(/sbin/ifconfig "$dev" 2>/dev/null || true)"
    if grep -q "status: active" <<<"$info" && grep -E "inet [0-9]+\." <<<"$info" | grep -vq "169\.254\."; then
      echo "$dev"
      return 0
    fi
  done < <(/usr/sbin/networksetup -listallhardwareports | awk '
    /Hardware Port:/ { port = $0 }
    /Device: en/ {
      if (port ~ /LAN|Ethernet|AX88|USB|Dock|Display/) print $2
    }
  ')
  return 1
}

wifi_power() {
  /usr/sbin/networksetup -getairportpower "$WIFI_IFACE" 2>/dev/null | awk '{print $NF}'
}

case "${1:-sync}" in
  pause)
    touch "$OVERRIDE_FILE"
    /usr/sbin/networksetup -setairportpower "$WIFI_IFACE" on
    log "PAUSED automation (override file created); Wi-Fi turned ON"
    echo "Auto-Wi-Fi paused and Wi-Fi turned ON. Run '$0 resume' to re-enable."
    exit 0
    ;;
  resume)
    rm -f "$OVERRIDE_FILE"
    log "RESUMED automation"
    ;;
  status)
    eth="$(active_ethernet_iface || true)"
    echo "Override paused: $([[ -f "$OVERRIDE_FILE" ]] && echo yes || echo no)"
    echo "Active Ethernet: ${eth:-none}"
    echo "Wi-Fi ($WIFI_IFACE):     $(wifi_power)"
    exit 0
    ;;
esac

if [[ -f "$OVERRIDE_FILE" ]]; then
  exit 0
fi

eth="$(active_ethernet_iface || true)"
pwr="$(wifi_power)"

if [[ -n "$eth" ]]; then
  if [[ "$pwr" == "On" ]]; then
    /usr/sbin/networksetup -setairportpower "$WIFI_IFACE" off
    log "Ethernet active ($eth) -> turned Wi-Fi ($WIFI_IFACE) OFF"
  fi
else
  if [[ "$pwr" == "Off" ]]; then
    /usr/sbin/networksetup -setairportpower "$WIFI_IFACE" on
    log "No active Ethernet -> turned Wi-Fi ($WIFI_IFACE) ON"
  fi
fi
