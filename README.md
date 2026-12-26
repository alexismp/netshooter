# NetShooter — Orange Livebox 5 + Nest Wifi Pro Troubleshooting Suite

Multi-day network observability daemon, automated hardware/software/RF audit engine, interactive Web Dashboard, and native Android Wi-Fi RF Scanner built specifically to troubleshoot your **Orange Livebox 5 (Livebox Up Fibre)** + **4-node Google Nest Wifi Pro** home network.

## Quick Start

```bash
# Start the multi-day monitoring daemon & Web Dashboard (http://localhost:8765)
.venv/bin/netshooter serve

# Or install as a persistent macOS LaunchAgent across logins/reboots:
./scripts/install_launchd.sh

# Run a one-shot CLI audit:
.venv/bin/netshooter audit

# Bookmark a Google Meet connectivity issue from terminal (or use the red button in the Web UI):
./scripts/mark_issue.sh "Google Meet froze for 5 seconds"

# Generate a Markdown multi-day summary report:
.venv/bin/netshooter report --hours 24
```

## Installing the Android Wi-Fi RF Scanner App

Connect your Pixel phone via USB with USB Debugging enabled and run:

```bash
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

Open **NetShooter RF**, grant Location / Nearby Wi-Fi Devices permission, enter your Mac's LAN URL (shown at the top of the **RF Channels & Coverage** tab, e.g. `http://192.168.1.19:8765`), and walk room-to-room to record:
- Connected Nest Wifi Pro BSSID (which node you're actually on!) & custom node naming
- Band (`2.4 / 5 / 6 GHz`), exact channel & width (`20 / 40 / 80 / 160 MHz`), RSSI (dBm), TX/RX link speed
- Live **roaming handoff log** as you walk between rooms
- Nearby AP **channel overlap scans** uploaded straight to the Mac dashboard
- Local LAN download/upload/jitter walk-tests (isolating Wi-Fi + 6 GHz mesh backhaul from Orange Fiber)
