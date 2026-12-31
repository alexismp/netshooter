<p align="center">
  <img src="docs/assets/netshooter-logo.svg" alt="NetShooter Logo" width="96" height="96" />
</p>

<h1 align="center">NetShooter</h1>

<p align="center">
  <strong>Home Network Troubleshooting &amp; Multi-Day Observability Suite</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-1a62e8.svg" alt="License: Apache 2.0" /></a>
  <img src="https://img.shields.io/badge/Go-1.23%2B-1a62e8.svg" alt="Go 1.23+" />
  <img src="https://img.shields.io/badge/Android-Material_3-15803d.svg" alt="Android Material 3" />
</p>

Multi-day network observability daemon, automated hardware/software/RF audit engine, interactive Web Dashboard, and native Android Wi-Fi RF Scanner. Born to troubleshoot an **Orange Livebox 5 (Livebox Up Fibre)** + **4-node Google Nest Wifi Pro** home network, it is designed to take the guesswork out of stubborn home-network glitches.

*Why "NetShooter"? While hunting down elusive network bugs can be fun, this is not a game; the name is simply a contraction of **Net**work Trouble**shooter**.*

> [!NOTE]
> **Easy to adapt to your own setup:** NetShooter does not use any proprietary hooks or vendor-locked SDKs; it relies on standard network probes, local status endpoints, and open Web/Android APIs. While it was built on macOS for an Orange Livebox 5 and Google Nest Wifi Pro, it can easily be adapted to other ISPs, other routers/devices, or even other operating systems with the help of AI Agents such as Google's Gemini.

## The Story: Why NetShooter Exists

You have gigabit fiber. You have a Wi-Fi 6E mesh network. You might even be plugged into Ethernet at your desk. Yet right in the middle of an important Google Meet call, the dreaded *"Your connection is unstable"* banner appears and everyone freezes for five seconds. By the time you open a speed-test tab, it cheerfully reports 900 Mbps and tells you nothing is wrong.

That is the fundamental trap of **one-off snapshots**. A single speed test, a 10-second ping, or a quick Wi-Fi check only catches hard, permanent failures. It almost never catches what actually ruins real-world home networks: a 3-second UDP jitter burst at 10:14 AM, evening ISP congestion, a silent mesh router reboot at 3 AM, an upload backup saturating your link only during calls, or a laptop briefly switching routes between Ethernet and Wi-Fi. Snapshots can only catch so many issues: **to catch intermittent gremlins, you have to observe the whole system continuously over time.**

When a network misbehaves sporadically, everyone points fingers in the dark. Is it the ISP's fiber line? Double NAT? A hidden USB-C Ethernet adapter negotiating 100 Mbps and triggering bufferbloat? Your ISP router's forgotten Wi-Fi stepping on your mesh channels? Or a mesh node clinging to a weak 6 GHz backhaul from the other end of the house?

**NetShooter** replaces guesswork and lucky snapshots with continuous, multi-day observability. A lightweight daemon runs quietly on your Mac for days at a time without disturbing active calls, watching every hop from your desk to the internet and building a true baseline over time. Paired with the **NetShooter RF Android mobile app**, it extends that visibility beyond your desk, letting you walk the house with your phone to capture live RF telemetry, roaming handoffs, and room-by-room LAN walk-tests that feed straight into the same dashboard and timeline.

## What You Can Use It For

- **Observing your network over days, not seconds:** Instead of hoping a glitch happens while you're staring at a terminal, let NetShooter run continuously for 24, 72, or 168 hours. Watch how every hop behaves across workdays, evenings, and nights, catch silent Nest Wifi Pro reboots and brief micro-outages automatically, and separate one-time flukes from recurring patterns.
- **Catching phantom video-call freezes in the act:** The moment a Google Meet call stutters, hit the red **Mark Issue** button in the dashboard (or run `./scripts/mark_issue.sh`). NetShooter stamps the multi-day timeline and correlates every layer at that exact second (wired first hop, Nest Wifi Pro, Livebox 5, ISP gateway, IPv4 vs. IPv6 internet, DNS resolvers, and real Google Meet STUN UDP jitter) so you immediately see *which hop* flinched.
- **Tuning your network like a scientist (Before vs. After):** Thinking of putting your mesh router in the ISP box's DMZ, turning off IPv6, switching DNS to `1.1.1.1`, or A/B testing Nest's *Preferred activities* QoS? Drop a **Config Change** marker on the timeline and compare multi-day stability before and after, instead of judging a change by a single speed test five minutes later.
- **Walking the house with the NetShooter RF mobile app:** A stationary computer only sees one corner of your network. Install the companion **NetShooter RF** Android app on your phone to see what your mobile devices actually experience room by room: which exact mesh node (BSSID) you're connected to, band (`2.4 / 5 / 6 GHz`), channel width (`20-160 MHz`), signal strength (RSSI), nearby AP channel overlaps, and **live roaming handoffs** (plotted right onto your Mac's multi-day timeline). Run built-in **local LAN walk-tests** from the mobile app (or any phone browser) to measure pure Wi-Fi and 6 GHz mesh backhaul throughput and jitter, completely isolated from your ISP.
- **Exposing silent saboteurs automatically:** Alongside long-term telemetry, the automated Health Audit flags configuration and hardware traps that speed tests miss: a docked Mac dual-homed across Ethernet and Wi-Fi (causing WebRTC ICE renegotiation drops, fixable automatically with `./scripts/auto_wifi_toggle.sh`), Ethernet adapters silently capping at `100baseTX`, bufferbloat under upload load, marginal Livebox GPON optical RX power (dBm), and overlapping 2.4/5 GHz channels.
- **Solving the "Unnamed device" mystery:** If your Google Home device list is cluttered with dozens of mystery *"Unnamed device"* entries, NetShooter scans across subnets, fingerprints hardware vendors via OUI (surfacing hostname-less Espressif/IoT modules), flags rotating Apple/Android Private Wi-Fi Addresses, and lets you label every device on your LAN.
- **Building an airtight ISP support ticket:** When the fault genuinely lies upstream (such as packet loss on the ISP's first hop or weak fiber optical power), run `netshooter report --hours 72` to generate a timestamped Markdown report backed by multi-day telemetry instead of anecdotes or a single screenshot.

## Screenshots

### Multi-Day Timeline & Active Anomaly Detection
Watch every network hop continuously over hours and days, catch active latency/jitter spikes (red) and dual-subnet issues in real time, correlate them with live Android Wi-Fi roaming handoffs (purple dashed) and configuration changes (blue dashed), and inspect bufferbloat runs side by side.

![NetShooter Multi-Day Timeline showing active anomalies and dual-subnet state](docs/screenshots/dashboard-timeline.png)

### Automated Hardware, Software & RF Health Audit
Surface silent culprits that one-off speed tests miss, catching a critical dual-homed Mac routing conflict alongside wired-hop spikes, Double NAT, bufferbloat, and 2.4 GHz channel overlaps in a single prioritized report.

![NetShooter Hardware & Software Health Audit showing critical and warning issues](docs/screenshots/dashboard-audit.png)

### RF Channels & Room-by-Room Coverage
After resolving conflicts, verify clean 2.4 / 5 / 6 GHz channel separation alongside room-by-room walk-tests uploaded straight from the **NetShooter RF** Android mobile app.

![NetShooter RF Channels and Room Coverage](docs/screenshots/dashboard-rf-coverage.png)

### Android Mobile App (NetShooter RF)
Walk room to room with your phone to inspect live node attachment (BSSID), `2.4 / 5 / 6 GHz` channel width and link speed, channel overlap warnings, automated roaming handoff tracking, and one-tap local LAN room surveys synced straight to the Mac dashboard.

<p align="center">
  <img src="docs/screenshots/mobile-app1.png" alt="NetShooter RF Android App: Live Node Status and Room Walk-Test" width="320" />
  &nbsp;&nbsp;&nbsp;
  <img src="docs/screenshots/mobile-app2.png" alt="NetShooter RF Android App: Channel Overlaps and Roaming Handoff Tracker" width="320" />
</p>

## Quick Start

NetShooter builds into a single self-contained pure-Go binary (with pure-Go SQLite, native unprivileged ICMP, and the Web Dashboard embedded via `//go:embed`):

```bash
# Build the single binary:
go build -o bin/netshooter ./cmd/netshooter

# Start the multi-day monitoring daemon & Web Dashboard (http://localhost:8765)
./bin/netshooter serve

# Or install as a persistent macOS LaunchAgent across logins/reboots:
./scripts/install_launchd.sh

# Optional: automatically turn Mac Wi-Fi off while docked on Ethernet (prevents WebRTC dual-homing glitches):
./scripts/install_auto_wifi.sh

# Run a one-shot CLI audit:
./bin/netshooter audit

# Bookmark a Google Meet connectivity issue from terminal (or use the red button in the Web UI):
./scripts/mark_issue.sh "Google Meet froze for 5 seconds"

# Generate a Markdown multi-day summary report:
./bin/netshooter report --hours 24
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

---

## License

This project is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.
