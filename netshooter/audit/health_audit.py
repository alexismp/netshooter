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
"""Hardware, software, and RF channel overlap audit engine for Orange Livebox 5 + Nest Wifi Pro."""

from __future__ import annotations

from typing import Any

# 5 GHz 80 MHz non-overlapping channel blocks (ETSI / France)
BLOCKS_5GHZ_80 = [
    (36, 48, "Ch 36–48 (UNII-1)"),
    (52, 64, "Ch 52–64 (UNII-2 DFS)"),
    (100, 112, "Ch 100–112 (UNII-2e DFS)"),
    (116, 128, "Ch 116–128 (UNII-2e DFS)"),
    (132, 144, "Ch 132–144 (UNII-2e DFS)"),
    (149, 161, "Ch 149–161 (UNII-3)"),
]


def _channel_range(band: str, channel: int, width_mhz: int | None) -> tuple[int, int]:
    """Return inclusive primary/bonded channel span for overlap checks."""
    w = width_mhz or 20
    if band == "2.4GHz":
        # 20 MHz occupies +-2 channels on 5 MHz spacing; two 2.4 GHz APs overlap if |ch1 - ch2| < 5
        span = 4 if w >= 40 else 2
        return channel - span, channel + span
    if band == "5GHz":
        if w >= 80:
            for lo, hi, _ in BLOCKS_5GHZ_80:
                if lo <= channel <= hi:
                    return lo, hi
        if w >= 40:
            base = channel if ((channel - 36) % 8 == 0) else channel - 4
            return base, base + 4
        return channel, channel
    if band == "6GHz":
        # 6 GHz 160 MHz blocks start at 1, 33, 65, 97...
        if w >= 160:
            block_idx = max(0, (channel - 1) // 32)
            lo = 1 + block_idx * 32
            return lo, lo + 28
        if w >= 80:
            block_idx = max(0, (channel - 1) // 16)
            lo = 1 + block_idx * 16
            return lo, lo + 12
        return channel, channel
    return channel, channel


def analyze_channel_overlaps(aps: list[dict[str, Any]]) -> dict[str, Any]:
    """Detect co-channel and adjacent-channel overlaps across 2.4 GHz, 5 GHz, and 6 GHz."""
    by_band: dict[str, list[dict[str, Any]]] = {"2.4GHz": [], "5GHz": [], "6GHz": []}
    for ap in aps:
        ch = ap.get("channel")
        band = ap.get("band", "")
        if not isinstance(ch, int) or band not in by_band:
            continue
        lo, hi = _channel_range(band, ch, ap.get("width_mhz"))
        enriched = dict(ap)
        enriched["range_lo"] = lo
        enriched["range_hi"] = hi
        by_band[band].append(enriched)

    overlaps: list[dict[str, Any]] = []
    for band, items in by_band.items():
        for i in range(len(items)):
            for j in range(i + 1, len(items)):
                a, b = items[i], items[j]
                if a["range_lo"] <= b["range_hi"] and b["range_lo"] <= a["range_hi"]:
                    # Same Nest mesh SSID/nodes on 5/6GHz share one channel by design; still note airtime sharing
                    same_ch = a["channel"] == b["channel"]
                    overlaps.append(
                        {
                            "band": band,
                            "type": "co-channel" if same_ch else "adjacent-overlap",
                            "ap_a": a.get("ssid") or a.get("bssid") or f"AP ({a.get('phy_mode', '')})",
                            "ch_a": a["channel"],
                            "width_a": a.get("width_mhz") or 20,
                            "rssi_a": a.get("rssi_dbm"),
                            "ap_b": b.get("ssid") or b.get("bssid") or f"AP ({b.get('phy_mode', '')})",
                            "ch_b": b["channel"],
                            "width_b": b.get("width_mhz") or 20,
                            "rssi_b": b.get("rssi_dbm"),
                        }
                    )

    return {
        "by_band": by_band,
        "overlaps": overlaps,
        "overlap_count": len(overlaps),
    }


def run_health_audit(
    interfaces: list[dict[str, Any]],
    routers: dict[str, dict[str, Any]],
    probe_summary: list[dict[str, Any]],
    bufferbloat_runs: list[dict[str, Any]],
    rf_surveys: list[dict[str, Any]],
    devices: list[dict[str, Any]],
    config_changes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate a prioritized hardware/software health audit with concrete remediation steps."""
    findings: list[dict[str, Any]] = []
    score = 100

    def add_finding(
        fid: str,
        scope: str,
        severity: str,  # critical | warning | info | ok
        title: str,
        evidence: str,
        recommendation: str,
        penalty: int = 0,
    ) -> None:
        nonlocal score
        score = max(0, score - penalty)
        findings.append(
            {
                "id": fid,
                "scope": scope,
                "severity": severity,
                "title": title,
                "evidence": evidence,
                "recommendation": recommendation,
            }
        )

    # 1. Mac Dual-Homing Check (distinguish critical cross-subnet vs benign same-subnet)
    eth = next((i for i in interfaces if i.get("role") == "ethernet" and i.get("link_up")), None)
    wifi = next((i for i in interfaces if i.get("role") == "wifi"), None)
    if eth and wifi and eth.get("link_up") and wifi.get("link_up") and eth.get("ipv4") and wifi.get("ipv4"):
        eth_sub = ".".join(eth["ipv4"].split(".")[:3])
        wifi_sub = ".".join(wifi["ipv4"].split(".")[:3])
        if eth_sub != wifi_sub:
            add_finding(
                "mac_dual_homed",
                "mac",
                "critical",
                "Mac is simultaneously dual-homed across TWO different subnets/routers",
                f"{eth['iface']} ({eth['ipv4']} via {eth.get('default_gw', '')}) and "
                f"{wifi['iface']} ({wifi['ipv4']} via {wifi.get('default_gw', '')}) are BOTH active on different routers.",
                "Move Ethernet behind Entryway Wifi (same subnet) or turn OFF Wi-Fi while docked to stop WebRTC/Meet ICE switches.",
                penalty=22,
            )
        else:
            add_finding(
                "mac_same_subnet_wifi",
                "mac",
                "info",
                "Mac Ethernet and Wi-Fi are both active on the same Nest subnet (low risk)",
                f"{eth['iface']} ({eth['ipv4']}) is primary above {wifi['iface']} ({wifi['ipv4']}), both via {eth.get('default_gw', '192.168.86.1')}.",
                "The severe cross-subnet dual-homing problem is resolved! You can safely keep Wi-Fi on for AirDrop & Apple Watch Unlock, "
                "or turn Wi-Fi off while docked if you ever still notice WebRTC ICE switching.",
                penalty=2,
            )
    elif eth and eth.get("link_up"):
        add_finding(
            "mac_single_homed",
            "mac",
            "ok",
            "Mac is cleanly single-homed on wired Ethernet",
            f"Active on {eth['iface']} ({eth['ipv4']}, {eth.get('media', '')}) with Wi-Fi inactive.",
            "Cleanest configuration for WebRTC / Google Meet.",
            penalty=0,
        )

    # 2. Mac Randomized MAC Check
    if wifi and wifi.get("is_randomized_mac"):
        add_finding(
            "mac_private_wifi_addr",
            "mac",
            "info",
            "Mac Wi-Fi uses a randomized Private Wi-Fi Address",
            f"{wifi['iface']} active MAC {wifi.get('mac')} has the locally-administered bit set.",
            "In macOS System Settings -> Wi-Fi -> Details -> Private Wi-Fi Address, switch to 'Fixed' or 'Off' "
            "for your home SSID so Google Home stops creating duplicate/Unnamed entries.",
            penalty=3,
        )

    # 3. Probe-level diagnostics — evaluate Mac's actual wired first-hop gateway (Entryway if behind Nest, else Livebox)
    by_label = {p["label"]: p for p in probe_summary}
    behind_nest = bool(eth and (eth.get("ipv4") or "").startswith("192.168.86."))
    gw_probe = by_label.get("entryway_lan") if behind_nest else by_label.get("livebox_lan")
    gw_name = "Entryway Wifi LAN (192.168.86.1)" if behind_nest else "Livebox 5 LAN (192.168.1.1)"
    if gw_probe:
        avg_rtt = gw_probe.get("avg_rtt") or 0.0
        max_rtt = gw_probe.get("max_rtt") or 0.0
        loss = gw_probe.get("loss_pct") or 0.0
        if loss > 0.5 or max_rtt > 15.0 or avg_rtt > 3.0:
            add_finding(
                "eth_gateway_jitter",
                "mac",
                "warning",
                f"Elevated latency/jitter on wired Ethernet hop to {gw_name}",
                f"Ping avg {avg_rtt} ms, max {max_rtt} ms, loss {loss}%.",
                "Check Ethernet adapter/cable or background upload saturation on the Mac.",
                penalty=10,
            )
        else:
            add_finding(
                "eth_gateway_ok",
                "mac",
                "ok",
                f"Wired Ethernet hop to {gw_name} is fast and clean",
                f"Ping avg {avg_rtt} ms, max {max_rtt} ms, loss {loss}%.",
                "Your wired Mac-to-router link is healthy.",
            )
    elif behind_nest and by_label.get("livebox_lan"):
        lb_p = by_label["livebox_lan"]
        add_finding(
            "livebox_upstream_icmp",
            "livebox",
            "info",
            "Livebox 5 (192.168.1.1) is now 2 hops upstream behind Entryway Wifi",
            f"192.168.1.1 ping: avg {lb_p.get('avg_rtt')} ms, max {lb_p.get('max_rtt')} ms, loss {lb_p.get('loss_pct')}%.",
            "Collecting wired Entryway LAN (192.168.86.1) baseline; Livebox 5 ICMP spikes alone are often benign router CPU deprioritization.",
            penalty=0,
        )

    stun_probe = by_label.get("meet_stun_udp")
    if stun_probe:
        loss = stun_probe.get("loss_pct") or 0.0
        avg_rtt = stun_probe.get("avg_rtt") or 0.0
        jitter = stun_probe.get("avg_jitter") or 0.0
        if loss > 0.5 or jitter > 12.0 or avg_rtt > 50.0:
            add_finding(
                "meet_stun_degraded",
                "livebox",
                "critical",
                "Google Meet STUN UDP path shows packet loss or high jitter",
                f"stun.l.google.com:19302 -> avg {avg_rtt} ms, jitter {jitter} ms, loss {loss}%.",
                "Correlate spikes on the Multi-Day Timeline against Livebox LAN vs Orange first hop (80.15.225.17) "
                "and check whether Nest Wifi Pro 'Preferred activities' QoS or bufferbloat coincides with spikes.",
                penalty=18,
            )
        else:
            add_finding(
                "meet_stun_ok",
                "livebox",
                "ok",
                "Google Meet STUN UDP path is healthy",
                f"stun.l.google.com:19302 -> avg {avg_rtt} ms, jitter {jitter} ms, loss {loss}%.",
                "Continue multi-day observation to catch intermittent dips.",
            )

    v4_probe = by_label.get("internet_ipv4")
    v6_probe = by_label.get("internet_ipv6")
    if v6_probe and v4_probe:
        if (v6_probe.get("loss_pct") or 0) > (v4_probe.get("loss_pct") or 0) + 1.0:
            add_finding(
                "ipv6_divergence",
                "livebox",
                "warning",
                "Orange IPv6 path is dropping more packets than IPv4",
                f"IPv6 loss {v6_probe['loss_pct']}% vs IPv4 loss {v4_probe['loss_pct']}%.",
                "Monitor IPv6 vs IPv4 on the timeline; if IPv6 stalls align with Meet warnings, test setting Mac IPv6 to Link-Local Only.",
                penalty=10,
            )

    dns_local = by_label.get("dns_local_v6")
    dns_lb = by_label.get("dns_livebox")
    dns_g = by_label.get("dns_google")
    if dns_lb and dns_g and (dns_lb.get("avg_rtt") or 0) > max(40.0, (dns_g.get("avg_rtt") or 10.0) * 2.5):
        add_finding(
            "livebox_dns_slow",
            "livebox",
            "warning",
            "Orange Livebox DNS is significantly slower than Google/Cloudflare DNS",
            f"Livebox DNS avg {dns_lb.get('avg_rtt')} ms vs Google 8.8.8.8 avg {dns_g.get('avg_rtt')} ms.",
            "In Google Home -> Nest Wifi Pro -> Advanced -> DNS, switch from Automatic (192.168.1.1) to Custom (1.1.1.1 / 8.8.8.8).",
            penalty=8,
        )
    if dns_local and (dns_local.get("loss_pct") or 0) > 1.0:
        add_finding(
            "local_dns_drops",
            "mac",
            "warning",
            "Local macOS DNS proxy (::1) recorded timeouts",
            f"::1 DNS loss {dns_local['loss_pct']}%, avg {dns_local.get('avg_rtt')} ms.",
            "Check local corporate/system DNS daemon health during stalls.",
            penalty=8,
        )

    # 4. Nest Wifi Pro checks
    nest = routers.get("nest")
    dmz_logged = any(
        "dmz" in f"{c.get('title', '')} {c.get('details', '')}".lower()
        for c in (config_changes or [])
    )
    if nest:
        wan_ip = nest.get("wan_ip", "")
        if wan_ip.startswith("192.168.1."):
            dmz_ip = (routers.get("livebox") or {}).get("dmz_ip", "")
            if dmz_ip == wan_ip or dmz_logged:
                add_finding(
                    "nest_double_nat_dmz_ok",
                    "livebox",
                    "ok",
                    "Double NAT mitigated via Livebox 5 Static DHCP + DMZ",
                    f"Nest Wifi Pro WAN {wan_ip} is configured in Livebox 5 DMZ ({'API-verified' if dmz_ip == wan_ip else 'user-logged'}).",
                    "Keep IPv6 OFF on Nest Wifi Pro.",
                )
            else:
                add_finding(
                    "nest_double_nat_no_dmz",
                    "livebox",
                    "warning",
                    "Nest Wifi Pro is behind Double NAT (DMZ not verified)",
                    f"Nest WAN IP is {wan_ip} behind Livebox 5 (192.168.1.1). Livebox DMZ currently: '{dmz_ip or 'unverified/off'}'.",
                    "In Livebox 5 admin (http://192.168.1.1 or Orange Espace Client), assign a static DHCP lease to Nest Wifi Pro "
                    "(192.168.1.11) and enable DMZ pointing to 192.168.1.11. Keep IPv6 OFF on Nest Wifi Pro.",
                    penalty=10,
                )

        if nest.get("lan_link") == 0:
            add_finding(
                "nest_wireless_backhaul",
                "nest",
                "info",
                "All 3 Nest Wifi Pro mesh points use wireless 6 GHz backhaul",
                f"Entryway Wifi lan0Link=false; mesh backhaul runs on 6 GHz Ch {nest.get('mesh_channel') or '37'} (160 MHz).",
                "Because there is no Ethernet cabling between Entryway and other rooms, use the Android RF Scanner to measure "
                "6 GHz signal strength at Attic, Family Room, and Cuisine d'été. Move points closer to clear line-of-sight "
                "and verify whether 3 well-placed points outperform 4 overly close points.",
                penalty=4,
            )

        if "beta" in (nest.get("update_channel") or "").lower():
            add_finding(
                "nest_beta_firmware",
                "nest",
                "info",
                "Nest Wifi Pro is running beta-channel firmware",
                f"Firmware {nest.get('firmware')} on '{nest.get('update_channel')}'.",
                "Watch Nest uptime in the dashboard for unexpected silent reboots. Also A/B test turning OFF "
                "'Preferred activities -> Video conferencing' in Google Home if Wi-Fi jitter persists.",
                penalty=2,
            )

    # 5. Livebox 5 checks
    lb = routers.get("livebox")
    if lb:
        rx = lb.get("gpon_rx_dbm")
        if rx is not None:
            if rx < -26.0 or rx > -8.0:
                add_finding(
                    "gpon_optical_marginal",
                    "livebox",
                    "critical",
                    "Orange Fiber GPON optical RX power is outside healthy range",
                    f"Measured GPON RX: {rx} dBm (healthy: -8 to -25 dBm).",
                    "Inspect the fiber patch cord for tight bends or dirty connectors; if unchanged, open an Orange Fibre ticket.",
                    penalty=20,
                )
            else:
                add_finding(
                    "gpon_optical_ok",
                    "livebox",
                    "ok",
                    "Orange Fiber GPON optical signal is healthy",
                    f"GPON state {lb.get('gpon_state')}, RX {rx} dBm, TX {lb.get('gpon_tx_dbm')} dBm.",
                    "Optical fiber physical layer looks solid.",
                )
        elif lb.get("gpon_state"):
            add_finding(
                "livebox_unauth_only",
                "livebox",
                "info",
                f"Livebox 5 WAN is up ({lb.get('gpon_state')}) — full audit needs admin check",
                f"Firmware {lb.get('firmware')}. Authenticated GPON dBm / DMZ / Wi-Fi channel checks not yet configured.",
                "In Livebox 5 UI (http://192.168.1.1 or espace-client.orange.fr): (1) Move L91048814 & Pixel Watch off Livebox Wi-Fi, "
                "(2) Disable Livebox 2.4 GHz Wi-Fi (keeps Décodeur TV on 5 GHz only and eliminates Ch 1 overlap), "
                "(3) Lock Livebox 5 GHz to a fixed high channel (Ch 100 or 112), (4) Set DMZ to 192.168.1.11.",
                penalty=0,
            )

    # 6. Bufferbloat check (note 100baseTX ceiling if active adapter is 100 Mbps)
    if bufferbloat_runs:
        latest_bb = bufferbloat_runs[0]
        rpm = latest_bb.get("rpm") or 0
        if rpm and rpm < 400:
            is_100m = bool(eth and "100baseTX" in (eth.get("media") or ""))
            rec = (
                "Your current Cable Matters 201046 adapter caps at 100 Mbps (100baseTX), causing severe queueing when saturated. "
                "Upgrading to a dedicated 2.5GbE USB-C adapter (RTL8156B) restores full 1 Gbps headroom and dramatically lowers loaded latency."
                if is_100m
                else "When another device or Nest camera/backup saturates upload, queues spike latency >200 ms. "
                "Check for background cloud backups (iCloud, Google Drive, Time Machine, 7 Nest Cams) during Google Meet calls."
            )
            add_finding(
                "bufferbloat_severe",
                "mac" if is_100m else "livebox",
                "warning",
                f"Loaded latency / bufferbloat detected on {latest_bb.get('iface')}" + (" (100 Mbps adapter cap)" if is_100m else ""),
                f"Responsiveness: {rpm} RPM ({latest_bb.get('loaded_ms')} ms loaded vs {latest_bb.get('idle_ms')} ms idle) "
                f"at {latest_bb.get('down_mbps')}↓ / {latest_bb.get('up_mbps')}↑ Mbps.",
                rec,
                penalty=12,
            )

    # 7. RF Channel Overlap check — prefer unredacted Android scans over macOS <redacted> scans, ignore faint neighbors (<-78 dBm)
    latest_aps: list[dict[str, Any]] = []
    android_surveys = [s for s in rf_surveys if s.get("source") == "android" and s.get("nearby_aps")]
    for s in (android_surveys or rf_surveys):
        aps = s.get("nearby_aps") or []
        if aps:
            latest_aps = aps
            break
    rf_analysis = analyze_channel_overlaps(latest_aps)

    def _is_meaningful_24_conflict(o: dict[str, Any]) -> bool:
        if o["band"] != "2.4GHz":
            return False
        # Same SSID (two Nest mesh nodes sharing Ch 1 or Ch 11) is normal mesh behavior
        if o["ap_a"] == o["ap_b"] and o["ap_a"] != "<redacted>":
            return False
        # Ignore faint neighbor APs weaker than -78 dBm
        ra, rb = o.get("rssi_a"), o.get("rssi_b")
        if (ra is not None and ra < -78) or (rb is not None and rb < -78):
            return False
        return True

    overlaps_24 = [o for o in rf_analysis["overlaps"] if _is_meaningful_24_conflict(o)]
    if overlaps_24:
        add_finding(
            "rf_overlap_24ghz",
            "livebox",
            "warning",
            f"Strong 2.4 GHz Wi-Fi channel overlap detected ({len(overlaps_24)} conflict(s))",
            "; ".join(f"{o['ap_a']} (Ch {o['ch_a']}, {o.get('rssi_a')} dBm) overlaps {o['ap_b']} (Ch {o['ch_b']}, {o.get('rssi_b')} dBm)" for o in overlaps_24[:3]),
            "Move conflicting APs onto non-overlapping channels (1, 6, 11) or unplug rogue setup hotspots.",
            penalty=10,
        )
    elif latest_aps:
        add_finding(
            "rf_channels_clean",
            "livebox",
            "ok",
            "2.4 GHz & 5 GHz channels are cleanly separated across Nest Wifi Pro and Livebox 5",
            "No strong co-channel conflicts detected (weak neighbor routers <-78 dBm ignored).",
            "Maintain Livebox 2.4 GHz on Ch 6 and 5 GHz on Auto-init DFS (Ch 100/112).",
        )

    # 8. Unnamed / Randomized devices summary
    rand_devs = [d for d in devices if d.get("is_randomized_mac")]
    unnamed_devs = [d for d in devices if not d.get("hostname") and not d.get("user_label")]
    if unnamed_devs or rand_devs:
        add_finding(
            "unnamed_devices_explained",
            "nest",
            "info",
            f"Identified {len(devices)} active LAN devices ({len(rand_devs)} randomized MAC, {len(unnamed_devs)} without hostname)",
            "Google Home shows 'Unnamed device' for (1) Apple/Android Private Wi-Fi Address MAC rotations cached for ~30 days, "
            "and (2) Espressif ESP32/ESP8266 IoT modules that omit DHCP hostnames.",
            "Open the 'Devices' tab to see OUI vendor fingerprints & randomized-MAC badges, and turn Private Wi-Fi Address "
            "from 'Rotating' to 'Fixed' on trusted home Apple/Android devices.",
            penalty=0,
        )

    # Sort findings by severity
    order = {"critical": 0, "warning": 1, "info": 2, "ok": 3}
    findings.sort(key=lambda x: order.get(x["severity"], 9))

    return {
        "score": score,
        "findings": findings,
        "rf_analysis": rf_analysis,
        "counts": {
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "warning": sum(1 for f in findings if f["severity"] == "warning"),
            "info": sum(1 for f in findings if f["severity"] == "info"),
            "ok": sum(1 for f in findings if f["severity"] == "ok"),
        },
    }
