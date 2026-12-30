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
"""macOS network interface, routing, dual-homing, and Wi-Fi RF spectrum telemetry collector."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any


def is_randomized_mac(mac: str) -> bool:
    """Return True if the IEEE 802 locally-administered bit (0x02) is set in the first octet."""
    cleaned = mac.strip().lower().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) != 6:
        return False
    try:
        first_octet = int(parts[0], 16)
    except ValueError:
        return False
    # Bit 0 = multicast (must be 0 for unicast), Bit 1 = locally administered (1 = randomized/private)
    return (first_octet & 0x01) == 0 and (first_octet & 0x02) != 0


async def _run_cmd(*args: str, timeout_s: float = 8.0) -> str:
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
        return out.decode("utf-8", errors="replace")
    except Exception:
        return ""


def parse_ifconfig(output: str) -> dict[str, dict[str, Any]]:
    """Parse macOS `ifconfig -a` output into per-interface metadata."""
    interfaces: dict[str, dict[str, Any]] = {}
    current: str | None = None
    for line in output.splitlines():
        m = re.match(r"^([a-zA-Z0-9]+):\s+flags=", line)
        if m:
            current = m.group(1)
            interfaces[current] = {
                "iface": current,
                "link_up": 0,
                "ipv4": "",
                "ipv6": "",
                "mac": "",
                "media": "",
            }
            continue
        if not current:
            continue
        stripped = line.strip()
        if stripped.startswith("ether "):
            interfaces[current]["mac"] = stripped.split()[1].lower()
        elif stripped.startswith("inet "):
            parts = stripped.split()
            if len(parts) >= 2 and not parts[1].startswith("169.254."):
                interfaces[current]["ipv4"] = parts[1]
        elif stripped.startswith("inet6 "):
            addr = stripped.split()[1].split("%")[0]
            # Prefer global unicast IPv6 over link-local/ULA
            if not addr.startswith("fe80:") and (
                not interfaces[current]["ipv6"] or addr.startswith("2")
            ):
                interfaces[current]["ipv6"] = addr
        elif stripped.startswith("media:"):
            interfaces[current]["media"] = stripped.removeprefix("media:").strip()
        elif stripped.startswith("status:"):
            interfaces[current]["link_up"] = 1 if "active" in stripped else 0
    return interfaces


def parse_default_routes(netstat_rn: str) -> dict[str, str]:
    """Return mapping of interface -> default IPv4 gateway from `netstat -rn`."""
    gws: dict[str, str] = {}
    in_inet = False
    for line in netstat_rn.splitlines():
        if line.strip() == "Internet:":
            in_inet = True
            continue
        if line.strip() == "Internet6:":
            in_inet = False
            continue
        if in_inet and line.startswith("default "):
            parts = line.split()
            if len(parts) >= 4:
                gw, iface = parts[1], parts[3]
                if iface not in gws:
                    gws[iface] = gw
    return gws


def parse_netstat_counters(output: str) -> dict[str, int]:
    """Parse `netstat -I <iface> -b` first Link row counters."""
    for line in output.splitlines():
        if "<Link#" in line:
            parts = line.split()
            # Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll
            if len(parts) >= 10:
                try:
                    return {
                        "ipkts": int(parts[4]),
                        "ierrs": int(parts[5]),
                        "opkts": int(parts[7]),
                        "oerrs": int(parts[8]),
                    }
                except ValueError:
                    pass
    return {"ipkts": 0, "ierrs": 0, "opkts": 0, "oerrs": 0}


def parse_airport_profiler(output: str) -> dict[str, Any]:
    """Parse `system_profiler SPAirPortDataType` for current Wi-Fi link & nearby AP channels."""
    current: dict[str, Any] = {
        "rssi_dbm": None,
        "noise_dbm": None,
        "channel": "",
        "channel_num": None,
        "band": "",
        "width_mhz": None,
        "tx_rate_mbps": None,
        "mcs_index": None,
        "phy_mode": "",
        "security": "",
    }
    nearby_aps: list[dict[str, Any]] = []

    section = "none"
    ap_buf: dict[str, Any] | None = None

    def _parse_channel(val: str) -> tuple[int | None, str, int | None]:
        # e.g. "36 (5GHz, 80MHz)" or "37 (6GHz, 160MHz)" or "1 (2GHz, 20MHz)"
        m = re.match(r"(\d+)\s*\(([^,]+),\s*(\d+)MHz\)", val.strip())
        if m:
            band_raw = m.group(2).strip()
            band = "2.4GHz" if "2G" in band_raw else ("6GHz" if "6G" in band_raw else "5GHz")
            return int(m.group(1)), band, int(m.group(3))
        m2 = re.match(r"(\d+)", val.strip())
        return (int(m2.group(1)) if m2 else None), "", None

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if line == "awdl0:":
            break
        if line == "Current Network Information:":
            section = "current"
            continue
        if line == "Other Local Wi-Fi Networks:":
            section = "other"
            continue

        if section == "current":
            if line.startswith("Channel:"):
                val = line.split(":", 1)[1].strip()
                ch, band, width = _parse_channel(val)
                current["channel"] = val
                current["channel_num"] = ch
                current["band"] = band
                current["width_mhz"] = width
            elif line.startswith("Signal / Noise:"):
                m = re.search(r"(-?\d+)\s*dBm\s*/\s*(-?\d+)\s*dBm", line)
                if m:
                    current["rssi_dbm"] = int(m.group(1))
                    current["noise_dbm"] = int(m.group(2))
            elif line.startswith("Transmit Rate:"):
                m = re.search(r"([0-9]+(?:\.[0-9]+)?)", line)
                if m:
                    current["tx_rate_mbps"] = float(m.group(1))
            elif line.startswith("MCS Index:"):
                m = re.search(r"(\d+)", line)
                if m:
                    current["mcs_index"] = int(m.group(1))
            elif line.startswith("PHY Mode:"):
                current["phy_mode"] = line.split(":", 1)[1].strip()
            elif line.startswith("Security:"):
                current["security"] = line.split(":", 1)[1].strip()

        elif section == "other":
            # New AP block starts at indent ~12 ending with ':' and no value
            if raw_line.startswith("            ") and not raw_line.startswith("              ") and line.endswith(":"):
                if ap_buf and ap_buf.get("channel") is not None:
                    nearby_aps.append(ap_buf)
                ap_buf = {
                    "ssid": line[:-1].strip(),
                    "bssid": "",
                    "phy_mode": "",
                    "channel": None,
                    "band": "",
                    "width_mhz": None,
                    "security": "",
                    "rssi_dbm": None,
                    "noise_dbm": None,
                }
            elif ap_buf is not None:
                if line.startswith("PHY Mode:"):
                    ap_buf["phy_mode"] = line.split(":", 1)[1].strip()
                elif line.startswith("Channel:"):
                    ch, band, width = _parse_channel(line.split(":", 1)[1].strip())
                    ap_buf["channel"] = ch
                    ap_buf["band"] = band
                    ap_buf["width_mhz"] = width
                elif line.startswith("Security:"):
                    ap_buf["security"] = line.split(":", 1)[1].strip()
                elif line.startswith("Signal / Noise:"):
                    m = re.search(r"(-?\d+)\s*dBm\s*/\s*(-?\d+)\s*dBm", line)
                    if m:
                        ap_buf["rssi_dbm"] = int(m.group(1))
                        ap_buf["noise_dbm"] = int(m.group(2))

    if ap_buf and ap_buf.get("channel") is not None:
        nearby_aps.append(ap_buf)

    # Also include the currently connected network as an AP entry for overlap visualization
    if current["channel_num"] is not None:
        nearby_aps.insert(
            0,
            {
                "ssid": "Connected (Nest Wifi Pro)",
                "bssid": "",
                "phy_mode": current["phy_mode"],
                "channel": current["channel_num"],
                "band": current["band"],
                "width_mhz": current["width_mhz"],
                "security": current["security"],
                "rssi_dbm": current["rssi_dbm"],
                "noise_dbm": current["noise_dbm"],
                "is_connected": True,
            },
        )

    return {"current": current, "nearby_aps": nearby_aps}


async def collect_mac_telemetry(
    preferred_eth: str = "",
    wifi_iface: str = "en0",
    include_wifi_scan: bool = False,
) -> dict[str, Any]:
    """Gather Ethernet + Wi-Fi interface states, routes, dual-homing status, and optional RF scan."""
    ts = time.time()
    ifconfig_out, netstat_out = await asyncio.gather(
        _run_cmd("/sbin/ifconfig", "-a"),
        _run_cmd("/usr/sbin/netstat", "-rn"),
    )
    ifaces = parse_ifconfig(ifconfig_out)
    gws = parse_default_routes(netstat_out)

    # Auto-detect active Ethernet interface (wired, non-en0, active with IPv4 or media baseT)
    eth_iface = preferred_eth
    if not eth_iface or eth_iface not in ifaces:
        candidates = [
            name
            for name, info in ifaces.items()
            if name.startswith("en") and name != wifi_iface and info["link_up"] == 1 and info["ipv4"]
        ]
        eth_iface = candidates[0] if candidates else ""

    wifi_info = ifaces.get(wifi_iface, {"iface": wifi_iface, "link_up": 0, "ipv4": "", "ipv6": "", "mac": "", "media": ""})
    eth_info = (
        ifaces.get(eth_iface, {"iface": eth_iface, "link_up": 0, "ipv4": "", "ipv6": "", "mac": "", "media": ""})
        if eth_iface
        else None
    )

    dual_homed = bool(
        eth_info
        and eth_info["link_up"] == 1
        and eth_info["ipv4"]
        and wifi_info["link_up"] == 1
        and wifi_info["ipv4"]
    )

    counter_tasks = []
    if eth_iface:
        counter_tasks.append(_run_cmd("/usr/sbin/netstat", "-I", eth_iface, "-b"))
    else:
        counter_tasks.append(asyncio.sleep(0, result=""))
    counter_tasks.append(_run_cmd("/usr/sbin/netstat", "-I", wifi_iface, "-b"))
    if include_wifi_scan and wifi_info["link_up"] == 1:
        counter_tasks.append(_run_cmd("/usr/sbin/system_profiler", "SPAirPortDataType", timeout_s=12.0))
    else:
        counter_tasks.append(asyncio.sleep(0, result=""))

    eth_cnt_out, wifi_cnt_out, airport_out = await asyncio.gather(*counter_tasks)
    eth_cnt = parse_netstat_counters(eth_cnt_out)
    wifi_cnt = parse_netstat_counters(wifi_cnt_out)
    rf_data = parse_airport_profiler(airport_out) if airport_out else {"current": {}, "nearby_aps": []}
    cur_rf = rf_data["current"]

    snapshots: list[dict[str, Any]] = []
    if eth_info:
        snapshots.append(
            {
                "ts": ts,
                "iface": eth_iface,
                "role": "ethernet",
                "link_up": eth_info["link_up"],
                "ipv4": eth_info["ipv4"],
                "ipv6": eth_info["ipv6"],
                "mac": eth_info["mac"],
                "is_randomized_mac": int(is_randomized_mac(eth_info["mac"])),
                "default_gw": gws.get(eth_iface, ""),
                "media": eth_info["media"],
                "rssi_dbm": None,
                "noise_dbm": None,
                "channel": "",
                "tx_rate_mbps": None,
                "mcs_index": None,
                "ipkts": eth_cnt["ipkts"],
                "ierrs": eth_cnt["ierrs"],
                "opkts": eth_cnt["opkts"],
                "oerrs": eth_cnt["oerrs"],
                "dual_homed": int(dual_homed),
            }
        )

    snapshots.append(
        {
            "ts": ts,
            "iface": wifi_iface,
            "role": "wifi",
            "link_up": wifi_info["link_up"],
            "ipv4": wifi_info["ipv4"],
            "ipv6": wifi_info["ipv6"],
            "mac": wifi_info["mac"],
            "is_randomized_mac": int(is_randomized_mac(wifi_info["mac"])),
            "default_gw": gws.get(wifi_iface, ""),
            "media": wifi_info["media"],
            "rssi_dbm": cur_rf.get("rssi_dbm"),
            "noise_dbm": cur_rf.get("noise_dbm"),
            "channel": cur_rf.get("channel", ""),
            "tx_rate_mbps": cur_rf.get("tx_rate_mbps"),
            "mcs_index": cur_rf.get("mcs_index"),
            "ipkts": wifi_cnt["ipkts"],
            "ierrs": wifi_cnt["ierrs"],
            "opkts": wifi_cnt["opkts"],
            "oerrs": wifi_cnt["oerrs"],
            "dual_homed": int(dual_homed),
        }
    )

    return {
        "ts": ts,
        "eth_iface": eth_iface,
        "eth_ip": eth_info["ipv4"] if eth_info else "",
        "wifi_iface": wifi_iface,
        "wifi_ip": wifi_info["ipv4"],
        "dual_homed": dual_homed,
        "snapshots": snapshots,
        "rf": rf_data,
    }
