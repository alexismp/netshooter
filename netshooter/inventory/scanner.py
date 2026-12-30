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
"""Dual-subnet LAN device discovery and Unnamed Device fingerprinting (ARP + mDNS + OUI + Livebox)."""

from __future__ import annotations

import asyncio
import re
import socket
import time
from typing import Any

from netshooter.inventory.oui_data import lookup_vendor, normalize_mac

ARP_LINE_RE = re.compile(r"^(\S+)\s+\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)\s+on\s+(\S+)")

MDNS_SERVICE_TYPES = [
    ("_googlecast._tcp", "Google Cast / Nest"),
    ("_airplay._tcp", "Apple AirPlay"),
    ("_raop._tcp", "Apple AirPlay Audio"),
    ("_hap._tcp", "Apple HomeKit"),
    ("_matter._tcp", "Matter Smart Home"),
    ("_ipp._tcp", "Network Printer"),
    ("_http._tcp", "Web / IoT Interface"),
    ("_smb._tcp", "File Sharing (Mac/NAS)"),
]


async def _run_cmd_timed(args: list[str], timeout_s: float = 3.0) -> str:
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
            return out.decode("utf-8", errors="replace")
        except asyncio.TimeoutError:
            proc.kill()
            out, _ = await proc.communicate()
            return out.decode("utf-8", errors="replace")
    except Exception:
        return ""


async def _gentle_subnet_nudge(subnets: list[str]) -> None:
    """Send lightweight broadcast/multicast mDNS nudge and inspect existing ARP table without aggressive flooding."""
    # Gentle ping to subnet gateways & known broadcast to refresh ARP passively
    tasks = []
    for sub in subnets:
        tasks.append(_run_cmd_timed(["/sbin/ping", "-c", "1", "-W", "400", f"{sub}.1"], timeout_s=1.0))
    if tasks:
        await asyncio.gather(*tasks)


async def _browse_mdns(timeout_s: float = 2.0) -> dict[str, list[str]]:
    """Run short `dns-sd -B` queries for common service types to map friendly names."""
    services_found: dict[str, list[str]] = {}

    async def _query_one(stype: str, friendly: str) -> None:
        out = await _run_cmd_timed(["/usr/bin/dns-sd", "-B", stype, "local."], timeout_s=timeout_s)
        for line in out.splitlines():
            if " Add " in line:
                parts = line.split()
                if len(parts) >= 7:
                    instance = " ".join(parts[6:]).strip()
                    if instance:
                        services_found.setdefault(instance, []).append(friendly)

    await asyncio.gather(*[_query_one(s, f) for s, f in MDNS_SERVICE_TYPES])
    return services_found


def _reverse_dns(ip: str) -> str:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return ""


async def _populate_arp_cache(subnets: list[str]) -> None:
    """Send fire-and-forget UDP pokes across local /24 subnets so macOS kernel refreshes ARP entries."""
    loop = asyncio.get_running_loop()

    def _poke() -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            for sub in subnets:
                for host_id in range(1, 255):
                    try:
                        sock.sendto(b"\x00", (f"{sub}.{host_id}", 9))
                    except OSError:
                        pass
        finally:
            sock.close()

    await loop.run_in_executor(None, _poke)
    await asyncio.sleep(0.45)


async def scan_devices(livebox_raw: dict[str, Any] | None = None) -> dict[str, Any]:
    """Scan local ARP tables across all active subnets, merge Livebox hosts, and resolve OUI + randomized MACs."""
    ts = time.time()
    # Refresh ARP cache on both Livebox (192.168.1.x) and Nest Wifi Pro (192.168.86.x)
    await _populate_arp_cache(["192.168.1", "192.168.86"])
    arp_out, mdns_map = await asyncio.gather(
        _run_cmd_timed(["/usr/sbin/arp", "-an"], timeout_s=3.0),
        _browse_mdns(timeout_s=2.0),
    )

    devices_by_mac: dict[str, dict[str, Any]] = {}
    loop = asyncio.get_running_loop()

    for line in arp_out.splitlines():
        m = ARP_LINE_RE.match(line.strip())
        if not m:
            continue
        raw_host, ip, raw_mac, iface = m.groups()
        if raw_mac.lower() in ("ff:ff:ff:ff:ff:ff", "(incomplete)"):
            continue
        if ip.startswith("224.") or ip.startswith("239.") or ip.endswith(".255") or ip.startswith("169.254."):
            continue

        mac = normalize_mac(raw_mac)
        # Skip multicast MACs (LSB of first byte = 1)
        try:
            if int(mac[:2], 16) & 0x01:
                continue
        except ValueError:
            continue

        vendor, randomized = lookup_vendor(mac)
        subnet = ".".join(ip.split(".")[:3]) + ".0/24"
        hostname = "" if raw_host == "?" else raw_host
        # Filter out misleading corp reverse-DNS on 192.168.1.1
        if "corp.google.com" in hostname and ip == "192.168.1.1":
            hostname = "Orange Livebox 5 (Gateway)"
        elif ip == "192.168.86.1" and not hostname:
            hostname = "Nest Wifi Pro (Entryway Gateway)"

        if not hostname:
            rev = await loop.run_in_executor(None, _reverse_dns, ip)
            if rev and "corp.google.com" not in rev:
                hostname = rev

        devices_by_mac[mac] = {
            "ts": ts,
            "mac": mac,
            "ip": ip,
            "subnet": subnet,
            "hostname": hostname,
            "vendor": vendor,
            "is_randomized_mac": randomized,
            "mdns_services": [],
            "iface": iface,
        }

    # Merge authenticated Livebox Hosts table if available
    if livebox_raw and isinstance(livebox_raw.get("hosts"), list):
        for h in livebox_raw["hosts"]:
            if not isinstance(h, dict):
                continue
            phys = h.get("PhysAddress", "")
            if not phys:
                continue
            mac = normalize_mac(phys)
            vendor, randomized = lookup_vendor(mac)
            ip = str(h.get("IPAddress", ""))
            name = str(h.get("HostName") or h.get("Name") or "")
            if mac in devices_by_mac:
                if name and not devices_by_mac[mac]["hostname"]:
                    devices_by_mac[mac]["hostname"] = name
                if ip and not devices_by_mac[mac]["ip"]:
                    devices_by_mac[mac]["ip"] = ip
            else:
                devices_by_mac[mac] = {
                    "ts": ts,
                    "mac": mac,
                    "ip": ip,
                    "subnet": "192.168.1.0/24" if ip.startswith("192.168.1.") else "",
                    "hostname": name,
                    "vendor": vendor,
                    "is_randomized_mac": randomized,
                    "mdns_services": [f"Livebox ({h.get('InterfaceType', 'LAN')})"],
                }

    # Attach mDNS instance hints where name matches hostname or vendor
    for dev in devices_by_mac.values():
        matched: list[str] = list(dev.get("mdns_services", []))
        h_lower = dev["hostname"].lower()
        for inst, svc_list in mdns_map.items():
            if h_lower and (inst.lower() in h_lower or h_lower.split(".")[0] in inst.lower()):
                matched.extend(f"{s}: {inst}" for s in svc_list)
        dev["mdns_services"] = sorted(set(matched))

    return {
        "ts": ts,
        "devices": list(devices_by_mac.values()),
        "mdns_instances": mdns_map,
    }
