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
"""Async multi-day monitoring daemon orchestrating all NetShooter probes and WebSocket broadcasts."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any

from netshooter.config import Settings
from netshooter.db import Database
from netshooter.inventory.scanner import scan_devices
from netshooter.probes.connectivity import JitterTracker, diagnose_layer, probe_icmp, probe_stun_udp
from netshooter.probes.dns_probe import run_dns_probes
from netshooter.probes.livebox_poller import poll_livebox
from netshooter.probes.mac_telemetry import collect_mac_telemetry
from netshooter.probes.nest_poller import poll_nest_wifi

logger = logging.getLogger("netshooter.monitor")


class NetShooterDaemon:
    """Runs continuous multi-day telemetry collection without disrupting active calls."""

    def __init__(self, settings: Settings, db: Database) -> None:
        self.settings = settings
        self.db = db
        self.jitter = JitterTracker()
        self._tasks: list[asyncio.Task[Any]] = []
        self._stop = asyncio.Event()
        self._ws_clients: set[asyncio.Queue[dict[str, Any]]] = set()

        # Live cached state for low-latency probes and UI
        self.eth_iface: str = settings.eth_iface
        self.eth_ip: str = ""
        self.wifi_iface: str = settings.wifi_iface
        self.wifi_ip: str = ""
        self.has_ipv6: bool = False
        self.last_nest_uptime: int | None = None
        self.last_livebox_raw: dict[str, Any] = {}
        self.last_rf_aps: list[dict[str, Any]] = []
        self.latest_fast_samples: list[dict[str, Any]] = []

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=64)
        self._ws_clients.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._ws_clients.discard(q)

    def _broadcast(self, event: dict[str, Any]) -> None:
        for q in list(self._ws_clients):
            try:
                if q.full():
                    q.get_nowait()
                q.put_nowait(event)
            except Exception:
                pass

    def get_livebox_password(self) -> str:
        return self.db.get_kv("livebox_password") or self.settings.livebox_password

    async def start(self) -> None:
        self._stop.clear()
        # Run initial synchronous discovery pass before starting periodic loops
        await self._collect_mac(include_wifi_scan=True)
        await self._poll_routers()
        await self._scan_devices()

        self._tasks = [
            asyncio.create_task(self._loop_fast_probes(), name="fast_probes"),
            asyncio.create_task(self._loop_dns(), name="dns_probes"),
            asyncio.create_task(self._loop_mac(), name="mac_telemetry"),
            asyncio.create_task(self._loop_routers(), name="router_poll"),
            asyncio.create_task(self._loop_devices(), name="device_scan"),
        ]
        logger.info("NetShooterDaemon started with %d background loops", len(self._tasks))

    async def stop(self) -> None:
        self._stop.set()
        for t in self._tasks:
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

    async def _collect_mac(self, include_wifi_scan: bool = False) -> dict[str, Any]:
        info = await collect_mac_telemetry(
            preferred_eth=self.settings.eth_iface,
            wifi_iface=self.settings.wifi_iface,
            include_wifi_scan=include_wifi_scan,
        )
        self.eth_iface = info["eth_iface"]
        self.eth_ip = info["eth_ip"]
        self.wifi_iface = info["wifi_iface"]
        self.wifi_ip = info["wifi_ip"]
        self.has_ipv6 = any(bool(s.get("ipv6", "").startswith("2")) for s in info["snapshots"])

        for snap in info["snapshots"]:
            self.db.insert_interface_snapshot(snap)

        if include_wifi_scan and info["rf"]["nearby_aps"]:
            self.last_rf_aps = info["rf"]["nearby_aps"]
            cur = info["rf"]["current"]
            self.db.insert_rf_survey(
                {
                    "ts": info["ts"],
                    "source": "mac",
                    "room": "Desk (alexismp-mac)",
                    "device_name": "alexismp-mac",
                    "connected_ssid": "Nest Wifi Pro",
                    "connected_bssid": "",
                    "node_label": "Auto (Mac Wi-Fi)",
                    "band": cur.get("band", ""),
                    "channel": cur.get("channel_num"),
                    "width_mhz": cur.get("width_mhz"),
                    "rssi_dbm": cur.get("rssi_dbm"),
                    "noise_dbm": cur.get("noise_dbm"),
                    "link_mbps": cur.get("tx_rate_mbps"),
                    "wifi_standard": cur.get("phy_mode", ""),
                    "lan_down_mbps": None,
                    "lan_up_mbps": None,
                    "lan_rtt_ms": None,
                    "lan_jitter_ms": None,
                    "lan_loss_pct": None,
                    "nearby_aps_json": json.dumps(info["rf"]["nearby_aps"]),
                    "notes": "Automated macOS CoreWLAN spectrum snapshot",
                }
            )
        return info

    async def _poll_routers(self) -> None:
        nest, livebox = await asyncio.gather(
            poll_nest_wifi(self.settings.nest_host),
            poll_livebox(
                host=self.settings.livebox_host,
                username=self.settings.livebox_user,
                password=self.get_livebox_password(),
            ),
        )
        # Detect silent Nest Wifi Pro reboot
        uptime = nest.get("uptime_s")
        if uptime is not None and self.last_nest_uptime is not None and uptime < self.last_nest_uptime - 60:
            self.db.insert_incident(
                category="drop",
                source="auto",
                severity="critical",
                note=f"Nest Wifi Pro reboot detected (uptime dropped from {self.last_nest_uptime}s to {uptime}s)",
                auto_diagnosis="Primary Nest Wifi Pro router (Entryway Wifi) rebooted or crashed.",
                snapshot={"nest": nest},
            )
        if uptime is not None:
            self.last_nest_uptime = uptime

        try:
            self.last_livebox_raw = json.loads(livebox.get("raw_json", "{}"))
        except json.JSONDecodeError:
            self.last_livebox_raw = {}

        self.db.insert_router_snapshot(nest)
        self.db.insert_router_snapshot(livebox)

    async def _scan_devices(self) -> dict[str, Any]:
        result = await scan_devices(livebox_raw=self.last_livebox_raw)
        for dev in result["devices"]:
            self.db.upsert_device(dev)
        return result

    async def _loop_fast_probes(self) -> None:
        while not self._stop.is_set():
            t0 = time.perf_counter()
            try:
                # Always probe Mac's actual wired Ethernet gateway (192.168.86.1 when behind Entryway, or 192.168.1.1 on Livebox)
                eth_gw = self.settings.nest_host if self.eth_ip.startswith("192.168.86.") else self.settings.livebox_host
                tasks = [
                    probe_icmp(
                        self.settings.livebox_host,
                        "livebox_lan",
                        ip_version=4,
                        source_ip=self.eth_ip,
                        iface=self.eth_iface or "default",
                    ),
                    probe_icmp(self.settings.isp_hop_ip, "orange_isp_hop", ip_version=4),
                    probe_icmp(self.settings.ipv4_target, "internet_ipv4", ip_version=4),
                    probe_icmp(self.settings.ipv4_alt_target, "internet_ipv4_cf", ip_version=4),
                    probe_stun_udp(self.settings.stun_host, self.settings.stun_port),
                ]
                if eth_gw == self.settings.nest_host and self.eth_ip:
                    tasks.append(
                        probe_icmp(
                            self.settings.nest_host,
                            "entryway_lan",
                            ip_version=4,
                            source_ip=self.eth_ip,
                            iface=self.eth_iface or "default",
                        )
                    )
                if self.wifi_ip:
                    tasks.append(
                        probe_icmp(
                            self.settings.nest_host,
                            "nest_wifi",
                            ip_version=4,
                            source_ip=self.wifi_ip,
                            iface=self.wifi_iface,
                        )
                    )
                if self.has_ipv6:
                    tasks.append(probe_icmp(self.settings.ipv6_target, "internet_ipv6", ip_version=6))

                samples = list(await asyncio.gather(*tasks))
                self.jitter.enrich(samples)
                self.db.insert_probe_samples(samples)
                self.latest_fast_samples = samples

                anomaly = self.jitter.evaluate_anomaly(samples)
                if anomaly:
                    inc_id = self.db.insert_incident(**anomaly)
                    self._broadcast({"type": "incident", "id": inc_id, **anomaly})

                self._broadcast({"type": "probes", "ts": time.time(), "samples": samples})
            except Exception as exc:
                logger.exception("Fast probe error: %s", exc)

            elapsed = time.perf_counter() - t0
            await asyncio.sleep(max(0.2, self.settings.fast_probe_interval_s - elapsed))

    async def _loop_dns(self) -> None:
        while not self._stop.is_set():
            try:
                dns_samples = await run_dns_probes(self.settings.livebox_host)
                self.jitter.enrich(dns_samples)
                self.db.insert_probe_samples(dns_samples)
                self._broadcast({"type": "dns", "ts": time.time(), "samples": dns_samples})
            except Exception as exc:
                logger.exception("DNS probe error: %s", exc)
            await asyncio.sleep(self.settings.dns_probe_interval_s)

    async def _loop_mac(self) -> None:
        tick = 0
        while not self._stop.is_set():
            await asyncio.sleep(self.settings.mac_telemetry_interval_s)
            tick += 1
            try:
                # Run heavier Wi-Fi spectrum scan every 40th tick (~10 min) so room walk-tests stay clean
                await self._collect_mac(include_wifi_scan=(tick % 40 == 0))
            except Exception as exc:
                logger.exception("Mac telemetry error: %s", exc)

    async def _loop_routers(self) -> None:
        while not self._stop.is_set():
            await asyncio.sleep(self.settings.router_poll_interval_s)
            try:
                await self._poll_routers()
            except Exception as exc:
                logger.exception("Router poll error: %s", exc)

    async def _loop_devices(self) -> None:
        while not self._stop.is_set():
            await asyncio.sleep(self.settings.device_scan_interval_s)
            try:
                await self._scan_devices()
            except Exception as exc:
                logger.exception("Device scan error: %s", exc)

    def create_user_incident(self, category: str, note: str) -> dict[str, Any]:
        """Record a user-triggered incident (e.g. 'Google Meet warning') with automatic layer diagnosis."""
        recent = self.db.get_recent_probe_summary(window_s=60.0)
        by_label = {p["label"]: p for p in recent}
        failing = [p["label"] for p in recent if (p.get("loss_pct") or 0) > 0.5]
        diagnosis = diagnose_layer(
            {k: {"rtt_ms": v.get("max_rtt"), "lost": 1 if k in failing else 0} for k, v in by_label.items()},
            failing,
        )
        interfaces = self.db.get_latest_interfaces()
        if any(i.get("dual_homed") for i in interfaces):
            diagnosis += " (Note: Mac was dual-homed on Ethernet + Wi-Fi during this incident!)"

        snapshot = {
            "recent_60s": recent,
            "latest_samples": self.latest_fast_samples,
            "interfaces": interfaces,
            "routers": self.db.get_latest_routers(),
        }
        inc_id = self.db.insert_incident(
            category=category,
            source="user",
            severity="critical" if category in ("meet_glitch", "drop") else "warning",
            note=note,
            auto_diagnosis=diagnosis,
            snapshot=snapshot,
        )
        payload = {
            "id": inc_id,
            "ts": time.time(),
            "category": category,
            "source": "user",
            "note": note,
            "auto_diagnosis": diagnosis,
        }
        self._broadcast({"type": "incident", **payload})
        return payload
