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
"""Orange Livebox 5 local sysbus JSON API poller (http://192.168.1.1/ws)."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

SAH_CONTENT_TYPE = "application/x-sah-ws-4-call+json"


async def _ws_call(
    client: httpx.AsyncClient,
    url: str,
    service: str,
    method: str,
    parameters: dict[str, Any] | None = None,
    context_id: str = "",
) -> dict[str, Any]:
    headers = {"Content-Type": SAH_CONTENT_TYPE}
    if context_id:
        headers["X-Context"] = context_id
        headers["Authorization"] = f"X-Sah {context_id}"
    payload = {"service": service, "method": method, "parameters": parameters or {}}
    resp = await client.post(url, json=payload, headers=headers)
    resp.raise_for_status()
    return resp.json()


async def poll_livebox(
    host: str = "192.168.1.1",
    username: str = "admin",
    password: str = "",
    timeout_s: float = 4.0,
) -> dict[str, Any]:
    """Poll Livebox 5 unauthenticated WAN/DeviceInfo + optional authenticated GPON/Wi-Fi/DMZ/Hosts."""
    ts = time.time()
    url = f"http://{host}/ws"
    raw: dict[str, Any] = {"authenticated": False}

    try:
        async with httpx.AsyncClient(timeout=timeout_s) as client:
            dev_info = await _ws_call(client, url, "DeviceInfo", "get")
            wan_status = await _ws_call(client, url, "NMC", "getWANStatus")
            raw["device_info"] = dev_info.get("status", {})
            raw["wan_status"] = wan_status.get("data", {})

            gpon_rx_dbm = None
            gpon_tx_dbm = None
            wifi_24_ch = ""
            wifi_5_ch = ""
            dmz_ip = ""
            uptime_s = None

            if password:
                try:
                    login_resp = await client.post(
                        url,
                        headers={
                            "Content-Type": SAH_CONTENT_TYPE,
                            "Authorization": "X-Sah-Login",
                        },
                        json={
                            "service": "sah.Device.Information",
                            "method": "createContext",
                            "parameters": {
                                "applicationName": "netshooter",
                                "username": username,
                                "password": password,
                            },
                        },
                    )
                    login_data = login_resp.json()
                    ctx_id = login_data.get("data", {}).get("contextID", "")
                    if ctx_id:
                        raw["authenticated"] = True
                        # Authenticated DeviceInfo includes UpTime
                        full_dev = await _ws_call(client, url, "DeviceInfo", "get", context_id=ctx_id)
                        full_status = full_dev.get("status", {})
                        raw["device_info"] = full_status
                        uptime_s = full_status.get("UpTime")

                        # GPON ONT optical power (dBm is often reported in 1/1000 dBm on Livebox 5)
                        try:
                            ont = await _ws_call(
                                client,
                                url,
                                "NeMo.Intf.veip0",
                                "getMIBs",
                                {"mibs": "gpon"},
                                context_id=ctx_id,
                            )
                            raw["gpon"] = ont
                            gpon_dict = ont.get("status", {}).get("gpon", {})
                            for v in gpon_dict.values():
                                if isinstance(v, dict):
                                    rx = v.get("SignalRxPower")
                                    tx = v.get("SignalTxPower")
                                    if isinstance(rx, (int, float)):
                                        gpon_rx_dbm = round(rx / 1000.0, 2) if abs(rx) > 100 else float(rx)
                                    if isinstance(tx, (int, float)):
                                        gpon_tx_dbm = round(tx / 1000.0, 2) if abs(tx) > 100 else float(tx)
                        except Exception as exc:
                            raw["gpon_error"] = str(exc)

                        # Wi-Fi channels
                        try:
                            wifi_mibs = await _ws_call(
                                client,
                                url,
                                "NeMo.Intf.lan",
                                "getMIBs",
                                {"mibs": "wlanradio"},
                                context_id=ctx_id,
                            )
                            raw["wifi_radios"] = wifi_mibs
                            radios = wifi_mibs.get("status", {}).get("wlanradio", {})
                            for rdata in radios.values():
                                if not isinstance(rdata, dict):
                                    continue
                                band = str(rdata.get("OperatingFrequencyBand", ""))
                                ch = str(rdata.get("Channel", ""))
                                enabled = rdata.get("Enable", True)
                                label = f"Ch {ch}" if enabled else "OFF"
                                if "2.4" in band:
                                    wifi_24_ch = label
                                elif "5" in band:
                                    wifi_5_ch = label
                        except Exception as exc:
                            raw["wifi_error"] = str(exc)

                        # DMZ config
                        try:
                            dmz = await _ws_call(client, url, "Firewall", "getDMZ", context_id=ctx_id)
                            raw["dmz"] = dmz
                            dmz_status = dmz.get("status", {})
                            for entry in dmz_status.values() if isinstance(dmz_status, dict) else []:
                                if isinstance(entry, dict) and entry.get("Enable"):
                                    dmz_ip = str(entry.get("DestinationIPAddress", ""))
                        except Exception as exc:
                            raw["dmz_error"] = str(exc)

                        # Hosts table
                        try:
                            hosts = await _ws_call(client, url, "Hosts", "getDevices", context_id=ctx_id)
                            raw["hosts"] = hosts.get("status", [])
                        except Exception as exc:
                            raw["hosts_error"] = str(exc)
                    else:
                        raw["auth_error"] = "Invalid Livebox credentials"
                except Exception as exc:
                    raw["auth_error"] = str(exc)

            wan_d = raw.get("wan_status", {})
            dev_d = raw.get("device_info", {})
            return {
                "ts": ts,
                "source": "livebox",
                "online": 1 if wan_d.get("WanState") == "up" else 0,
                "uptime_s": uptime_s,
                "firmware": str(dev_d.get("SoftwareVersion", "")),
                "update_channel": str(dev_d.get("ProductClass", "Livebox 5")),
                "wan_ip": str(wan_d.get("IPAddress", "")),
                "lan_link": 1 if wan_d.get("LinkState") == "up" else 0,
                "mesh_channel": "",
                "gpon_state": str(wan_d.get("GponState", "")),
                "gpon_rx_dbm": gpon_rx_dbm,
                "gpon_tx_dbm": gpon_tx_dbm,
                "wifi_24_channel": wifi_24_ch,
                "wifi_5_channel": wifi_5_ch,
                "dmz_ip": dmz_ip,
                "raw_json": json.dumps(raw),
            }
    except Exception as exc:
        return {
            "ts": ts,
            "source": "livebox",
            "online": 0,
            "uptime_s": None,
            "firmware": "",
            "update_channel": "",
            "wan_ip": "",
            "lan_link": None,
            "mesh_channel": "",
            "gpon_state": "unreachable",
            "gpon_rx_dbm": None,
            "gpon_tx_dbm": None,
            "wifi_24_channel": "",
            "wifi_5_channel": "",
            "dmz_ip": "",
            "raw_json": json.dumps({"error": str(exc), "url": url}),
        }
