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
"""Google Nest Wifi Pro local status poller (http://192.168.86.1/api/v1/status)."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx


async def poll_nest_wifi(host: str = "192.168.86.1", timeout_s: float = 3.5) -> dict[str, Any]:
    """Fetch unauthenticated status JSON from the primary Nest Wifi Pro router."""
    ts = time.time()
    url = f"http://{host}/api/v1/status"
    try:
        async with httpx.AsyncClient(timeout=timeout_s) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        return {
            "ts": ts,
            "source": "nest",
            "online": 0,
            "uptime_s": None,
            "firmware": "",
            "update_channel": "",
            "wan_ip": "",
            "lan_link": None,
            "mesh_channel": "",
            "gpon_state": "",
            "gpon_rx_dbm": None,
            "gpon_tx_dbm": None,
            "wifi_24_channel": "",
            "wifi_5_channel": "",
            "dmz_ip": "",
            "raw_json": json.dumps({"error": str(exc), "url": url}),
        }

    system = data.get("system", {})
    software = data.get("software", {})
    wan = data.get("wan", {})
    mesh = data.get("meshInfo", {})

    return {
        "ts": ts,
        "source": "nest",
        "online": 1 if wan.get("online") else 0,
        "uptime_s": system.get("uptime"),
        "firmware": str(software.get("softwareVersion", "")),
        "update_channel": str(software.get("updateChannel", "")),
        "wan_ip": str(wan.get("localIpAddress", "")),
        "lan_link": 1 if system.get("lan0Link") else 0,
        "mesh_channel": str(mesh.get("mesh-channel", "")),
        "gpon_state": "",
        "gpon_rx_dbm": None,
        "gpon_tx_dbm": None,
        "wifi_24_channel": "",
        "wifi_5_channel": "",
        "dmz_ip": "",
        "raw_json": json.dumps(data),
    }
