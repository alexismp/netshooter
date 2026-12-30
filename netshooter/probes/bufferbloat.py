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
"""macOS networkQuality runner for periodic and on-demand bufferbloat / RPM measurements."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any


async def run_bufferbloat_test(iface: str = "en8", timeout_s: float = 45.0) -> dict[str, Any] | None:
    """Run macOS `networkQuality -c -I <iface>` and parse throughput + idle/loaded responsiveness."""
    ts = time.time()
    cmd = ["/usr/bin/networkQuality", "-c"]
    if iface:
        cmd.extend(["-I", iface])

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
        raw_text = out_b.decode("utf-8", errors="replace").strip()
        if not raw_text:
            return None
        data = json.loads(raw_text)
    except Exception:
        return None

    dl_bps = data.get("dl_throughput")
    ul_bps = data.get("ul_throughput")
    idle_ms = data.get("base_rtt")
    rpm = data.get("responsiveness")
    loaded_ms = round(60000.0 / rpm, 2) if isinstance(rpm, (int, float)) and rpm > 0 else None

    if rpm is None:
        rating = "Unknown"
    elif rpm >= 1000:
        rating = "High"
    elif rpm >= 300:
        rating = "Medium"
    else:
        rating = "Low"

    return {
        "ts": ts,
        "iface": iface or data.get("interface_name", "default"),
        "down_mbps": round(dl_bps / 1_000_000.0, 2) if isinstance(dl_bps, (int, float)) else None,
        "up_mbps": round(ul_bps / 1_000_000.0, 2) if isinstance(ul_bps, (int, float)) else None,
        "idle_ms": round(float(idle_ms), 2) if isinstance(idle_ms, (int, float)) else None,
        "loaded_ms": loaded_ms,
        "rpm": int(round(rpm)) if isinstance(rpm, (int, float)) else None,
        "transport_loaded_ms": None,
        "rating": rating,
        "raw_json": json.dumps(data),
    }
