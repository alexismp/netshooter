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
"""Unit tests for SQLite WAL schema, time-series bucketing, incidents, and device upserts."""

from __future__ import annotations

import time
from pathlib import Path

from netshooter.db import Database


def test_db_probes_incidents_and_devices(tmp_path: Path) -> None:
    db = Database(tmp_path / "test.db")
    now = time.time()

    db.insert_probe_samples(
        [
            {
                "ts": now - 4,
                "target": "192.168.1.1",
                "label": "livebox_lan",
                "protocol": "icmp",
                "iface": "en8",
                "ip_version": 4,
                "rtt_ms": 0.8,
                "jitter_ms": 0.1,
                "lost": 0,
                "error": "",
            },
            {
                "ts": now - 2,
                "target": "stun.l.google.com:19302",
                "label": "meet_stun_udp",
                "protocol": "udp_stun",
                "iface": "default",
                "ip_version": 4,
                "rtt_ms": 14.5,
                "jitter_ms": 1.2,
                "lost": 0,
                "error": "",
            },
        ]
    )

    series = db.query_probe_series(since_ts=now - 60, until_ts=now + 10, bucket_s=10)
    assert "livebox_lan" in series
    assert "meet_stun_udp" in series
    assert series["livebox_lan"][0]["avg_rtt"] == 0.8

    inc_id = db.insert_incident("meet_glitch", "Meet froze", auto_diagnosis="STUN spike")
    assert inc_id > 0
    incidents = db.get_incidents(since_ts=now - 60)
    assert len(incidents) == 1
    assert incidents[0]["note"] == "Meet froze"

    chg_id = db.insert_config_change("mac", "Disabled Wi-Fi while docked")
    assert chg_id > 0
    assert len(db.get_config_changes()) == 1

    db.upsert_device(
        {
            "ts": now,
            "mac": "64:e8:33:e9:23:8c",
            "ip": "192.168.86.37",
            "subnet": "192.168.86.0/24",
            "hostname": "",
            "vendor": "Espressif Inc.",
            "is_randomized_mac": False,
            "mdns_services": ["Web / IoT Interface"],
        }
    )
    assert db.update_device_label("64:e8:33:e9:23:8c", "Kitchen Smart Plug")
    devs = db.get_devices()
    assert len(devs) == 1
    assert devs[0]["user_label"] == "Kitchen Smart Plug"
