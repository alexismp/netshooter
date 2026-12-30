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
"""Unit tests for the health audit rule engine and RF channel overlap analyzer."""

from __future__ import annotations

from netshooter.audit.health_audit import analyze_channel_overlaps, run_health_audit


def test_channel_overlap_detection() -> None:
    aps = [
        {"ssid": "Nest 2.4", "band": "2.4GHz", "channel": 1, "width_mhz": 20, "rssi_dbm": -55},
        {"ssid": "Livebox 2.4", "band": "2.4GHz", "channel": 1, "width_mhz": 20, "rssi_dbm": -62},
        {"ssid": "Nest 5G", "band": "5GHz", "channel": 36, "width_mhz": 80, "rssi_dbm": -60},
        {"ssid": "Livebox 5G", "band": "5GHz", "channel": 112, "width_mhz": 80, "rssi_dbm": -58},
        {"ssid": "Nest 6G", "band": "6GHz", "channel": 37, "width_mhz": 160, "rssi_dbm": -74},
    ]
    res = analyze_channel_overlaps(aps)
    assert res["overlap_count"] == 1
    assert res["overlaps"][0]["band"] == "2.4GHz"
    assert res["overlaps"][0]["ch_a"] == 1


def test_audit_flags_dual_homing_and_double_nat() -> None:
    interfaces = [
        {"iface": "en8", "role": "ethernet", "link_up": 1, "ipv4": "192.168.1.19", "default_gw": "192.168.1.1", "dual_homed": 1},
        {"iface": "en0", "role": "wifi", "link_up": 1, "ipv4": "192.168.86.169", "default_gw": "192.168.86.1", "is_randomized_mac": 1, "mac": "22:b6:1a:ad:86:7f", "dual_homed": 1},
    ]
    routers = {
        "nest": {"wan_ip": "192.168.1.11", "lan_link": 0, "mesh_channel": "37", "firmware": "3.78.561416", "update_channel": "beta-channel"},
        "livebox": {"gpon_state": "O5_Operation", "firmware": "SGFI", "dmz_ip": ""},
    }
    probes = [
        {"label": "livebox_lan", "avg_rtt": 4.5, "max_rtt": 22.0, "loss_pct": 0.0},
        {"label": "meet_stun_udp", "avg_rtt": 18.0, "max_rtt": 22.0, "avg_jitter": 2.0, "loss_pct": 0.0},
    ]
    audit = run_health_audit(interfaces, routers, probes, [], [], [])
    ids = {f["id"] for f in audit["findings"]}
    assert "mac_dual_homed" in ids
    assert "eth_gateway_jitter" in ids
    assert "nest_double_nat_no_dmz" in ids
    assert audit["score"] < 70
