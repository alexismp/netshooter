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
"""Unit tests for IEEE OUI fingerprinting and randomized MAC detection."""

from __future__ import annotations

from netshooter.inventory.oui_data import lookup_vendor, normalize_mac
from netshooter.probes.mac_telemetry import is_randomized_mac


def test_randomized_mac_detection() -> None:
    # Active en0 randomized MAC observed on alexismp-mac
    assert is_randomized_mac("22:b6:1a:ad:86:7f") is True
    vendor, rand = lookup_vendor("22:b6:1a:ad:86:7f")
    assert rand is True
    assert "Randomized" in vendor

    # Real hardware MACs observed on Livebox + Nest Wifi Pro LAN
    assert is_randomized_mac("30:93:bc:2c:fd:b0") is False
    assert is_randomized_mac("64:e8:33:e9:23:8c") is False
    assert is_randomized_mac("90:e5:b1:47:28:38") is False

    v1, r1 = lookup_vendor("64:e8:33:e9:23:8c")
    assert r1 is False
    assert "Espressif" in v1

    v2, r2 = lookup_vendor("90:e5:b1:47:28:38")
    assert r2 is False
    assert "Espressif" in v2

    v3, r3 = lookup_vendor("68:5e:dd:7c:ce:58")
    assert r3 is False
    assert "Apple" in v3

    assert normalize_mac("a:b:c:d:e:f") == "0a:0b:0c:0d:0e:0f"
