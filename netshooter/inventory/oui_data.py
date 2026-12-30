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
"""Compact IEEE OUI vendor lookup covering home networking, Apple, Google/Nest, IoT/Espressif, and French ISP gear."""

from __future__ import annotations

from netshooter.probes.mac_telemetry import is_randomized_mac

# Normalized lowercase "aa:bb:cc" -> Vendor Name
OUI_TABLE: dict[str, str] = {
    # Orange / Sagemcom / Livebox
    "30:93:bc": "Sagemcom / Orange Livebox",
    "cc:2d:1b": "Sagemcom / Orange",
    "dc:00:b0": "Sagemcom / Orange",
    "e8:ad:a6": "Sagemcom / Orange",
    "7c:03:d8": "Sagemcom / Orange",
    # Google / Nest Wifi Pro / Nest Cams / Pixel / Cast
    "dc:e5:5b": "Google (Nest Wifi / Home)",
    "f4:f5:d8": "Google (Nest / Cast)",
    "f4:f5:e8": "Google (Nest / Cast)",
    "54:60:09": "Google (Nest / Cast)",
    "48:d6:d5": "Google (Nest / Home)",
    "d4:f5:47": "Google (Nest / Pixel)",
    "a4:77:33": "Google (Nest / Cast)",
    "18:b4:30": "Nest Labs (Camera / Thermostat)",
    "64:16:66": "Nest Labs (Camera / Protect)",
    "30:fd:38": "Google LLC",
    "3c:5a:b4": "Google LLC",
    "e4:f0:42": "Google LLC",
    "70:3a:cb": "Google LLC",
    "94:eb:2c": "Google LLC",
    "d8:6c:63": "Google LLC",
    "20:df:b9": "Google LLC",
    "ac:67:84": "Google LLC (Nest / Home)",
    "bc:df:58": "Google LLC (Nest / Home)",
    "d8:8c:79": "Google LLC (Nest Cam / Home)",
    # Ajax / Frisquet / Lenovo / Motorola
    "9c:75:6e": "Ajax Systems (Alarm)",
    "80:1f:12": "Microchip Technology (Thermostat Frisquet / IoT)",
    "40:a1:08": "Lenovo / Motorola (Smart Clock)",
    # Espressif (ESP32 / ESP8266 smart plugs, appliances, sensors)
    "64:e8:33": "Espressif Inc. (ESP32/ESP8266 IoT)",
    "90:e5:b1": "Espressif Inc. (ESP32/ESP8266 IoT)",
    "24:6f:28": "Espressif Inc. (ESP32/ESP8266 IoT)",
    "30:ae:a4": "Espressif Inc. (ESP32/ESP8266 IoT)",
    "84:cc:a8": "Espressif Inc. (ESP32/ESP8266 IoT)",
    "a4:cf:12": "Espressif Inc. (ESP32/ESP8266 IoT)",
    "c8:2b:96": "Espressif Inc. (ESP32/ESP8266 IoT)",
    "ec:fa:bc": "Espressif Inc. (ESP32/ESP8266 IoT)",
    "7c:9e:bd": "Espressif Inc. (ESP32/ESP8266 IoT)",
    "40:22:d8": "Espressif Inc. (ESP32/ESP8266 IoT)",
    "dc:54:75": "Espressif Inc. (ESP32/ESP8266 IoT)",
    "b8:d6:1a": "Espressif Inc. (ESP32/ESP8266 IoT)",
    # Apple
    "68:5e:dd": "Apple, Inc.",
    "84:2f:57": "Apple, Inc.",
    "ac:de:48": "Apple, Inc.",
    "3c:22:fb": "Apple, Inc.",
    "a4:83:e7": "Apple, Inc.",
    "f0:18:98": "Apple, Inc.",
    "14:7d:da": "Apple, Inc.",
    "dc:a9:04": "Apple, Inc.",
    "8c:85:90": "Apple, Inc.",
    "b8:e8:56": "Apple, Inc.",
    "bc:d0:74": "Apple, Inc.",
    "38:f9:d3": "Apple, Inc.",
    # USB Ethernet / Adapters
    "a0:ce:c8": "CE LINK / Realtek USB Ethernet",
    "ac:91:a1": "Realtek / USB Ethernet",
    "00:e0:4c": "Realtek Semiconductor",
    "00:0e:c6": "ASIX Electronics (USB Ethernet)",
    # HP Printers
    "50:65:f3": "HP Inc. (Printer)",
    "3c:d9:2b": "HP Inc.",
    "b4:b5:2f": "HP Inc.",
    "a0:d3:c1": "HP Inc.",
    # Smart Home / Appliances / Alarms
    "00:17:88": "Philips Hue (Signify)",
    "ec:b5:fa": "Philips Hue (Signify)",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "d8:3a:dd": "Raspberry Pi",
    "70:ee:50": "Netatmo",
    "00:1a:22": "eQ-3 / Homematic",
    "58:2b:db": "Ajax Systems",
    "c4:4f:33": "Espressif / Smart Plug",
    "68:c6:3a": "Espressif / Smart Plug",
    "00:04:20": "Logitech",
    "b4:e6:2d": "Espressif / IoT",
    "10:52:1c": "Espressif / IoT",
    "d8:f1:5b": "Espressif / IoT",
    "48:3f:da": "Espressif / IoT",
    "50:02:91": "Espressif / IoT",
    "e0:98:06": "Espressif / IoT",
    "34:94:54": "Espressif / IoT",
    # Samsung / Lenovo / Sonos / Tuya / Shelly
    "b8:e9:37": "Sonos, Inc.",
    "5c:aa:fd": "Sonos, Inc.",
    "78:28:ca": "Sonos, Inc.",
    "94:9f:3e": "Sonos, Inc.",
    "44:07:0b": "Google LLC (Lenovo/Nest)",
    "ac:15:a2": "TP-Link",
    "50:c7:bf": "TP-Link",
    "b0:be:76": "TP-Link",
    "e8:68:e7": "Shelly / Espressif",
    "cc:50:e3": "Shelly / Espressif",
    "00:26:ab": "Seiko Epson",
    "d0:73:d5": "LIFX",
    "c8:69:cd": "Apple, Inc.",
}


def normalize_mac(mac: str) -> str:
    """Normalize a MAC like `a:b:c:d:e:f` or `AA-BB-...` into `0a:0b:0c:0d:0e:0f`."""
    parts = mac.strip().lower().replace("-", ":").split(":")
    if len(parts) != 6:
        return mac.strip().lower()
    return ":".join(p.zfill(2) for p in parts)


def lookup_vendor(mac: str) -> tuple[str, bool]:
    """Return `(vendor_name, is_randomized)` for a given MAC address."""
    norm = normalize_mac(mac)
    randomized = is_randomized_mac(norm)
    if randomized:
        return "Randomized / Private Wi-Fi Address (Apple/Android)", True
    prefix = norm[:8]
    vendor = OUI_TABLE.get(prefix, "Unknown Vendor")
    return vendor, False
