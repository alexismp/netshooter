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
"""Configuration and runtime settings for NetShooter."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


@dataclass
class Settings:
    project_root: Path = PROJECT_ROOT
    data_dir: Path = field(default_factory=lambda: PROJECT_ROOT / "data")
    db_path: Path = field(default_factory=lambda: PROJECT_ROOT / "data" / "netshooter.db")

    livebox_host: str = field(default_factory=lambda: os.getenv("LIVEBOX_HOST", "192.168.1.1"))
    livebox_user: str = field(default_factory=lambda: os.getenv("LIVEBOX_USER", "admin"))
    livebox_password: str = field(default_factory=lambda: os.getenv("LIVEBOX_PASSWORD", ""))

    nest_host: str = field(default_factory=lambda: os.getenv("NEST_HOST", "192.168.86.1"))

    server_host: str = field(default_factory=lambda: os.getenv("NETSHOOTER_HOST", "0.0.0.0"))
    server_port: int = field(default_factory=lambda: int(os.getenv("NETSHOOTER_PORT", "8765")))

    eth_iface: str = field(default_factory=lambda: os.getenv("NETSHOOTER_ETH_IFACE", ""))
    wifi_iface: str = field(default_factory=lambda: os.getenv("NETSHOOTER_WIFI_IFACE", "en0"))

    # Probe targets (each isolates a specific layer of the path)
    isp_hop_ip: str = field(default_factory=lambda: os.getenv("NETSHOOTER_ISP_HOP", "80.15.225.17"))
    ipv4_target: str = "8.8.8.8"
    ipv4_alt_target: str = "1.1.1.1"
    ipv6_target: str = "2001:4860:4860::8888"
    stun_host: str = "stun.l.google.com"
    stun_port: int = 19302

    # Probe intervals (seconds)
    fast_probe_interval_s: float = 2.0
    dns_probe_interval_s: float = 15.0
    mac_telemetry_interval_s: float = 15.0
    router_poll_interval_s: float = 30.0
    device_scan_interval_s: float = 180.0
    bufferbloat_interval_s: float = 1800.0  # Every 30 minutes

    # Anomaly detection thresholds
    gateway_high_rtt_ms: float = 5.0
    internet_high_rtt_ms: float = 45.0
    stun_high_rtt_ms: float = 65.0
    dns_slow_ms: float = 80.0
    anomaly_loss_window_count: int = 3

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)


def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_dirs()
    return settings
