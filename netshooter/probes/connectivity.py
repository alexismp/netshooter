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
"""Multi-layer connectivity probes: ICMP per-interface, IPv6, and RFC 5389 STUN UDP (Google Meet path)."""

from __future__ import annotations

import asyncio
import os
import re
import socket
import struct
import time
from typing import Any

PING_TIME_RE = re.compile(r"time=([0-9]+(?:\.[0-9]+)?)\s*ms")


def _build_stun_binding_request() -> tuple[bytes, bytes]:
    """Build a minimal RFC 5389 STUN Binding Request (20 bytes)."""
    msg_type = 0x0001  # Binding Request
    msg_len = 0
    magic_cookie = 0x2112A442
    tx_id = os.urandom(12)
    header = struct.pack("!HHI12s", msg_type, msg_len, magic_cookie, tx_id)
    return header, tx_id


async def probe_stun_udp(host: str = "stun.l.google.com", port: int = 19302, timeout_s: float = 1.5) -> dict[str, Any]:
    """Send a UDP STUN Binding Request to test WebRTC / Google Meet UDP path latency and loss."""
    ts = time.time()
    req, tx_id = _build_stun_binding_request()

    loop = asyncio.get_running_loop()

    def _do_stun() -> tuple[float | None, str]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout_s)
        try:
            # Resolve host before timing so we measure pure UDP STUN transport RTT (DNS is measured separately)
            ip = socket.gethostbyname(host)
            t0 = time.perf_counter()
            sock.sendto(req, (ip, port))
            data, _ = sock.recvfrom(512)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if len(data) >= 20 and data[8:20] == tx_id:
                return round(elapsed_ms, 2), ""
            return None, "invalid_stun_response"
        except socket.timeout:
            return None, "timeout"
        except OSError as exc:
            return None, str(exc)
        finally:
            sock.close()

    rtt_ms, err = await loop.run_in_executor(None, _do_stun)
    return {
        "ts": ts,
        "target": f"{host}:{port}",
        "label": "meet_stun_udp",
        "protocol": "udp_stun",
        "iface": "default",
        "ip_version": 4,
        "rtt_ms": rtt_ms,
        "jitter_ms": None,
        "lost": 1 if rtt_ms is None else 0,
        "error": err,
    }


async def probe_icmp(
    target: str,
    label: str,
    ip_version: int = 4,
    source_ip: str = "",
    iface: str = "",
    timeout_s: float = 1.2,
) -> dict[str, Any]:
    """Run a single non-blocking ICMP ping on macOS, optionally bound to a source IP."""
    ts = time.time()
    if ip_version == 6:
        cmd = ["/sbin/ping6", "-c", "1", "-n", target]
        if iface:
            cmd = ["/sbin/ping6", "-c", "1", "-n", "-I", iface, target]
    else:
        timeout_ms = str(int(timeout_s * 1000))
        cmd = ["/sbin/ping", "-c", "1", "-n", "-W", timeout_ms]
        if source_ip:
            cmd.extend(["-S", source_ip])
        cmd.append(target)

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_s + 0.8)
        stdout = stdout_b.decode("utf-8", errors="replace")
        stderr = stderr_b.decode("utf-8", errors="replace").strip()
        m = PING_TIME_RE.search(stdout)
        if proc.returncode == 0 and m:
            rtt = round(float(m.group(1)), 2)
            return {
                "ts": ts,
                "target": target,
                "label": label,
                "protocol": "icmp",
                "iface": iface or "default",
                "ip_version": ip_version,
                "rtt_ms": rtt,
                "jitter_ms": None,
                "lost": 0,
                "error": "",
            }
        return {
            "ts": ts,
            "target": target,
            "label": label,
            "protocol": "icmp",
            "iface": iface or "default",
            "ip_version": ip_version,
            "rtt_ms": None,
            "jitter_ms": None,
            "lost": 1,
            "error": stderr or "timeout",
        }
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except Exception:
            pass
        return {
            "ts": ts,
            "target": target,
            "label": label,
            "protocol": "icmp",
            "iface": iface or "default",
            "ip_version": ip_version,
            "rtt_ms": None,
            "jitter_ms": None,
            "lost": 1,
            "error": "timeout",
        }
    except Exception as exc:
        return {
            "ts": ts,
            "target": target,
            "label": label,
            "protocol": "icmp",
            "iface": iface or "default",
            "ip_version": ip_version,
            "rtt_ms": None,
            "jitter_ms": None,
            "lost": 1,
            "error": str(exc),
        }


class JitterTracker:
    """Computes inter-sample jitter |RTT_n - RTT_{n-1}| and detects anomalous bursts."""

    def __init__(self) -> None:
        self._last_rtt: dict[str, float] = {}
        self._recent_loss: dict[str, list[int]] = {}
        self._last_auto_incident_ts: float = 0.0
        self._last_tick_ts: float = 0.0
        self._wake_cooldown_until: float = 0.0

    def enrich(self, samples: list[dict[str, Any]]) -> list[dict[str, Any]]:
        now = time.time()
        # Suppress false anomalies immediately after macOS wakes from sleep (gap > 15s)
        if self._last_tick_ts and (now - self._last_tick_ts) > 15.0:
            self._wake_cooldown_until = now + 12.0
            self._recent_loss.clear()
        self._last_tick_ts = now

        for s in samples:
            key = s["label"]
            rtt = s["rtt_ms"]
            if rtt is not None:
                prev = self._last_rtt.get(key)
                s["jitter_ms"] = round(abs(rtt - prev), 2) if prev is not None else 0.0
                self._last_rtt[key] = rtt
            else:
                s["jitter_ms"] = None

            hist = self._recent_loss.setdefault(key, [])
            hist.append(int(s["lost"]))
            if len(hist) > 10:
                del hist[:-10]
        return samples

    def evaluate_anomaly(self, samples: list[dict[str, Any]], cooldown_s: float = 90.0) -> dict[str, Any] | None:
        """Detect correlated loss/jitter anomalies and localize the failing network layer."""
        now = time.time()
        if now < self._wake_cooldown_until:
            return None
        if now - self._last_auto_incident_ts < cooldown_s:
            return None

        by_label = {s["label"]: s for s in samples}
        failing = []
        for label, hist in self._recent_loss.items():
            # Trigger on >=3 lost packets in last 5 probes
            if len(hist) >= 3 and sum(hist[-5:]) >= 3:
                failing.append(label)

        # Trigger on real noticeable latency spikes (not harmless 25-40ms Livebox ICMP blips)
        stun = by_label.get("meet_stun_udp")
        ew = by_label.get("entryway_lan")
        lb = by_label.get("livebox_lan")
        high_jitter = bool(
            (stun and stun["rtt_ms"] is not None and stun["rtt_ms"] > 100.0)
            or (ew and ew["rtt_ms"] is not None and ew["rtt_ms"] > 25.0)
            or (lb and lb["rtt_ms"] is not None and lb["rtt_ms"] > 80.0)
        )

        if not failing and not high_jitter:
            return None

        diagnosis = diagnose_layer(by_label, failing)
        self._last_auto_incident_ts = now
        severity = "critical" if failing else "warning"
        return {
            "category": "auto_anomaly",
            "source": "auto",
            "severity": severity,
            "note": f"Auto-detected anomaly: {', '.join(failing) if failing else 'high latency/jitter spike'}",
            "auto_diagnosis": diagnosis,
            "snapshot": {"samples": samples, "failing_labels": failing},
        }


def diagnose_layer(by_label: dict[str, dict[str, Any]], failing: list[str]) -> str:
    """Attribute connectivity issues to the exact hop along the network path."""
    ew_bad = "entryway_lan" in failing or (
        "entryway_lan" in by_label
        and by_label["entryway_lan"].get("rtt_ms") is not None
        and by_label["entryway_lan"]["rtt_ms"] > 25.0
    )
    lb_bad = "livebox_lan" in failing or (
        "livebox_lan" in by_label
        and by_label["livebox_lan"].get("rtt_ms") is not None
        and by_label["livebox_lan"]["rtt_ms"] > 80.0
    )
    nest_bad = "nest_wifi" in failing
    isp_bad = "orange_isp_hop" in failing
    v4_bad = "internet_ipv4" in failing
    v6_bad = "internet_ipv6" in failing
    stun_bad = "meet_stun_udp" in failing or (
        "meet_stun_udp" in by_label
        and by_label["meet_stun_udp"].get("rtt_ms") is not None
        and by_label["meet_stun_udp"]["rtt_ms"] > 100.0
    )

    if ew_bad:
        return (
            "Local Ethernet hop to Entryway Wifi (192.168.86.1) degraded. "
            "Check Mac Ethernet adapter, cable, or saturation on the 100 Mbps link."
        )
    if lb_bad:
        return (
            "Livebox 5 hop (192.168.1.1) spiked >80 ms while Entryway LAN stayed clean. "
            "Likely Livebox 5 upload queue / bufferbloat or CPU burst."
        )
    if isp_bad and v4_bad:
        return (
            "Local Livebox 5 LAN stayed healthy, but Orange first-hop (80.15.225.17) and internet dropped. "
            "Issue is on the Orange GPON fiber line, ONT, or Livebox 5 WAN."
        )
    if v6_bad and not v4_bad:
        return (
            "IPv6 internet (2001:4860:4860::8888) failed while IPv4 stayed healthy. "
            "Orange IPv6 routing/RA glitch — this causes intermittent pauses in dual-stack apps like Chrome/Meet."
        )
    if stun_bad and not v4_bad:
        return (
            "Google Meet STUN UDP path (stun.l.google.com:19302) degraded while ICMP stayed clean. "
            "Likely UDP NAT/firewall hiccup, bufferbloat, or dual-homed ICE candidate switching (en8 + en0)."
        )
    if nest_bad and not lb_bad:
        return (
            "Nest Wifi Pro wireless hop (192.168.86.1) dropped while wired Livebox 5 stayed healthy. "
            "Issue is isolated to Wi-Fi RF interference, 6 GHz mesh backhaul, or Nest Wifi Pro node."
        )
    if v4_bad:
        return "Upstream internet reachability degraded beyond Livebox 5 LAN."
    return "Transient latency/jitter anomaly recorded; inspect surrounding samples on the timeline."
