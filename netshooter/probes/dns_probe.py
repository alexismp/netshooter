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
"""Direct UDP DNS latency probe comparing local ::1 resolver, Livebox 5, Google DNS, and Cloudflare."""

from __future__ import annotations

import asyncio
import os
import socket
import struct
import time
from typing import Any


def _build_dns_query(domain: str = "meet.google.com") -> tuple[bytes, int]:
    tx_id = int.from_bytes(os.urandom(2), "big")
    flags = 0x0100  # Standard query, recursion desired
    header = struct.pack("!HHHHHH", tx_id, flags, 1, 0, 0, 0)
    qname = b"".join(bytes([len(part)]) + part.encode("ascii") for part in domain.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # Type A, Class IN
    return header + question, tx_id


async def probe_dns_server(
    server_ip: str,
    label: str,
    domain: str = "meet.google.com",
    timeout_s: float = 1.5,
) -> dict[str, Any]:
    """Time a single raw UDP DNS A-record query to isolate resolver stalls."""
    ts = time.time()
    ip_version = 6 if ":" in server_ip else 4
    pkt, tx_id = _build_dns_query(domain)
    loop = asyncio.get_running_loop()

    def _query() -> tuple[float | None, str]:
        family = socket.AF_INET6 if ip_version == 6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(timeout_s)
        try:
            t0 = time.perf_counter()
            sock.sendto(pkt, (server_ip, 53))
            resp, _ = sock.recvfrom(512)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if len(resp) >= 12 and struct.unpack("!H", resp[:2])[0] == tx_id:
                rcode = resp[3] & 0x0F
                if rcode == 0:
                    return round(elapsed_ms, 2), ""
                return round(elapsed_ms, 2), f"dns_rcode_{rcode}"
            return None, "tx_id_mismatch"
        except socket.timeout:
            return None, "timeout"
        except OSError as exc:
            return None, str(exc)
        finally:
            sock.close()

    rtt_ms, err = await loop.run_in_executor(None, _query)
    return {
        "ts": ts,
        "target": server_ip,
        "label": label,
        "protocol": "dns",
        "iface": "default",
        "ip_version": ip_version,
        "rtt_ms": rtt_ms,
        "jitter_ms": None,
        "lost": 1 if rtt_ms is None else 0,
        "error": err,
    }


async def run_dns_probes(livebox_host: str = "192.168.1.1") -> list[dict[str, Any]]:
    """Probe all relevant DNS resolvers concurrently."""
    tasks = [
        probe_dns_server("::1", "dns_local_v6"),
        probe_dns_server(livebox_host, "dns_livebox"),
        probe_dns_server("8.8.8.8", "dns_google"),
        probe_dns_server("1.1.1.1", "dns_cloudflare"),
    ]
    return list(await asyncio.gather(*tasks))
