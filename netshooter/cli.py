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
"""Command-line interface for NetShooter: serve, audit, mark-issue, inventory, and report."""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import sys
import time
from typing import Any

import httpx
import uvicorn

from netshooter.audit.health_audit import run_health_audit
from netshooter.config import get_settings
from netshooter.db import Database
from netshooter.inventory.scanner import scan_devices
from netshooter.probes.connectivity import probe_icmp, probe_stun_udp
from netshooter.probes.dns_probe import run_dns_probes
from netshooter.probes.livebox_poller import poll_livebox
from netshooter.probes.mac_telemetry import collect_mac_telemetry
from netshooter.probes.nest_poller import poll_nest_wifi


async def _cmd_audit() -> int:
    settings = get_settings()
    db = Database(settings.db_path)

    print("Running NetShooter live baseline audit (read-only)...")
    mac_info, nest, livebox, dns_res = await asyncio.gather(
        collect_mac_telemetry(settings.eth_iface, settings.wifi_iface, include_wifi_scan=True),
        poll_nest_wifi(settings.nest_host),
        poll_livebox(settings.livebox_host, settings.livebox_user, db.get_kv("livebox_password") or settings.livebox_password),
        run_dns_probes(settings.livebox_host),
    )

    probe_tasks = [
        probe_icmp(settings.livebox_host, "livebox_lan", 4, mac_info["eth_ip"], mac_info["eth_iface"] or "default"),
        probe_icmp(settings.isp_hop_ip, "orange_isp_hop", 4),
        probe_icmp(settings.ipv4_target, "internet_ipv4", 4),
        probe_stun_udp(settings.stun_host, settings.stun_port),
    ]
    if mac_info["wifi_ip"]:
        probe_tasks.append(probe_icmp(settings.nest_host, "nest_wifi", 4, mac_info["wifi_ip"], mac_info["wifi_iface"]))
    if any(s.get("ipv6", "").startswith("2") for s in mac_info["snapshots"]):
        probe_tasks.append(probe_icmp(settings.ipv6_target, "internet_ipv6", 6))

    probes = list(await asyncio.gather(*probe_tasks)) + dns_res
    dev_res = await scan_devices(json.loads(livebox.get("raw_json", "{}")))

    probe_summary = [
        {
            "label": p["label"],
            "target": p["target"],
            "avg_rtt": p["rtt_ms"],
            "max_rtt": p["rtt_ms"],
            "avg_jitter": 0.0,
            "loss_pct": 100.0 if p["lost"] else 0.0,
        }
        for p in probes
    ]
    rf_surveys = [{"nearby_aps": mac_info["rf"]["nearby_aps"]}]
    audit = run_health_audit(
        mac_info["snapshots"],
        {"nest": nest, "livebox": livebox},
        probe_summary,
        db.get_bufferbloat_runs(limit=5),
        rf_surveys,
        dev_res["devices"],
    )

    print(f"\n=== NetShooter Health Score: {audit['score']}/100 ===")
    for f in audit["findings"]:
        badge = f["severity"].upper().ljust(8)
        print(f"  [{badge}] ({f['scope']}) {f['title']}")
        print(f"             Evidence: {f['evidence']}")
        print(f"             Action:   {f['recommendation']}\n")
    return 0


def _cmd_mark_issue(category: str, note: str) -> int:
    settings = get_settings()
    url = f"http://127.0.0.1:{settings.server_port}/api/incidents"
    try:
        resp = httpx.post(url, json={"category": category, "note": note}, timeout=4.0)
        resp.raise_for_status()
        data = resp.json()
        print(f"Logged incident #{data['id']}: {data['note']}")
        print(f"Auto-diagnosis: {data['auto_diagnosis']}")
        return 0
    except Exception:
        # Fallback directly to SQLite if server is not running
        db = Database(settings.db_path)
        inc_id = db.insert_incident(category=category, note=note, source="user")
        print(f"Logged incident #{inc_id} directly to SQLite (server offline).")
        return 0


def _cmd_report(hours: float) -> int:
    settings = get_settings()
    db = Database(settings.db_path)
    since = time.time() - hours * 3600.0
    series = db.query_probe_series(since_ts=since, bucket_s=max(10, int(hours * 15)))
    incidents = db.get_incidents(since_ts=since, limit=100)
    changes = db.get_config_changes(since_ts=since, limit=100)
    bb = [r for r in db.get_bufferbloat_runs(limit=50) if r["ts"] >= since]
    rf = db.get_rf_surveys(limit=50)

    print(f"# NetShooter Multi-Day Report (Last {hours:.1f}h)\n")
    print(f"Generated: {dt.datetime.now().isoformat(timespec='seconds')}\n")
    print("## Probe Summary\n")
    print("| Probe | Buckets | Avg RTT (ms) | Worst RTT (ms) | Avg Loss (%) |")
    print("|---|---:|---:|---:|---:|")
    for label, pts in sorted(series.items()):
        rtts = [p["avg_rtt"] for p in pts if p["avg_rtt"] is not None]
        maxs = [p["max_rtt"] for p in pts if p["max_rtt"] is not None]
        losses = [p["loss_pct"] for p in pts]
        avg_r = f"{sum(rtts)/len(rtts):.2f}" if rtts else "--"
        max_r = f"{max(maxs):.2f}" if maxs else "--"
        avg_l = f"{sum(losses)/len(losses):.2f}" if losses else "0.00"
        print(f"| `{label}` | {len(pts)} | {avg_r} | {max_r} | {avg_l} |")

    print(f"\n## Incidents ({len(incidents)})\n")
    for inc in incidents[:20]:
        ts_str = dt.datetime.fromtimestamp(inc["ts"]).strftime("%Y-%m-%d %H:%M:%S")
        print(f"- **{ts_str}** [{inc['source']}/{inc['category']}]: {inc['note']} - _{inc['auto_diagnosis']}_")

    print(f"\n## Logged Configuration Changes ({len(changes)})\n")
    for ch in changes[:20]:
        ts_str = dt.datetime.fromtimestamp(ch["ts"]).strftime("%Y-%m-%d %H:%M:%S")
        print(f"- **{ts_str}** [{ch['scope']}]: {ch['title']} {ch['details']}")

    if bb:
        print(f"\n## Bufferbloat Runs ({len(bb)})\n")
        for r in bb[:10]:
            ts_str = dt.datetime.fromtimestamp(r["ts"]).strftime("%Y-%m-%d %H:%M")
            print(f"- **{ts_str}** ({r['iface']}): {r['down_mbps']}↓ / {r['up_mbps']}↑ Mbps, Idle {r['idle_ms']} ms, Loaded {r['loaded_ms']} ms ({r['rpm']} RPM - {r['rating']})")

    if rf:
        print(f"\n## Recent Room RF Surveys ({len(rf)})\n")
        for s in rf[:10]:
            print(f"- **{s['room']}** ({s['source']}): {s['band']} Ch {s['channel']} ({s['width_mhz']}MHz), RSSI {s['rssi_dbm']} dBm, LAN {s['lan_down_mbps']}↓/{s['lan_up_mbps']}↑ Mbps, Jitter {s['lan_jitter_ms']} ms")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netshooter", description="NetShooter home network troubleshooting suite")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start multi-day monitoring daemon and Web Dashboard")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)

    sub.add_parser("audit", help="Run a one-shot live hardware/software/RF audit")

    p_inc = sub.add_parser("mark-issue", help="Bookmark a network issue (e.g. Google Meet warning)")
    p_inc.add_argument("note", nargs="?", default="Google Meet connectivity warning")
    p_inc.add_argument("--category", default="meet_glitch", choices=["meet_glitch", "slow_wifi", "drop", "manual"])

    p_rep = sub.add_parser("report", help="Generate Markdown report from collected SQLite data")
    p_rep.add_argument("--hours", type=float, default=24.0)

    args = parser.parse_args(argv)
    settings = get_settings()

    if args.command == "serve":
        host = args.host or settings.server_host
        port = args.port or settings.server_port
        uvicorn.run("netshooter.api.server:create_app", factory=True, host=host, port=port, log_level="info")
        return 0
    if args.command == "audit":
        return asyncio.run(_cmd_audit())
    if args.command == "mark-issue":
        return _cmd_mark_issue(args.category, args.note)
    if args.command == "report":
        return _cmd_report(args.hours)
    return 1


if __name__ == "__main__":
    sys.exit(main())
