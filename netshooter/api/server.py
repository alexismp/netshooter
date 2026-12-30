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
"""FastAPI backend serving the multi-day dashboard, Android RF survey API, and LAN walk-test endpoints."""

from __future__ import annotations

import asyncio
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from netshooter.audit.health_audit import analyze_channel_overlaps, run_health_audit
from netshooter.config import Settings, get_settings
from netshooter.db import Database
from netshooter.monitor import NetShooterDaemon
from netshooter.probes.bufferbloat import run_bufferbloat_test

WEB_DIR = Path(__file__).resolve().parent.parent.parent / "web"


class IncidentRequest(BaseModel):
    category: str = Field(default="meet_glitch")
    note: str = Field(default="Google Meet connectivity warning")


class ConfigChangeRequest(BaseModel):
    scope: str = Field(default="livebox")  # mac | livebox | nest | physical
    title: str
    details: str = ""


class DeviceLabelRequest(BaseModel):
    user_label: str
    notes: str = ""


class BssidLabelRequest(BaseModel):
    bssid: str
    label: str
    node_type: str = "nest"


class LiveboxCredsRequest(BaseModel):
    password: str
    username: str = "admin"


class RfSurveyRequest(BaseModel):
    source: str = "android"
    room: str
    device_name: str = ""
    connected_ssid: str = ""
    connected_bssid: str = ""
    node_label: str = ""
    band: str = ""
    channel: int | None = None
    width_mhz: int | None = None
    rssi_dbm: int | None = None
    noise_dbm: int | None = None
    link_mbps: float | None = None
    wifi_standard: str = ""
    lan_down_mbps: float | None = None
    lan_up_mbps: float | None = None
    lan_rtt_ms: float | None = None
    lan_jitter_ms: float | None = None
    lan_loss_pct: float | None = None
    nearby_aps: list[dict[str, Any]] = Field(default_factory=list)
    notes: str = ""


def create_app(settings: Settings | None = None, start_daemon: bool = True) -> FastAPI:
    cfg = settings or get_settings()
    db = Database(cfg.db_path)
    daemon = NetShooterDaemon(cfg, db)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if start_daemon:
            await daemon.start()
        try:
            yield
        finally:
            if start_daemon:
                await daemon.stop()

    app = FastAPI(title="NetShooter", version="0.1.0", lifespan=lifespan)
    app.state.settings = cfg
    app.state.db = db
    app.state.daemon = daemon

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    if WEB_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(WEB_DIR / "index.html")

    @app.get("/api/overview")
    async def api_overview() -> dict[str, Any]:
        interfaces = db.get_latest_interfaces()
        routers = db.get_latest_routers()
        probes = db.get_recent_probe_summary(window_s=120.0)
        bb = db.get_bufferbloat_runs(limit=10)
        rf = db.get_rf_surveys(limit=400)
        devices = db.get_devices()
        changes = db.get_config_changes(limit=50)
        audit = run_health_audit(interfaces, routers, probes, bb, rf, devices, changes)
        lan_urls = []
        for iface in interfaces:
            if iface.get("link_up") and iface.get("ipv4"):
                lan_urls.append(
                    {
                        "iface": iface["iface"],
                        "role": iface["role"],
                        "url": f"http://{iface['ipv4']}:{cfg.server_port}",
                    }
                )
        return {
            "ts": time.time(),
            "lan_urls": lan_urls,
            "interfaces": interfaces,
            "routers": routers,
            "probes_2m": probes,
            "latest_samples": daemon.latest_fast_samples,
            "audit": audit,
            "incidents_recent": db.get_incidents(since_ts=time.time() - 86400 * 7, limit=30),
            "config_changes": db.get_config_changes(limit=30),
            "bufferbloat_runs": bb,
            "livebox_authenticated": bool((routers.get("livebox") or {}).get("raw", {}).get("authenticated")),
        }

    @app.get("/api/timeline")
    async def api_timeline(
        hours: float = Query(default=6.0, ge=0.1, le=720.0),
        until: float | None = Query(default=None),
        bucket_s: int | None = Query(default=None, ge=2, le=3600),
    ) -> dict[str, Any]:
        now = time.time()
        end_ts = min(now, until) if until is not None else now
        since = end_ts - hours * 3600.0
        if bucket_s is None:
            if hours <= 1:
                bucket_s = 4
            elif hours <= 2:
                bucket_s = 8
            elif hours <= 6:
                bucket_s = 15
            elif hours <= 24:
                bucket_s = 45
            elif hours <= 72:
                bucket_s = 120
            else:
                bucket_s = 300
        return {
            "since": since,
            "until": end_ts,
            "is_live": until is None or (now - end_ts) < 15.0,
            "bucket_s": bucket_s,
            "series": db.query_probe_series(since_ts=since, until_ts=end_ts, bucket_s=bucket_s),
            "incidents": db.get_incidents(since_ts=since, limit=300),
            "config_changes": db.get_config_changes(since_ts=since, limit=200),
            "bufferbloat_runs": [r for r in db.get_bufferbloat_runs(limit=100) if since <= r["ts"] <= end_ts],
        }

    @app.get("/api/audit")
    async def api_audit() -> dict[str, Any]:
        return run_health_audit(
            db.get_latest_interfaces(),
            db.get_latest_routers(),
            db.get_recent_probe_summary(window_s=300.0),
            db.get_bufferbloat_runs(limit=10),
            db.get_rf_surveys(limit=400),
            db.get_devices(),
            db.get_config_changes(limit=50),
        )

    @app.post("/api/incidents")
    async def api_create_incident(req: IncidentRequest) -> dict[str, Any]:
        return daemon.create_user_incident(req.category, req.note)

    @app.get("/api/incidents")
    async def api_list_incidents(hours: float = Query(default=168.0)) -> list[dict[str, Any]]:
        return db.get_incidents(since_ts=time.time() - hours * 3600.0, limit=300)

    @app.post("/api/config-changes")
    async def api_create_config_change(req: ConfigChangeRequest) -> dict[str, Any]:
        cid = db.insert_config_change(req.scope, req.title, req.details)
        return {"id": cid, "ts": time.time(), "scope": req.scope, "title": req.title, "details": req.details}

    @app.get("/api/config-changes")
    async def api_list_config_changes() -> list[dict[str, Any]]:
        return db.get_config_changes(limit=200)

    @app.get("/api/devices")
    async def api_list_devices() -> dict[str, Any]:
        devices = db.get_devices()
        return {
            "total": len(devices),
            "randomized_count": sum(1 for d in devices if d.get("is_randomized_mac")),
            "unnamed_count": sum(1 for d in devices if not d.get("hostname") and not d.get("user_label")),
            "devices": devices,
        }

    @app.post("/api/devices/scan")
    async def api_trigger_device_scan() -> dict[str, Any]:
        res = await daemon._scan_devices()
        return {"scanned": len(res["devices"]), "mdns_count": len(res["mdns_instances"])}

    @app.patch("/api/devices/{mac}")
    async def api_label_device(mac: str, req: DeviceLabelRequest) -> dict[str, Any]:
        ok = db.update_device_label(mac, req.user_label, req.notes)
        if not ok:
            raise HTTPException(status_code=404, detail="Device MAC not found")
        return {"ok": True, "mac": mac.lower(), "user_label": req.user_label}

    @app.get("/api/rf-surveys")
    async def api_list_rf_surveys() -> dict[str, Any]:
        all_surveys = db.get_rf_surveys(limit=400)
        room_surveys = [s for s in all_surveys if s.get("source") != "mac"]
        mac_surveys = [s for s in all_surveys if s.get("source") == "mac"]
        labels = db.get_bssid_labels()

        # Prefer latest Android scan (unredacted SSIDs/BSSIDs) for spectrum overlap chart
        latest_aps = []
        for s in room_surveys + mac_surveys:
            if s.get("nearby_aps"):
                latest_aps = s["nearby_aps"]
                break

        return {
            "surveys": room_surveys + mac_surveys[:20],
            "room_surveys": room_surveys,
            "mac_surveys": mac_surveys[:20],
            "bssid_labels": labels,
            "overlap_analysis": analyze_channel_overlaps(latest_aps),
        }

    @app.post("/api/rf-surveys")
    async def api_submit_rf_survey(req: RfSurveyRequest) -> dict[str, Any]:
        labels = db.get_bssid_labels()
        bssid = req.connected_bssid.lower().strip()
        node_label = req.node_label or (labels.get(bssid, {}).get("label", "") if bssid else "")
        row = {
            "ts": time.time(),
            "source": req.source,
            "room": req.room.strip() or "Unknown Room",
            "device_name": req.device_name,
            "connected_ssid": req.connected_ssid,
            "connected_bssid": bssid,
            "node_label": node_label,
            "band": req.band,
            "channel": req.channel,
            "width_mhz": req.width_mhz,
            "rssi_dbm": req.rssi_dbm,
            "noise_dbm": req.noise_dbm,
            "link_mbps": req.link_mbps,
            "wifi_standard": req.wifi_standard,
            "lan_down_mbps": req.lan_down_mbps,
            "lan_up_mbps": req.lan_up_mbps,
            "lan_rtt_ms": req.lan_rtt_ms,
            "lan_jitter_ms": req.lan_jitter_ms,
            "lan_loss_pct": req.lan_loss_pct,
            "nearby_aps_json": json.dumps(req.nearby_aps),
            "notes": req.notes,
        }
        sid = db.insert_rf_survey(row)
        return {"id": sid, "ts": row["ts"], "overlap_analysis": analyze_channel_overlaps(req.nearby_aps)}

    @app.post("/api/rf-surveys/mac-scan")
    async def api_mac_rf_scan() -> dict[str, Any]:
        info = await daemon._collect_mac(include_wifi_scan=True)
        return {
            "ts": info["ts"],
            "rf": info["rf"],
            "overlap_analysis": analyze_channel_overlaps(info["rf"]["nearby_aps"]),
        }

    @app.put("/api/bssid-labels")
    async def api_set_bssid_label(req: BssidLabelRequest) -> dict[str, Any]:
        db.upsert_bssid_label(req.bssid, req.label, req.node_type)
        return {"ok": True, "bssid": req.bssid.lower(), "label": req.label}

    @app.post("/api/bufferbloat")
    async def api_run_bufferbloat(iface: str = Query(default="")) -> dict[str, Any]:
        target_iface = iface or daemon.eth_iface or "en8"
        res = await run_bufferbloat_test(target_iface)
        if not res:
            raise HTTPException(status_code=500, detail=f"networkQuality failed on {target_iface}")
        rid = db.insert_bufferbloat_run(res)
        return {"id": rid, **res}

    @app.post("/api/settings/livebox")
    async def api_set_livebox_creds(req: LiveboxCredsRequest) -> dict[str, Any]:
        db.set_kv("livebox_password", req.password)
        await daemon._poll_routers()
        lb = db.get_latest_routers().get("livebox", {})
        return {
            "authenticated": bool(lb.get("raw", {}).get("authenticated")),
            "gpon_rx_dbm": lb.get("gpon_rx_dbm"),
            "wifi_24_channel": lb.get("wifi_24_channel"),
            "wifi_5_channel": lb.get("wifi_5_channel"),
            "dmz_ip": lb.get("dmz_ip"),
            "auth_error": lb.get("raw", {}).get("auth_error", ""),
        }

    # --- Local LAN Walk-Test Endpoints (isolates pure Wi-Fi + Nest Mesh from ISP!) ---

    @app.get("/api/walktest/download")
    async def walktest_download(mb: int = Query(default=12, ge=1, le=64)) -> StreamingResponse:
        chunk = b"N" * (256 * 1024)  # 256 KB chunk
        total_chunks = mb * 4

        async def _gen():
            for _ in range(total_chunks):
                yield chunk

        return StreamingResponse(
            _gen(),
            media_type="application/octet-stream",
            headers={"Cache-Control": "no-store", "Content-Length": str(len(chunk) * total_chunks)},
        )

    @app.post("/api/walktest/upload")
    async def walktest_upload(request: Request) -> dict[str, Any]:
        t0 = time.perf_counter()
        total_bytes = 0
        async for chunk in request.stream():
            total_bytes += len(chunk)
        elapsed = max(0.001, time.perf_counter() - t0)
        mbps = round((total_bytes * 8.0) / (elapsed * 1_000_000.0), 2)
        return {"bytes": total_bytes, "elapsed_s": round(elapsed, 3), "mbps": mbps}

    @app.websocket("/ws/walktest")
    async def ws_walktest(ws: WebSocket) -> None:
        await ws.accept()
        try:
            while True:
                msg = await ws.receive_text()
                await ws.send_text(msg)
        except WebSocketDisconnect:
            pass

    @app.websocket("/ws/live")
    async def ws_live(ws: WebSocket) -> None:
        await ws.accept()
        q = daemon.subscribe()
        try:
            while True:
                event = await q.get()
                await ws.send_json(event)
        except (WebSocketDisconnect, asyncio.CancelledError):
            pass
        finally:
            daemon.unsubscribe(q)

    return app
