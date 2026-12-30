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
"""SQLite WAL database layer for multi-day network telemetry, incidents, devices, and RF surveys."""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS probe_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    target TEXT NOT NULL,
    label TEXT NOT NULL,
    protocol TEXT NOT NULL,         -- icmp | udp_stun | tcp | dns
    iface TEXT NOT NULL DEFAULT '',
    ip_version INTEGER NOT NULL DEFAULT 4,
    rtt_ms REAL,                    -- NULL when lost
    jitter_ms REAL,
    lost INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_probe_ts_target ON probe_samples(ts, target);
CREATE INDEX IF NOT EXISTS idx_probe_target_ts ON probe_samples(target, ts);

CREATE TABLE IF NOT EXISTS interface_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    iface TEXT NOT NULL,
    role TEXT NOT NULL,             -- ethernet | wifi
    link_up INTEGER NOT NULL,
    ipv4 TEXT NOT NULL DEFAULT '',
    ipv6 TEXT NOT NULL DEFAULT '',
    mac TEXT NOT NULL DEFAULT '',
    is_randomized_mac INTEGER NOT NULL DEFAULT 0,
    default_gw TEXT NOT NULL DEFAULT '',
    media TEXT NOT NULL DEFAULT '',
    rssi_dbm INTEGER,
    noise_dbm INTEGER,
    channel TEXT NOT NULL DEFAULT '',
    tx_rate_mbps REAL,
    mcs_index INTEGER,
    ipkts INTEGER DEFAULT 0,
    ierrs INTEGER DEFAULT 0,
    opkts INTEGER DEFAULT 0,
    oerrs INTEGER DEFAULT 0,
    dual_homed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_iface_ts ON interface_snapshots(ts, iface);

CREATE TABLE IF NOT EXISTS router_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    source TEXT NOT NULL,           -- nest | livebox
    online INTEGER NOT NULL DEFAULT 0,
    uptime_s INTEGER,
    firmware TEXT NOT NULL DEFAULT '',
    update_channel TEXT NOT NULL DEFAULT '',
    wan_ip TEXT NOT NULL DEFAULT '',
    lan_link INTEGER,
    mesh_channel TEXT NOT NULL DEFAULT '',
    gpon_state TEXT NOT NULL DEFAULT '',
    gpon_rx_dbm REAL,
    gpon_tx_dbm REAL,
    wifi_24_channel TEXT NOT NULL DEFAULT '',
    wifi_5_channel TEXT NOT NULL DEFAULT '',
    dmz_ip TEXT NOT NULL DEFAULT '',
    raw_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_router_ts ON router_snapshots(source, ts);

CREATE TABLE IF NOT EXISTS bufferbloat_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    iface TEXT NOT NULL,
    down_mbps REAL,
    up_mbps REAL,
    idle_ms REAL,
    loaded_ms REAL,
    rpm INTEGER,
    transport_loaded_ms REAL,
    rating TEXT NOT NULL DEFAULT '',
    raw_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_bb_ts ON bufferbloat_runs(ts, iface);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    category TEXT NOT NULL,         -- meet_glitch | slow_wifi | drop | auto_anomaly | manual
    source TEXT NOT NULL DEFAULT 'user', -- user | auto
    severity TEXT NOT NULL DEFAULT 'warning', -- info | warning | critical
    note TEXT NOT NULL DEFAULT '',
    auto_diagnosis TEXT NOT NULL DEFAULT '',
    snapshot_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_incidents_ts ON incidents(ts);

CREATE TABLE IF NOT EXISTS config_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    scope TEXT NOT NULL,            -- mac | livebox | nest | physical
    title TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_changes_ts ON config_changes(ts);

CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    subnet TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    is_randomized_mac INTEGER NOT NULL DEFAULT 0,
    mdns_services TEXT NOT NULL DEFAULT '[]',
    user_label TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    seen_count INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS rf_surveys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    source TEXT NOT NULL,           -- mac | android | browser
    room TEXT NOT NULL,
    device_name TEXT NOT NULL DEFAULT '',
    connected_ssid TEXT NOT NULL DEFAULT '',
    connected_bssid TEXT NOT NULL DEFAULT '',
    node_label TEXT NOT NULL DEFAULT '',
    band TEXT NOT NULL DEFAULT '',  -- 2.4GHz | 5GHz | 6GHz
    channel INTEGER,
    width_mhz INTEGER,
    rssi_dbm INTEGER,
    noise_dbm INTEGER,
    link_mbps REAL,
    wifi_standard TEXT NOT NULL DEFAULT '',
    lan_down_mbps REAL,
    lan_up_mbps REAL,
    lan_rtt_ms REAL,
    lan_jitter_ms REAL,
    lan_loss_pct REAL,
    nearby_aps_json TEXT NOT NULL DEFAULT '[]',
    notes TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_rf_ts ON rf_surveys(ts, room);

CREATE TABLE IF NOT EXISTS bssid_labels (
    bssid TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    node_type TEXT NOT NULL DEFAULT 'nest' -- nest | livebox | neighbor | other
);

CREATE TABLE IF NOT EXISTS audit_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    score INTEGER NOT NULL,
    summary_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kv_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_ts REAL NOT NULL
);
"""


class Database:
    """Thread-safe SQLite WAL store for NetShooter."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def insert_probe_samples(self, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO probe_samples
                    (ts, target, label, protocol, iface, ip_version, rtt_ms, jitter_ms, lost, error)
                VALUES
                    (:ts, :target, :label, :protocol, :iface, :ip_version, :rtt_ms, :jitter_ms, :lost, :error)
                """,
                rows,
            )

    def insert_interface_snapshot(self, row: dict[str, Any]) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO interface_snapshots
                    (ts, iface, role, link_up, ipv4, ipv6, mac, is_randomized_mac, default_gw,
                     media, rssi_dbm, noise_dbm, channel, tx_rate_mbps, mcs_index,
                     ipkts, ierrs, opkts, oerrs, dual_homed)
                VALUES
                    (:ts, :iface, :role, :link_up, :ipv4, :ipv6, :mac, :is_randomized_mac, :default_gw,
                     :media, :rssi_dbm, :noise_dbm, :channel, :tx_rate_mbps, :mcs_index,
                     :ipkts, :ierrs, :opkts, :oerrs, :dual_homed)
                """,
                row,
            )

    def insert_router_snapshot(self, row: dict[str, Any]) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO router_snapshots
                    (ts, source, online, uptime_s, firmware, update_channel, wan_ip, lan_link,
                     mesh_channel, gpon_state, gpon_rx_dbm, gpon_tx_dbm, wifi_24_channel,
                     wifi_5_channel, dmz_ip, raw_json)
                VALUES
                    (:ts, :source, :online, :uptime_s, :firmware, :update_channel, :wan_ip, :lan_link,
                     :mesh_channel, :gpon_state, :gpon_rx_dbm, :gpon_tx_dbm, :wifi_24_channel,
                     :wifi_5_channel, :dmz_ip, :raw_json)
                """,
                row,
            )

    def insert_bufferbloat_run(self, row: dict[str, Any]) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO bufferbloat_runs
                    (ts, iface, down_mbps, up_mbps, idle_ms, loaded_ms, rpm,
                     transport_loaded_ms, rating, raw_json)
                VALUES
                    (:ts, :iface, :down_mbps, :up_mbps, :idle_ms, :loaded_ms, :rpm,
                     :transport_loaded_ms, :rating, :raw_json)
                """,
                row,
            )
            return int(cur.lastrowid)

    def insert_incident(
        self,
        category: str,
        note: str,
        source: str = "user",
        severity: str = "warning",
        auto_diagnosis: str = "",
        snapshot: dict[str, Any] | None = None,
        ts: float | None = None,
    ) -> int:
        now = ts if ts is not None else time.time()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO incidents (ts, category, source, severity, note, auto_diagnosis, snapshot_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (now, category, source, severity, note, auto_diagnosis, json.dumps(snapshot or {})),
            )
            return int(cur.lastrowid)

    def insert_config_change(self, scope: str, title: str, details: str = "", ts: float | None = None) -> int:
        now = ts if ts is not None else time.time()
        with self.connect() as conn:
            cur = conn.execute(
                "INSERT INTO config_changes (ts, scope, title, details) VALUES (?, ?, ?, ?)",
                (now, scope, title, details),
            )
            return int(cur.lastrowid)

    def upsert_device(self, dev: dict[str, Any]) -> None:
        now = dev.get("ts", time.time())
        mac = dev["mac"].lower()
        mdns_json = json.dumps(sorted(set(dev.get("mdns_services", []))))
        with self.connect() as conn:
            existing = conn.execute("SELECT * FROM devices WHERE mac = ?", (mac,)).fetchone()
            if existing:
                old_services = json.loads(existing["mdns_services"] or "[]")
                merged_services = json.dumps(sorted(set(old_services) | set(dev.get("mdns_services", []))))
                conn.execute(
                    """
                    UPDATE devices SET
                        last_seen = ?,
                        ip = COALESCE(NULLIF(?, ''), ip),
                        subnet = COALESCE(NULLIF(?, ''), subnet),
                        hostname = COALESCE(NULLIF(?, ''), hostname),
                        vendor = COALESCE(NULLIF(?, ''), vendor),
                        is_randomized_mac = ?,
                        mdns_services = ?,
                        seen_count = seen_count + 1
                    WHERE mac = ?
                    """,
                    (
                        now,
                        dev.get("ip", ""),
                        dev.get("subnet", ""),
                        dev.get("hostname", ""),
                        dev.get("vendor", ""),
                        int(bool(dev.get("is_randomized_mac", False))),
                        merged_services,
                        mac,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO devices
                        (mac, first_seen, last_seen, ip, subnet, hostname, vendor,
                         is_randomized_mac, mdns_services, user_label, notes, seen_count)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                    """,
                    (
                        mac,
                        now,
                        now,
                        dev.get("ip", ""),
                        dev.get("subnet", ""),
                        dev.get("hostname", ""),
                        dev.get("vendor", ""),
                        int(bool(dev.get("is_randomized_mac", False))),
                        mdns_json,
                        dev.get("user_label", ""),
                        dev.get("notes", ""),
                    ),
                )

    def update_device_label(self, mac: str, user_label: str, notes: str = "") -> bool:
        with self.connect() as conn:
            cur = conn.execute(
                "UPDATE devices SET user_label = ?, notes = ? WHERE mac = ?",
                (user_label.strip(), notes.strip(), mac.lower()),
            )
            return cur.rowcount > 0

    def insert_rf_survey(self, row: dict[str, Any]) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO rf_surveys
                    (ts, source, room, device_name, connected_ssid, connected_bssid, node_label,
                     band, channel, width_mhz, rssi_dbm, noise_dbm, link_mbps, wifi_standard,
                     lan_down_mbps, lan_up_mbps, lan_rtt_ms, lan_jitter_ms, lan_loss_pct,
                     nearby_aps_json, notes)
                VALUES
                    (:ts, :source, :room, :device_name, :connected_ssid, :connected_bssid, :node_label,
                     :band, :channel, :width_mhz, :rssi_dbm, :noise_dbm, :link_mbps, :wifi_standard,
                     :lan_down_mbps, :lan_up_mbps, :lan_rtt_ms, :lan_jitter_ms, :lan_loss_pct,
                     :nearby_aps_json, :notes)
                """,
                row,
            )
            return int(cur.lastrowid)

    def upsert_bssid_label(self, bssid: str, label: str, node_type: str = "nest") -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO bssid_labels (bssid, label, node_type)
                VALUES (?, ?, ?)
                ON CONFLICT(bssid) DO UPDATE SET label = excluded.label, node_type = excluded.node_type
                """,
                (bssid.lower(), label.strip(), node_type),
            )

    def get_bssid_labels(self) -> dict[str, dict[str, str]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT bssid, label, node_type FROM bssid_labels").fetchall()
            return {r["bssid"]: {"label": r["label"], "node_type": r["node_type"]} for r in rows}

    def set_kv(self, key: str, value: str) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO kv_settings (key, value, updated_ts)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_ts = excluded.updated_ts
                """,
                (key, value, time.time()),
            )

    def get_kv(self, key: str, default: str = "") -> str:
        with self.connect() as conn:
            row = conn.execute("SELECT value FROM kv_settings WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def query_probe_series(
        self,
        since_ts: float,
        until_ts: float | None = None,
        bucket_s: int = 10,
    ) -> dict[str, list[dict[str, Any]]]:
        """Downsample probe telemetry into fixed time buckets for responsive multi-day charts."""
        until = until_ts if until_ts is not None else time.time()
        bucket = max(2, int(bucket_s))
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    label,
                    target,
                    protocol,
                    ip_version,
                    CAST(ts / ? AS INTEGER) * ? AS bucket_ts,
                    COUNT(*) AS samples,
                    SUM(lost) AS lost_count,
                    AVG(CASE WHEN lost = 0 THEN rtt_ms END) AS avg_rtt,
                    MAX(CASE WHEN lost = 0 THEN rtt_ms END) AS max_rtt,
                    MIN(CASE WHEN lost = 0 THEN rtt_ms END) AS min_rtt,
                    AVG(CASE WHEN lost = 0 THEN jitter_ms END) AS avg_jitter
                FROM probe_samples
                WHERE ts >= ? AND ts <= ?
                GROUP BY label, bucket_ts
                ORDER BY bucket_ts ASC
                """,
                (bucket, bucket, since_ts, until),
            ).fetchall()

        series: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            key = r["label"]
            series.setdefault(key, []).append(
                {
                    "ts": r["bucket_ts"],
                    "target": r["target"],
                    "protocol": r["protocol"],
                    "ip_version": r["ip_version"],
                    "samples": r["samples"],
                    "loss_pct": round((r["lost_count"] / r["samples"]) * 100.0, 2) if r["samples"] else 0.0,
                    "avg_rtt": round(r["avg_rtt"], 2) if r["avg_rtt"] is not None else None,
                    "max_rtt": round(r["max_rtt"], 2) if r["max_rtt"] is not None else None,
                    "min_rtt": round(r["min_rtt"], 2) if r["min_rtt"] is not None else None,
                    "avg_jitter": round(r["avg_jitter"], 2) if r["avg_jitter"] is not None else None,
                }
            )
        return series

    def get_recent_probe_summary(self, window_s: float = 120.0) -> list[dict[str, Any]]:
        since = time.time() - window_s
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    label, target, protocol, iface, ip_version,
                    COUNT(*) AS samples,
                    SUM(lost) AS lost_count,
                    AVG(CASE WHEN lost = 0 THEN rtt_ms END) AS avg_rtt,
                    MAX(CASE WHEN lost = 0 THEN rtt_ms END) AS max_rtt,
                    AVG(CASE WHEN lost = 0 THEN jitter_ms END) AS avg_jitter,
                    MAX(ts) AS last_ts
                FROM probe_samples
                WHERE ts >= ?
                GROUP BY label
                ORDER BY label ASC
                """,
                (since,),
            ).fetchall()
        out = []
        for r in rows:
            samples = r["samples"] or 0
            out.append(
                {
                    "label": r["label"],
                    "target": r["target"],
                    "protocol": r["protocol"],
                    "iface": r["iface"],
                    "ip_version": r["ip_version"],
                    "samples": samples,
                    "loss_pct": round((r["lost_count"] / samples) * 100.0, 2) if samples else 0.0,
                    "avg_rtt": round(r["avg_rtt"], 2) if r["avg_rtt"] is not None else None,
                    "max_rtt": round(r["max_rtt"], 2) if r["max_rtt"] is not None else None,
                    "avg_jitter": round(r["avg_jitter"], 2) if r["avg_jitter"] is not None else None,
                    "last_ts": r["last_ts"],
                }
            )
        return out

    def get_latest_interfaces(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT i.* FROM interface_snapshots i
                INNER JOIN (
                    SELECT iface, MAX(ts) AS max_ts
                    FROM interface_snapshots
                    GROUP BY iface
                ) latest ON i.iface = latest.iface AND i.ts = latest.max_ts
                ORDER BY i.role ASC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def get_latest_routers(self) -> dict[str, dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT r.* FROM router_snapshots r
                INNER JOIN (
                    SELECT source, MAX(ts) AS max_ts
                    FROM router_snapshots
                    GROUP BY source
                ) latest ON r.source = latest.source AND r.ts = latest.max_ts
                """
            ).fetchall()
        result: dict[str, dict[str, Any]] = {}
        for r in rows:
            d = dict(r)
            try:
                d["raw"] = json.loads(d.pop("raw_json", "{}"))
            except json.JSONDecodeError:
                d["raw"] = {}
            result[r["source"]] = d
        return result

    def get_incidents(self, since_ts: float = 0.0, limit: int = 200) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents WHERE ts >= ? ORDER BY ts DESC LIMIT ?",
                (since_ts, limit),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["snapshot"] = json.loads(d.pop("snapshot_json", "{}"))
            except json.JSONDecodeError:
                d["snapshot"] = {}
            out.append(d)
        return out

    def get_config_changes(self, since_ts: float = 0.0, limit: int = 200) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM config_changes WHERE ts >= ? ORDER BY ts DESC LIMIT ?",
                (since_ts, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_devices(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["mdns_services"] = json.loads(d.get("mdns_services") or "[]")
            except json.JSONDecodeError:
                d["mdns_services"] = []
            out.append(d)
        return out

    def get_rf_surveys(self, limit: int = 200) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM rf_surveys ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["nearby_aps"] = json.loads(d.pop("nearby_aps_json", "[]"))
            except json.JSONDecodeError:
                d["nearby_aps"] = []
            out.append(d)
        return out

    def get_bufferbloat_runs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM bufferbloat_runs ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["raw"] = json.loads(d.pop("raw_json", "{}"))
            except json.JSONDecodeError:
                d["raw"] = {}
            out.append(d)
        return out
