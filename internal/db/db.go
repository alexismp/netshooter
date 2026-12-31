// Copyright 2026 The NetShooter Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/alexismp/netshooter/internal/models"
	_ "modernc.org/sqlite"
)

const schemaSQL = `
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS probe_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    target TEXT NOT NULL,
    label TEXT NOT NULL,
    protocol TEXT NOT NULL,
    iface TEXT NOT NULL DEFAULT '',
    ip_version INTEGER NOT NULL DEFAULT 4,
    rtt_ms REAL,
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
    role TEXT NOT NULL,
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
    source TEXT NOT NULL,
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
    category TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'user',
    severity TEXT NOT NULL DEFAULT 'warning',
    note TEXT NOT NULL DEFAULT '',
    auto_diagnosis TEXT NOT NULL DEFAULT '',
    snapshot_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_incidents_ts ON incidents(ts);

CREATE TABLE IF NOT EXISTS config_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    scope TEXT NOT NULL,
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
    source TEXT NOT NULL,
    room TEXT NOT NULL,
    device_name TEXT NOT NULL DEFAULT '',
    connected_ssid TEXT NOT NULL DEFAULT '',
    connected_bssid TEXT NOT NULL DEFAULT '',
    node_label TEXT NOT NULL DEFAULT '',
    band TEXT NOT NULL DEFAULT '',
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
    node_type TEXT NOT NULL DEFAULT 'nest'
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
`

// Database wraps a pure-Go SQLite WAL connection with serialized writes.
type Database struct {
	path string
	sql  *sql.DB
	wmu  sync.Mutex
}

// Open opens or creates the SQLite WAL database at dbPath.
func Open(dbPath string) (*Database, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, err
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", dbPath)
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// WAL supports concurrent readers cleanly; keep a modest pool and serialize writes via wmu.
	conn.SetMaxOpenConns(4)
	conn.SetMaxIdleConns(4)

	if _, err := conn.Exec(schemaSQL); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &Database{path: dbPath, sql: conn}, nil
}

// Close closes the database handle.
func (d *Database) Close() error {
	return d.sql.Close()
}

func nowSec() float64 {
	return float64(time.Now().UnixNano()) / 1e9
}

func nullFloatPtr(n sql.NullFloat64) *float64 {
	if !n.Valid {
		return nil
	}
	v := models.Round2(n.Float64)
	return &v
}

func rawNullFloatPtr(n sql.NullFloat64) *float64 {
	if !n.Valid {
		return nil
	}
	v := n.Float64
	return &v
}

func nullIntPtr(n sql.NullInt64) *int {
	if !n.Valid {
		return nil
	}
	v := int(n.Int64)
	return &v
}

func nullableFloat(p *float64) any {
	if p == nil {
		return nil
	}
	return *p
}

func nullableInt(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func (d *Database) InsertProbeSamples(rows []models.ProbeSample) error {
	if len(rows) == 0 {
		return nil
	}
	d.wmu.Lock()
	defer d.wmu.Unlock()

	tx, err := d.sql.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`
		INSERT INTO probe_samples
			(ts, target, label, protocol, iface, ip_version, rtt_ms, jitter_ms, lost, error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, r := range rows {
		if _, err := stmt.Exec(
			r.TS, r.Target, r.Label, r.Protocol, r.Iface, r.IPVersion,
			nullableFloat(r.RTTMs), nullableFloat(r.JitterMs), r.Lost, r.Error,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *Database) InsertInterfaceSnapshot(r models.InterfaceSnapshot) error {
	d.wmu.Lock()
	defer d.wmu.Unlock()

	_, err := d.sql.Exec(`
		INSERT INTO interface_snapshots
			(ts, iface, role, link_up, ipv4, ipv6, mac, is_randomized_mac, default_gw,
			 media, rssi_dbm, noise_dbm, channel, tx_rate_mbps, mcs_index,
			 ipkts, ierrs, opkts, oerrs, dual_homed)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		r.TS, r.Iface, r.Role, r.LinkUp, r.IPv4, r.IPv6, r.MAC, r.IsRandomizedMAC, r.DefaultGW,
		r.Media, nullableInt(r.RSSIDBm), nullableInt(r.NoiseDBm), r.Channel, nullableFloat(r.TxRateMbps), nullableInt(r.MCSIndex),
		r.IPkts, r.IErrs, r.OPkts, r.OErrs, r.DualHomed,
	)
	return err
}

func (d *Database) InsertRouterSnapshot(r models.RouterSnapshot) error {
	d.wmu.Lock()
	defer d.wmu.Unlock()

	rawJSON := r.RawJSON
	if rawJSON == "" {
		if r.Raw != nil {
			b, _ := json.Marshal(r.Raw)
			rawJSON = string(b)
		} else {
			rawJSON = "{}"
		}
	}

	_, err := d.sql.Exec(`
		INSERT INTO router_snapshots
			(ts, source, online, uptime_s, firmware, update_channel, wan_ip, lan_link,
			 mesh_channel, gpon_state, gpon_rx_dbm, gpon_tx_dbm, wifi_24_channel,
			 wifi_5_channel, dmz_ip, raw_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		r.TS, r.Source, r.Online, nullableInt(r.UptimeS), r.Firmware, r.UpdateChannel, r.WANIP, nullableInt(r.LANLink),
		r.MeshChannel, r.GPONState, nullableFloat(r.GPONRxDBm), nullableFloat(r.GPONTxDBm), r.Wifi24Channel,
		r.Wifi5Channel, r.DMZIP, rawJSON,
	)
	return err
}

func (d *Database) InsertBufferbloatRun(r models.BufferbloatRun) (int64, error) {
	d.wmu.Lock()
	defer d.wmu.Unlock()

	rawJSON := r.RawJSON
	if rawJSON == "" {
		if r.Raw != nil {
			b, _ := json.Marshal(r.Raw)
			rawJSON = string(b)
		} else {
			rawJSON = "{}"
		}
	}

	res, err := d.sql.Exec(`
		INSERT INTO bufferbloat_runs
			(ts, iface, down_mbps, up_mbps, idle_ms, loaded_ms, rpm,
			 transport_loaded_ms, rating, raw_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		r.TS, r.Iface, nullableFloat(r.DownMbps), nullableFloat(r.UpMbps), nullableFloat(r.IdleMs),
		nullableFloat(r.LoadedMs), nullableInt(r.RPM), nullableFloat(r.TransportLoadedMs), r.Rating, rawJSON,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (d *Database) InsertIncident(category, note, source, severity, autoDiagnosis string, snapshot map[string]any, ts *float64) (int64, error) {
	d.wmu.Lock()
	defer d.wmu.Unlock()

	now := nowSec()
	if ts != nil {
		now = *ts
	}
	if source == "" {
		source = "user"
	}
	if severity == "" {
		severity = "warning"
	}
	if snapshot == nil {
		snapshot = map[string]any{}
	}
	snapBytes, _ := json.Marshal(snapshot)

	res, err := d.sql.Exec(`
		INSERT INTO incidents (ts, category, source, severity, note, auto_diagnosis, snapshot_json)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, now, category, source, severity, note, autoDiagnosis, string(snapBytes))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (d *Database) InsertConfigChange(scope, title, details string, ts *float64) (int64, error) {
	d.wmu.Lock()
	defer d.wmu.Unlock()

	now := nowSec()
	if ts != nil {
		now = *ts
	}
	res, err := d.sql.Exec(`
		INSERT INTO config_changes (ts, scope, title, details)
		VALUES (?, ?, ?, ?)
	`, now, scope, title, details)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (d *Database) UpsertDevice(dev models.Device) error {
	d.wmu.Lock()
	defer d.wmu.Unlock()

	now := dev.LastSeen
	if now == 0 {
		now = nowSec()
	}
	mac := strings.ToLower(strings.TrimSpace(dev.MAC))

	var existingServices string
	err := d.sql.QueryRow(`SELECT mdns_services FROM devices WHERE mac = ?`, mac).Scan(&existingServices)
	if err == nil {
		var oldList []string
		_ = json.Unmarshal([]byte(existingServices), &oldList)
		merged := mergeUniqueStrings(oldList, dev.MDNSServices)
		mb, _ := json.Marshal(merged)
		_, err = d.sql.Exec(`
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
		`, now, dev.IP, dev.Subnet, dev.Hostname, dev.Vendor, dev.IsRandomizedMAC, string(mb), mac)
		return err
	}
	if err != sql.ErrNoRows {
		return err
	}

	merged := mergeUniqueStrings(nil, dev.MDNSServices)
	mb, _ := json.Marshal(merged)
	_, err = d.sql.Exec(`
		INSERT INTO devices
			(mac, first_seen, last_seen, ip, subnet, hostname, vendor,
			 is_randomized_mac, mdns_services, user_label, notes, seen_count)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
	`, mac, now, now, dev.IP, dev.Subnet, dev.Hostname, dev.Vendor, dev.IsRandomizedMAC, string(mb), dev.UserLabel, dev.Notes)
	return err
}

func mergeUniqueStrings(a, b []string) []string {
	set := make(map[string]struct{}, len(a)+len(b))
	for _, s := range a {
		if s != "" {
			set[s] = struct{}{}
		}
	}
	for _, s := range b {
		if s != "" {
			set[s] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func (d *Database) UpdateDeviceLabel(mac, userLabel, notes string) (bool, error) {
	d.wmu.Lock()
	defer d.wmu.Unlock()

	res, err := d.sql.Exec(
		`UPDATE devices SET user_label = ?, notes = ? WHERE mac = ?`,
		strings.TrimSpace(userLabel), strings.TrimSpace(notes), strings.ToLower(strings.TrimSpace(mac)),
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (d *Database) InsertRFSurvey(r models.RFSurvey) (int64, error) {
	d.wmu.Lock()
	defer d.wmu.Unlock()

	aps := r.NearbyAPs
	if aps == nil {
		aps = make([]models.NearbyAP, 0)
	}
	apBytes, _ := json.Marshal(aps)

	res, err := d.sql.Exec(`
		INSERT INTO rf_surveys
			(ts, source, room, device_name, connected_ssid, connected_bssid, node_label,
			 band, channel, width_mhz, rssi_dbm, noise_dbm, link_mbps, wifi_standard,
			 lan_down_mbps, lan_up_mbps, lan_rtt_ms, lan_jitter_ms, lan_loss_pct,
			 nearby_aps_json, notes)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		r.TS, r.Source, r.Room, r.DeviceName, r.ConnectedSSID, r.ConnectedBSSID, r.NodeLabel,
		r.Band, nullableInt(r.Channel), nullableInt(r.WidthMHz), nullableInt(r.RSSIDBm), nullableInt(r.NoiseDBm),
		nullableFloat(r.LinkMbps), r.WifiStandard,
		nullableFloat(r.LANDownMbps), nullableFloat(r.LANUpMbps), nullableFloat(r.LANRTTMs),
		nullableFloat(r.LANJitterMs), nullableFloat(r.LANLossPct),
		string(apBytes), r.Notes,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (d *Database) UpsertBSSIDLabel(bssid, label, nodeType string) error {
	d.wmu.Lock()
	defer d.wmu.Unlock()

	if nodeType == "" {
		nodeType = "nest"
	}
	_, err := d.sql.Exec(`
		INSERT INTO bssid_labels (bssid, label, node_type)
		VALUES (?, ?, ?)
		ON CONFLICT(bssid) DO UPDATE SET label = excluded.label, node_type = excluded.node_type
	`, strings.ToLower(strings.TrimSpace(bssid)), strings.TrimSpace(label), nodeType)
	return err
}

func (d *Database) GetBSSIDLabels() (map[string]models.BSSIDLabel, error) {
	rows, err := d.sql.Query(`SELECT bssid, label, node_type FROM bssid_labels`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]models.BSSIDLabel)
	for rows.Next() {
		var bssid, label, nodeType string
		if err := rows.Scan(&bssid, &label, &nodeType); err != nil {
			return nil, err
		}
		out[bssid] = models.BSSIDLabel{Label: label, NodeType: nodeType}
	}
	return out, rows.Err()
}

func (d *Database) SetKV(key, value string) error {
	d.wmu.Lock()
	defer d.wmu.Unlock()

	_, err := d.sql.Exec(`
		INSERT INTO kv_settings (key, value, updated_ts)
		VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_ts = excluded.updated_ts
	`, key, value, nowSec())
	return err
}

func (d *Database) GetKV(key, defaultVal string) string {
	var val string
	if err := d.sql.QueryRow(`SELECT value FROM kv_settings WHERE key = ?`, key).Scan(&val); err != nil {
		return defaultVal
	}
	return val
}

func (d *Database) QueryProbeSeries(sinceTS, untilTS float64, bucketS int) (map[string][]models.ProbeBucket, error) {
	if bucketS < 2 {
		bucketS = 2
	}
	rows, err := d.sql.Query(`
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
	`, bucketS, bucketS, sinceTS, untilTS)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	series := make(map[string][]models.ProbeBucket)
	for rows.Next() {
		var label, target, protocol string
		var ipVersion, samples, lostCount int
		var bucketTS int64
		var avgRTT, maxRTT, minRTT, avgJitter sql.NullFloat64

		if err := rows.Scan(
			&label, &target, &protocol, &ipVersion, &bucketTS,
			&samples, &lostCount, &avgRTT, &maxRTT, &minRTT, &avgJitter,
		); err != nil {
			return nil, err
		}
		lossPct := 0.0
		if samples > 0 {
			lossPct = models.Round2((float64(lostCount) / float64(samples)) * 100.0)
		}
		series[label] = append(series[label], models.ProbeBucket{
			TS:        bucketTS,
			Target:    target,
			Protocol:  protocol,
			IPVersion: ipVersion,
			Samples:   samples,
			LossPct:   lossPct,
			AvgRTT:    nullFloatPtr(avgRTT),
			MaxRTT:    nullFloatPtr(maxRTT),
			MinRTT:    nullFloatPtr(minRTT),
			AvgJitter: nullFloatPtr(avgJitter),
		})
	}
	return series, rows.Err()
}

func (d *Database) GetRecentProbeSummary(windowS float64) ([]models.ProbeSummary, error) {
	since := nowSec() - windowS
	rows, err := d.sql.Query(`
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
	`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.ProbeSummary, 0)
	for rows.Next() {
		var p models.ProbeSummary
		var lostCount int
		var avgRTT, maxRTT, avgJitter sql.NullFloat64
		if err := rows.Scan(
			&p.Label, &p.Target, &p.Protocol, &p.Iface, &p.IPVersion,
			&p.Samples, &lostCount, &avgRTT, &maxRTT, &avgJitter, &p.LastTS,
		); err != nil {
			return nil, err
		}
		if p.Samples > 0 {
			p.LossPct = models.Round2((float64(lostCount) / float64(p.Samples)) * 100.0)
		}
		p.AvgRTT = nullFloatPtr(avgRTT)
		p.MaxRTT = nullFloatPtr(maxRTT)
		p.AvgJitter = nullFloatPtr(avgJitter)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (d *Database) GetLatestInterfaces() ([]models.InterfaceSnapshot, error) {
	rows, err := d.sql.Query(`
		SELECT i.id, i.ts, i.iface, i.role, i.link_up, i.ipv4, i.ipv6, i.mac,
		       i.is_randomized_mac, i.default_gw, i.media, i.rssi_dbm, i.noise_dbm,
		       i.channel, i.tx_rate_mbps, i.mcs_index, i.ipkts, i.ierrs, i.opkts, i.oerrs, i.dual_homed
		FROM interface_snapshots i
		INNER JOIN (
			SELECT iface, MAX(ts) AS max_ts
			FROM interface_snapshots
			GROUP BY iface
		) latest ON i.iface = latest.iface AND i.ts = latest.max_ts
		ORDER BY i.role ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.InterfaceSnapshot, 0)
	for rows.Next() {
		var s models.InterfaceSnapshot
		var rssi, noise, mcs sql.NullInt64
		var txRate sql.NullFloat64
		if err := rows.Scan(
			&s.ID, &s.TS, &s.Iface, &s.Role, &s.LinkUp, &s.IPv4, &s.IPv6, &s.MAC,
			&s.IsRandomizedMAC, &s.DefaultGW, &s.Media, &rssi, &noise,
			&s.Channel, &txRate, &mcs, &s.IPkts, &s.IErrs, &s.OPkts, &s.OErrs, &s.DualHomed,
		); err != nil {
			return nil, err
		}
		s.RSSIDBm = nullIntPtr(rssi)
		s.NoiseDBm = nullIntPtr(noise)
		s.TxRateMbps = rawNullFloatPtr(txRate)
		s.MCSIndex = nullIntPtr(mcs)
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *Database) GetLatestRouters() (map[string]models.RouterSnapshot, error) {
	rows, err := d.sql.Query(`
		SELECT r.id, r.ts, r.source, r.online, r.uptime_s, r.firmware, r.update_channel,
		       r.wan_ip, r.lan_link, r.mesh_channel, r.gpon_state, r.gpon_rx_dbm, r.gpon_tx_dbm,
		       r.wifi_24_channel, r.wifi_5_channel, r.dmz_ip, r.raw_json
		FROM router_snapshots r
		INNER JOIN (
			SELECT source, MAX(ts) AS max_ts
			FROM router_snapshots
			GROUP BY source
		) latest ON r.source = latest.source AND r.ts = latest.max_ts
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	res := make(map[string]models.RouterSnapshot)
	for rows.Next() {
		var r models.RouterSnapshot
		var uptime, lanLink sql.NullInt64
		var rx, tx sql.NullFloat64
		if err := rows.Scan(
			&r.ID, &r.TS, &r.Source, &r.Online, &uptime, &r.Firmware, &r.UpdateChannel,
			&r.WANIP, &lanLink, &r.MeshChannel, &r.GPONState, &rx, &tx,
			&r.Wifi24Channel, &r.Wifi5Channel, &r.DMZIP, &r.RawJSON,
		); err != nil {
			return nil, err
		}
		r.UptimeS = nullIntPtr(uptime)
		r.LANLink = nullIntPtr(lanLink)
		r.GPONRxDBm = rawNullFloatPtr(rx)
		r.GPONTxDBm = rawNullFloatPtr(tx)
		r.Raw = map[string]any{}
		_ = json.Unmarshal([]byte(r.RawJSON), &r.Raw)
		res[r.Source] = r
	}
	return res, rows.Err()
}

func (d *Database) GetIncidents(sinceTS float64, limit int) ([]models.Incident, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.sql.Query(`
		SELECT id, ts, category, source, severity, note, auto_diagnosis, snapshot_json
		FROM incidents
		WHERE ts >= ?
		ORDER BY ts DESC
		LIMIT ?
	`, sinceTS, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.Incident, 0)
	for rows.Next() {
		var inc models.Incident
		var snapJSON string
		if err := rows.Scan(&inc.ID, &inc.TS, &inc.Category, &inc.Source, &inc.Severity, &inc.Note, &inc.AutoDiagnosis, &snapJSON); err != nil {
			return nil, err
		}
		inc.Snapshot = map[string]any{}
		_ = json.Unmarshal([]byte(snapJSON), &inc.Snapshot)
		out = append(out, inc)
	}
	return out, rows.Err()
}

func (d *Database) GetConfigChanges(sinceTS float64, limit int) ([]models.ConfigChange, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.sql.Query(`
		SELECT id, ts, scope, title, details
		FROM config_changes
		WHERE ts >= ?
		ORDER BY ts DESC
		LIMIT ?
	`, sinceTS, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.ConfigChange, 0)
	for rows.Next() {
		var ch models.ConfigChange
		if err := rows.Scan(&ch.ID, &ch.TS, &ch.Scope, &ch.Title, &ch.Details); err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	return out, rows.Err()
}

func (d *Database) GetDevices() ([]models.Device, error) {
	rows, err := d.sql.Query(`
		SELECT mac, first_seen, last_seen, ip, subnet, hostname, vendor,
		       is_randomized_mac, mdns_services, user_label, notes, seen_count
		FROM devices
		ORDER BY last_seen DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.Device, 0)
	for rows.Next() {
		var dev models.Device
		var mdnsJSON string
		if err := rows.Scan(
			&dev.MAC, &dev.FirstSeen, &dev.LastSeen, &dev.IP, &dev.Subnet, &dev.Hostname, &dev.Vendor,
			&dev.IsRandomizedMAC, &mdnsJSON, &dev.UserLabel, &dev.Notes, &dev.SeenCount,
		); err != nil {
			return nil, err
		}
		dev.MDNSServices = make([]string, 0)
		_ = json.Unmarshal([]byte(mdnsJSON), &dev.MDNSServices)
		if dev.MDNSServices == nil {
			dev.MDNSServices = make([]string, 0)
		}
		out = append(out, dev)
	}
	return out, rows.Err()
}

func (d *Database) GetRFSurveys(limit int) ([]models.RFSurvey, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.sql.Query(`
		SELECT id, ts, source, room, device_name, connected_ssid, connected_bssid, node_label,
		       band, channel, width_mhz, rssi_dbm, noise_dbm, link_mbps, wifi_standard,
		       lan_down_mbps, lan_up_mbps, lan_rtt_ms, lan_jitter_ms, lan_loss_pct,
		       nearby_aps_json, notes
		FROM rf_surveys
		ORDER BY ts DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.RFSurvey, 0)
	for rows.Next() {
		var s models.RFSurvey
		var ch, width, rssi, noise sql.NullInt64
		var link, down, up, rtt, jitter, loss sql.NullFloat64
		var apsJSON string
		if err := rows.Scan(
			&s.ID, &s.TS, &s.Source, &s.Room, &s.DeviceName, &s.ConnectedSSID, &s.ConnectedBSSID, &s.NodeLabel,
			&s.Band, &ch, &width, &rssi, &noise, &link, &s.WifiStandard,
			&down, &up, &rtt, &jitter, &loss, &apsJSON, &s.Notes,
		); err != nil {
			return nil, err
		}
		s.Channel = nullIntPtr(ch)
		s.WidthMHz = nullIntPtr(width)
		s.RSSIDBm = nullIntPtr(rssi)
		s.NoiseDBm = nullIntPtr(noise)
		s.LinkMbps = rawNullFloatPtr(link)
		s.LANDownMbps = rawNullFloatPtr(down)
		s.LANUpMbps = rawNullFloatPtr(up)
		s.LANRTTMs = rawNullFloatPtr(rtt)
		s.LANJitterMs = rawNullFloatPtr(jitter)
		s.LANLossPct = rawNullFloatPtr(loss)
		s.NearbyAPs = make([]models.NearbyAP, 0)
		_ = json.Unmarshal([]byte(apsJSON), &s.NearbyAPs)
		if s.NearbyAPs == nil {
			s.NearbyAPs = make([]models.NearbyAP, 0)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *Database) GetBufferbloatRuns(limit int) ([]models.BufferbloatRun, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.sql.Query(`
		SELECT id, ts, iface, down_mbps, up_mbps, idle_ms, loaded_ms, rpm,
		       transport_loaded_ms, rating, raw_json
		FROM bufferbloat_runs
		ORDER BY ts DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]models.BufferbloatRun, 0)
	for rows.Next() {
		var r models.BufferbloatRun
		var down, up, idle, loaded, trans sql.NullFloat64
		var rpm sql.NullInt64
		if err := rows.Scan(
			&r.ID, &r.TS, &r.Iface, &down, &up, &idle, &loaded, &rpm, &trans, &r.Rating, &r.RawJSON,
		); err != nil {
			return nil, err
		}
		r.DownMbps = rawNullFloatPtr(down)
		r.UpMbps = rawNullFloatPtr(up)
		r.IdleMs = rawNullFloatPtr(idle)
		r.LoadedMs = rawNullFloatPtr(loaded)
		r.RPM = nullIntPtr(rpm)
		r.TransportLoadedMs = rawNullFloatPtr(trans)
		r.Raw = map[string]any{}
		_ = json.Unmarshal([]byte(r.RawJSON), &r.Raw)
		out = append(out, r)
	}
	return out, rows.Err()
}
