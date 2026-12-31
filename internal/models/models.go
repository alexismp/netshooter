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

package models

import "math"

// Round2 rounds a float64 to 2 decimal places.
func Round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// Round3 rounds a float64 to 3 decimal places.
func Round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}

// FloatPtr returns a pointer to a float64 value.
func FloatPtr(v float64) *float64 { return &v }

// IntPtr returns a pointer to an int value.
func IntPtr(v int) *int { return &v }

type ProbeSample struct {
	TS        float64  `json:"ts"`
	Target    string   `json:"target"`
	Label     string   `json:"label"`
	Protocol  string   `json:"protocol"`
	Iface     string   `json:"iface"`
	IPVersion int      `json:"ip_version"`
	RTTMs     *float64 `json:"rtt_ms"`
	JitterMs  *float64 `json:"jitter_ms"`
	Lost      int      `json:"lost"`
	Error     string   `json:"error"`
}

type ProbeBucket struct {
	TS        int64    `json:"ts"`
	Target    string   `json:"target"`
	Protocol  string   `json:"protocol"`
	IPVersion int      `json:"ip_version"`
	Samples   int      `json:"samples"`
	LossPct   float64  `json:"loss_pct"`
	AvgRTT    *float64 `json:"avg_rtt"`
	MaxRTT    *float64 `json:"max_rtt"`
	MinRTT    *float64 `json:"min_rtt"`
	AvgJitter *float64 `json:"avg_jitter"`
}

type ProbeSummary struct {
	Label     string   `json:"label"`
	Target    string   `json:"target"`
	Protocol  string   `json:"protocol"`
	Iface     string   `json:"iface"`
	IPVersion int      `json:"ip_version"`
	Samples   int      `json:"samples"`
	LossPct   float64  `json:"loss_pct"`
	AvgRTT    *float64 `json:"avg_rtt"`
	MaxRTT    *float64 `json:"max_rtt"`
	AvgJitter *float64 `json:"avg_jitter"`
	LastTS    float64  `json:"last_ts"`
}

type InterfaceSnapshot struct {
	ID              int64    `json:"id,omitempty"`
	TS              float64  `json:"ts"`
	Iface           string   `json:"iface"`
	Role            string   `json:"role"`
	LinkUp          int      `json:"link_up"`
	IPv4            string   `json:"ipv4"`
	IPv6            string   `json:"ipv6"`
	MAC             string   `json:"mac"`
	IsRandomizedMAC int      `json:"is_randomized_mac"`
	DefaultGW       string   `json:"default_gw"`
	Media           string   `json:"media"`
	RSSIDBm         *int     `json:"rssi_dbm"`
	NoiseDBm        *int     `json:"noise_dbm"`
	Channel         string   `json:"channel"`
	TxRateMbps      *float64 `json:"tx_rate_mbps"`
	MCSIndex        *int     `json:"mcs_index"`
	IPkts           int64    `json:"ipkts"`
	IErrs           int64    `json:"ierrs"`
	OPkts           int64    `json:"opkts"`
	OErrs           int64    `json:"oerrs"`
	DualHomed       int      `json:"dual_homed"`
}

type RouterSnapshot struct {
	ID            int64          `json:"id,omitempty"`
	TS            float64        `json:"ts"`
	Source        string         `json:"source"`
	Online        int            `json:"online"`
	UptimeS       *int           `json:"uptime_s"`
	Firmware      string         `json:"firmware"`
	UpdateChannel string         `json:"update_channel"`
	WANIP         string         `json:"wan_ip"`
	LANLink       *int           `json:"lan_link"`
	MeshChannel   string         `json:"mesh_channel"`
	GPONState     string         `json:"gpon_state"`
	GPONRxDBm     *float64       `json:"gpon_rx_dbm"`
	GPONTxDBm     *float64       `json:"gpon_tx_dbm"`
	Wifi24Channel string         `json:"wifi_24_channel"`
	Wifi5Channel  string         `json:"wifi_5_channel"`
	DMZIP         string         `json:"dmz_ip"`
	RawJSON       string         `json:"-"`
	Raw           map[string]any `json:"raw"`
}

type BufferbloatRun struct {
	ID                int64          `json:"id,omitempty"`
	TS                float64        `json:"ts"`
	Iface             string         `json:"iface"`
	DownMbps          *float64       `json:"down_mbps"`
	UpMbps            *float64       `json:"up_mbps"`
	IdleMs            *float64       `json:"idle_ms"`
	LoadedMs          *float64       `json:"loaded_ms"`
	RPM               *int           `json:"rpm"`
	TransportLoadedMs *float64       `json:"transport_loaded_ms"`
	Rating            string         `json:"rating"`
	RawJSON           string         `json:"-"`
	Raw               map[string]any `json:"raw"`
}

type Incident struct {
	ID            int64          `json:"id"`
	TS            float64        `json:"ts"`
	Category      string         `json:"category"`
	Source        string         `json:"source"`
	Severity      string         `json:"severity"`
	Note          string         `json:"note"`
	AutoDiagnosis string         `json:"auto_diagnosis"`
	Snapshot      map[string]any `json:"snapshot"`
}

type ConfigChange struct {
	ID      int64   `json:"id"`
	TS      float64 `json:"ts"`
	Scope   string  `json:"scope"`
	Title   string  `json:"title"`
	Details string  `json:"details"`
}

type Device struct {
	MAC             string   `json:"mac"`
	FirstSeen       float64  `json:"first_seen"`
	LastSeen        float64  `json:"last_seen"`
	IP              string   `json:"ip"`
	Subnet          string   `json:"subnet"`
	Hostname        string   `json:"hostname"`
	Vendor          string   `json:"vendor"`
	IsRandomizedMAC int      `json:"is_randomized_mac"`
	MDNSServices    []string `json:"mdns_services"`
	UserLabel       string   `json:"user_label"`
	Notes           string   `json:"notes"`
	SeenCount       int      `json:"seen_count"`
}

type NearbyAP struct {
	SSID        string `json:"ssid"`
	BSSID       string `json:"bssid"`
	PhyMode     string `json:"phy_mode"`
	Channel     *int   `json:"channel"`
	Band        string `json:"band"`
	WidthMHz    *int   `json:"width_mhz"`
	Security    string `json:"security"`
	RSSIDBm     *int   `json:"rssi_dbm"`
	NoiseDBm    *int   `json:"noise_dbm"`
	IsConnected bool   `json:"is_connected,omitempty"`
	RangeLo     int    `json:"range_lo,omitempty"`
	RangeHi     int    `json:"range_hi,omitempty"`
}

type RFSurvey struct {
	ID             int64      `json:"id,omitempty"`
	TS             float64    `json:"ts"`
	Source         string     `json:"source"`
	Room           string     `json:"room"`
	DeviceName     string     `json:"device_name"`
	ConnectedSSID  string     `json:"connected_ssid"`
	ConnectedBSSID string     `json:"connected_bssid"`
	NodeLabel      string     `json:"node_label"`
	Band           string     `json:"band"`
	Channel        *int       `json:"channel"`
	WidthMHz       *int       `json:"width_mhz"`
	RSSIDBm        *int       `json:"rssi_dbm"`
	NoiseDBm       *int       `json:"noise_dbm"`
	LinkMbps       *float64   `json:"link_mbps"`
	WifiStandard   string     `json:"wifi_standard"`
	LANDownMbps    *float64   `json:"lan_down_mbps"`
	LANUpMbps      *float64   `json:"lan_up_mbps"`
	LANRTTMs       *float64   `json:"lan_rtt_ms"`
	LANJitterMs    *float64   `json:"lan_jitter_ms"`
	LANLossPct     *float64   `json:"lan_loss_pct"`
	NearbyAPs      []NearbyAP `json:"nearby_aps"`
	Notes          string     `json:"notes"`
}

type BSSIDLabel struct {
	Label    string `json:"label"`
	NodeType string `json:"node_type"`
}

type Finding struct {
	ID             string `json:"id"`
	Scope          string `json:"scope"`
	Severity       string `json:"severity"`
	Title          string `json:"title"`
	Evidence       string `json:"evidence"`
	Recommendation string `json:"recommendation"`
}

type ChannelOverlap struct {
	Band   string `json:"band"`
	Type   string `json:"type"`
	APA    string `json:"ap_a"`
	ChA    int    `json:"ch_a"`
	WidthA int    `json:"width_a"`
	RSSIA  *int   `json:"rssi_a"`
	APB    string `json:"ap_b"`
	ChB    int    `json:"ch_b"`
	WidthB int    `json:"width_b"`
	RSSIB  *int   `json:"rssi_b"`
}

type OverlapAnalysis struct {
	ByBand       map[string][]NearbyAP `json:"by_band"`
	Overlaps     []ChannelOverlap      `json:"overlaps"`
	OverlapCount int                   `json:"overlap_count"`
}

type AuditCounts struct {
	Critical int `json:"critical"`
	Warning  int `json:"warning"`
	Info     int `json:"info"`
	OK       int `json:"ok"`
}

type AuditReport struct {
	Score      int             `json:"score"`
	Findings   []Finding       `json:"findings"`
	RFAnalysis OverlapAnalysis `json:"rf_analysis"`
	Counts     AuditCounts     `json:"counts"`
}

type LANURL struct {
	Iface string `json:"iface"`
	Role  string `json:"role"`
	URL   string `json:"url"`
}
