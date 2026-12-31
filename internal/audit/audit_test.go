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

package audit

import (
	"testing"

	"github.com/alexismp/netshooter/internal/models"
)

func TestChannelOverlapDetection(t *testing.T) {
	aps := []models.NearbyAP{
		{SSID: "Nest 2.4", Band: "2.4GHz", Channel: models.IntPtr(1), WidthMHz: models.IntPtr(20), RSSIDBm: models.IntPtr(-55)},
		{SSID: "Livebox 2.4", Band: "2.4GHz", Channel: models.IntPtr(1), WidthMHz: models.IntPtr(20), RSSIDBm: models.IntPtr(-62)},
		{SSID: "Nest 5G", Band: "5GHz", Channel: models.IntPtr(36), WidthMHz: models.IntPtr(80), RSSIDBm: models.IntPtr(-60)},
		{SSID: "Livebox 5G", Band: "5GHz", Channel: models.IntPtr(112), WidthMHz: models.IntPtr(80), RSSIDBm: models.IntPtr(-58)},
		{SSID: "Nest 6G", Band: "6GHz", Channel: models.IntPtr(37), WidthMHz: models.IntPtr(160), RSSIDBm: models.IntPtr(-74)},
	}
	res := AnalyzeChannelOverlaps(aps)
	if res.OverlapCount != 1 {
		t.Fatalf("expected 1 overlap, got %d (%+v)", res.OverlapCount, res.Overlaps)
	}
	if res.Overlaps[0].Band != "2.4GHz" || res.Overlaps[0].ChA != 1 {
		t.Fatalf("unexpected overlap: %+v", res.Overlaps[0])
	}
}

func TestAuditFlagsDualHomingAndDoubleNAT(t *testing.T) {
	interfaces := []models.InterfaceSnapshot{
		{Iface: "en8", Role: "ethernet", LinkUp: 1, IPv4: "192.168.1.19", DefaultGW: "192.168.1.1", DualHomed: 1},
		{Iface: "en0", Role: "wifi", LinkUp: 1, IPv4: "192.168.86.169", DefaultGW: "192.168.86.1", IsRandomizedMAC: 1, MAC: "22:b6:1a:ad:86:7f", DualHomed: 1},
	}
	routers := map[string]models.RouterSnapshot{
		"nest":    {WANIP: "192.168.1.11", LANLink: models.IntPtr(0), MeshChannel: "37", Firmware: "3.78.561416", UpdateChannel: "beta-channel"},
		"livebox": {GPONState: "O5_Operation", Firmware: "SGFI", DMZIP: ""},
	}
	probes := []models.ProbeSummary{
		{Label: "livebox_lan", AvgRTT: models.FloatPtr(4.5), MaxRTT: models.FloatPtr(22.0), LossPct: 0.0},
		{Label: "meet_stun_udp", AvgRTT: models.FloatPtr(18.0), MaxRTT: models.FloatPtr(22.0), AvgJitter: models.FloatPtr(2.0), LossPct: 0.0},
	}
	rep := RunHealthAudit(interfaces, routers, probes, nil, nil, nil, nil)
	ids := make(map[string]bool)
	for _, f := range rep.Findings {
		ids[f.ID] = true
	}
	for _, want := range []string{"mac_dual_homed", "eth_gateway_jitter", "nest_double_nat_no_dmz"} {
		if !ids[want] {
			t.Fatalf("missing expected finding %q in %+v", want, rep.Findings)
		}
	}
	if rep.Score >= 70 {
		t.Fatalf("expected score < 70, got %d", rep.Score)
	}
}
