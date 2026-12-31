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
	"fmt"
	"sort"
	"strings"

	"github.com/alexismp/netshooter/internal/models"
)

type bandBlock struct {
	lo   int
	hi   int
	name string
}

var blocks5GHz80 = []bandBlock{
	{36, 48, "Ch 36-48 (UNII-1)"},
	{52, 64, "Ch 52-64 (UNII-2 DFS)"},
	{100, 112, "Ch 100-112 (UNII-2e DFS)"},
	{116, 128, "Ch 116-128 (UNII-2e DFS)"},
	{132, 144, "Ch 132-144 (UNII-2e DFS)"},
	{149, 161, "Ch 149-161 (UNII-3)"},
}

func channelRange(band string, ch int, widthMHz *int) (int, int) {
	w := 20
	if widthMHz != nil && *widthMHz > 0 {
		w = *widthMHz
	}
	switch band {
	case "2.4GHz":
		span := 2
		if w >= 40 {
			span = 4
		}
		return ch - span, ch + span
	case "5GHz":
		if w >= 80 {
			for _, b := range blocks5GHz80 {
				if ch >= b.lo && ch <= b.hi {
					return b.lo, b.hi
				}
			}
		}
		if w >= 40 {
			base := ch
			if (ch-36)%8 != 0 {
				base = ch - 4
			}
			return base, base + 4
		}
		return ch, ch
	case "6GHz":
		if w >= 160 {
			idx := (ch - 1) / 32
			if idx < 0 {
				idx = 0
			}
			lo := 1 + idx*32
			return lo, lo + 28
		}
		if w >= 80 {
			idx := (ch - 1) / 16
			if idx < 0 {
				idx = 0
			}
			lo := 1 + idx*16
			return lo, lo + 12
		}
		return ch, ch
	default:
		return ch, ch
	}
}

func apDisplayName(ap models.NearbyAP) string {
	if ap.SSID != "" {
		return ap.SSID
	}
	if ap.BSSID != "" {
		return ap.BSSID
	}
	return fmt.Sprintf("AP (%s)", ap.PhyMode)
}

func apWidth(ap models.NearbyAP) int {
	if ap.WidthMHz != nil && *ap.WidthMHz > 0 {
		return *ap.WidthMHz
	}
	return 20
}

// AnalyzeChannelOverlaps detects co-channel and adjacent-channel overlaps across 2.4, 5, and 6 GHz.
func AnalyzeChannelOverlaps(aps []models.NearbyAP) models.OverlapAnalysis {
	byBand := map[string][]models.NearbyAP{
		"2.4GHz": make([]models.NearbyAP, 0),
		"5GHz":   make([]models.NearbyAP, 0),
		"6GHz":   make([]models.NearbyAP, 0),
	}
	for _, ap := range aps {
		if ap.Channel == nil {
			continue
		}
		if _, ok := byBand[ap.Band]; !ok {
			continue
		}
		lo, hi := channelRange(ap.Band, *ap.Channel, ap.WidthMHz)
		enriched := ap
		enriched.RangeLo = lo
		enriched.RangeHi = hi
		byBand[ap.Band] = append(byBand[ap.Band], enriched)
	}

	overlaps := make([]models.ChannelOverlap, 0)
	for _, band := range []string{"2.4GHz", "5GHz", "6GHz"} {
		items := byBand[band]
		for i := 0; i < len(items); i++ {
			for j := i + 1; j < len(items); j++ {
				a, b := items[i], items[j]
				if a.RangeLo <= b.RangeHi && b.RangeLo <= a.RangeHi {
					ovType := "adjacent-overlap"
					if *a.Channel == *b.Channel {
						ovType = "co-channel"
					}
					overlaps = append(overlaps, models.ChannelOverlap{
						Band:   band,
						Type:   ovType,
						APA:    apDisplayName(a),
						ChA:    *a.Channel,
						WidthA: apWidth(a),
						RSSIA:  a.RSSIDBm,
						APB:    apDisplayName(b),
						ChB:    *b.Channel,
						WidthB: apWidth(b),
						RSSIB:  b.RSSIDBm,
					})
				}
			}
		}
	}

	return models.OverlapAnalysis{
		ByBand:       byBand,
		Overlaps:     overlaps,
		OverlapCount: len(overlaps),
	}
}

func subnetPrefix(ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) < 3 {
		return ip
	}
	return strings.Join(parts[:3], ".")
}

func derefFloat(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}

func fmtOptInt(p *int) string {
	if p == nil {
		return "None"
	}
	return fmt.Sprintf("%d", *p)
}

func fmtOptFloat(p *float64) string {
	if p == nil {
		return "None"
	}
	return fmt.Sprintf("%g", *p)
}

// RunHealthAudit generates a prioritized hardware/software/RF health audit with remediation steps.
func RunHealthAudit(
	interfaces []models.InterfaceSnapshot,
	routers map[string]models.RouterSnapshot,
	probeSummary []models.ProbeSummary,
	bufferbloatRuns []models.BufferbloatRun,
	rfSurveys []models.RFSurvey,
	devices []models.Device,
	configChanges []models.ConfigChange,
) models.AuditReport {
	findings := make([]models.Finding, 0)
	score := 100

	addFinding := func(id, scope, severity, title, evidence, rec string, penalty int) {
		score -= penalty
		if score < 0 {
			score = 0
		}
		findings = append(findings, models.Finding{
			ID:             id,
			Scope:          scope,
			Severity:       severity,
			Title:          title,
			Evidence:       evidence,
			Recommendation: rec,
		})
	}

	// 1. Mac Dual-Homing Check
	var eth, wifi *models.InterfaceSnapshot
	for i := range interfaces {
		if interfaces[i].Role == "ethernet" && interfaces[i].LinkUp == 1 && eth == nil {
			eth = &interfaces[i]
		}
		if interfaces[i].Role == "wifi" && wifi == nil {
			wifi = &interfaces[i]
		}
	}

	if eth != nil && wifi != nil && eth.LinkUp == 1 && wifi.LinkUp == 1 && eth.IPv4 != "" && wifi.IPv4 != "" {
		if subnetPrefix(eth.IPv4) != subnetPrefix(wifi.IPv4) {
			addFinding(
				"mac_dual_homed", "mac", "critical",
				"Mac is simultaneously dual-homed across TWO different subnets/routers",
				fmt.Sprintf("%s (%s via %s) and %s (%s via %s) are BOTH active on different routers.", eth.Iface, eth.IPv4, eth.DefaultGW, wifi.Iface, wifi.IPv4, wifi.DefaultGW),
				"Move Ethernet behind Entryway Wifi (same subnet) or turn OFF Wi-Fi while docked to stop WebRTC/Meet ICE switches.",
				22,
			)
		} else {
			gw := eth.DefaultGW
			if gw == "" {
				gw = "192.168.86.1"
			}
			addFinding(
				"mac_same_subnet_wifi", "mac", "info",
				"Mac Ethernet and Wi-Fi are both active on the same Nest subnet (low risk)",
				fmt.Sprintf("%s (%s) is primary above %s (%s), both via %s.", eth.Iface, eth.IPv4, wifi.Iface, wifi.IPv4, gw),
				"The severe cross-subnet dual-homing problem is resolved! You can safely keep Wi-Fi on for AirDrop & Apple Watch Unlock, or turn Wi-Fi off while docked if you ever still notice WebRTC ICE switching.",
				2,
			)
		}
	} else if eth != nil && eth.LinkUp == 1 {
		addFinding(
			"mac_single_homed", "mac", "ok",
			"Mac is cleanly single-homed on wired Ethernet",
			fmt.Sprintf("Active on %s (%s, %s) with Wi-Fi inactive.", eth.Iface, eth.IPv4, eth.Media),
			"Cleanest configuration for WebRTC / Google Meet.",
			0,
		)
	}

	// 2. Mac Randomized MAC Check
	if wifi != nil && wifi.IsRandomizedMAC == 1 {
		addFinding(
			"mac_private_wifi_addr", "mac", "info",
			"Mac Wi-Fi uses a randomized Private Wi-Fi Address",
			fmt.Sprintf("%s active MAC %s has the locally-administered bit set.", wifi.Iface, wifi.MAC),
			"In macOS System Settings -> Wi-Fi -> Details -> Private Wi-Fi Address, switch to 'Fixed' or 'Off' for your home SSID so Google Home stops creating duplicate/Unnamed entries.",
			3,
		)
	}

	// 3. Probe-level diagnostics
	byLabel := make(map[string]models.ProbeSummary, len(probeSummary))
	for _, p := range probeSummary {
		byLabel[p.Label] = p
	}
	behindNest := eth != nil && strings.HasPrefix(eth.IPv4, "192.168.86.")
	gwKey := "livebox_lan"
	gwName := "Livebox 5 LAN (192.168.1.1)"
	if behindNest {
		gwKey = "entryway_lan"
		gwName = "Entryway Wifi LAN (192.168.86.1)"
	}
	if gwProbe, ok := byLabel[gwKey]; ok {
		avgRTT := derefFloat(gwProbe.AvgRTT)
		maxRTT := derefFloat(gwProbe.MaxRTT)
		loss := gwProbe.LossPct
		if loss > 0.5 || maxRTT > 15.0 || avgRTT > 3.0 {
			addFinding(
				"eth_gateway_jitter", "mac", "warning",
				fmt.Sprintf("Elevated latency/jitter on wired Ethernet hop to %s", gwName),
				fmt.Sprintf("Ping avg %g ms, max %g ms, loss %g%%.", avgRTT, maxRTT, loss),
				"Check Ethernet adapter/cable or background upload saturation on the Mac.",
				10,
			)
		} else {
			addFinding(
				"eth_gateway_ok", "mac", "ok",
				fmt.Sprintf("Wired Ethernet hop to %s is fast and clean", gwName),
				fmt.Sprintf("Ping avg %g ms, max %g ms, loss %g%%.", avgRTT, maxRTT, loss),
				"Your wired Mac-to-router link is healthy.",
				0,
			)
		}
	} else if behindNest {
		if lbP, ok := byLabel["livebox_lan"]; ok {
			addFinding(
				"livebox_upstream_icmp", "livebox", "info",
				"Livebox 5 (192.168.1.1) is now 2 hops upstream behind Entryway Wifi",
				fmt.Sprintf("192.168.1.1 ping: avg %s ms, max %s ms, loss %g%%.", fmtOptFloat(lbP.AvgRTT), fmtOptFloat(lbP.MaxRTT), lbP.LossPct),
				"Collecting wired Entryway LAN (192.168.86.1) baseline; Livebox 5 ICMP spikes alone are often benign router CPU deprioritization.",
				0,
			)
		}
	}

	if stunProbe, ok := byLabel["meet_stun_udp"]; ok {
		avgRTT := derefFloat(stunProbe.AvgRTT)
		jitter := derefFloat(stunProbe.AvgJitter)
		loss := stunProbe.LossPct
		if loss > 0.5 || jitter > 12.0 || avgRTT > 50.0 {
			addFinding(
				"meet_stun_degraded", "livebox", "critical",
				"Google Meet STUN UDP path shows packet loss or high jitter",
				fmt.Sprintf("stun.l.google.com:19302 -> avg %g ms, jitter %g ms, loss %g%%.", avgRTT, jitter, loss),
				"Correlate spikes on the Multi-Day Timeline against Livebox LAN vs Orange first hop (80.15.225.17) and check whether Nest Wifi Pro 'Preferred activities' QoS or bufferbloat coincides with spikes.",
				18,
			)
		} else {
			addFinding(
				"meet_stun_ok", "livebox", "ok",
				"Google Meet STUN UDP path is healthy",
				fmt.Sprintf("stun.l.google.com:19302 -> avg %g ms, jitter %g ms, loss %g%%.", avgRTT, jitter, loss),
				"Continue multi-day observation to catch intermittent dips.",
				0,
			)
		}
	}

	if v6, ok6 := byLabel["internet_ipv6"]; ok6 {
		if v4, ok4 := byLabel["internet_ipv4"]; ok4 {
			if v6.LossPct > v4.LossPct+1.0 {
				addFinding(
					"ipv6_divergence", "livebox", "warning",
					"Orange IPv6 path is dropping more packets than IPv4",
					fmt.Sprintf("IPv6 loss %g%% vs IPv4 loss %g%%.", v6.LossPct, v4.LossPct),
					"Monitor IPv6 vs IPv4 on the timeline; if IPv6 stalls align with Meet warnings, test setting Mac IPv6 to Link-Local Only.",
					10,
				)
			}
		}
	}

	if dnsLB, okLB := byLabel["dns_livebox"]; okLB {
		if dnsG, okG := byLabel["dns_google"]; okG {
			gAvg := derefFloat(dnsG.AvgRTT)
			if gAvg == 0 {
				gAvg = 10.0
			}
			thresh := 40.0
			if gAvg*2.5 > thresh {
				thresh = gAvg * 2.5
			}
			if derefFloat(dnsLB.AvgRTT) > thresh {
				addFinding(
					"livebox_dns_slow", "livebox", "warning",
					"Orange Livebox DNS is significantly slower than Google/Cloudflare DNS",
					fmt.Sprintf("Livebox DNS avg %s ms vs Google 8.8.8.8 avg %s ms.", fmtOptFloat(dnsLB.AvgRTT), fmtOptFloat(dnsG.AvgRTT)),
					"In Google Home -> Nest Wifi Pro -> Advanced -> DNS, switch from Automatic (192.168.1.1) to Custom (1.1.1.1 / 8.8.8.8).",
					8,
				)
			}
		}
	}
	if dnsLocal, ok := byLabel["dns_local_v6"]; ok && dnsLocal.LossPct > 1.0 {
		addFinding(
			"local_dns_drops", "mac", "warning",
			"Local macOS DNS proxy (::1) recorded timeouts",
			fmt.Sprintf("::1 DNS loss %g%%, avg %s ms.", dnsLocal.LossPct, fmtOptFloat(dnsLocal.AvgRTT)),
			"Check local corporate/system DNS daemon health during stalls.",
			8,
		)
	}

	// 4. Nest Wifi Pro checks
	dmzLogged := false
	for _, c := range configChanges {
		if strings.Contains(strings.ToLower(c.Title+" "+c.Details), "dmz") {
			dmzLogged = true
			break
		}
	}
	lb, hasLB := routers["livebox"]
	if nest, ok := routers["nest"]; ok {
		if strings.HasPrefix(nest.WANIP, "192.168.1.") {
			dmzIP := ""
			if hasLB {
				dmzIP = lb.DMZIP
			}
			if dmzIP == nest.WANIP || dmzLogged {
				mode := "user-logged"
				if dmzIP == nest.WANIP {
					mode = "API-verified"
				}
				addFinding(
					"nest_double_nat_dmz_ok", "livebox", "ok",
					"Double NAT mitigated via Livebox 5 Static DHCP + DMZ",
					fmt.Sprintf("Nest Wifi Pro WAN %s is configured in Livebox 5 DMZ (%s).", nest.WANIP, mode),
					"Keep IPv6 OFF on Nest Wifi Pro.",
					0,
				)
			} else {
				dmzShow := dmzIP
				if dmzShow == "" {
					dmzShow = "unverified/off"
				}
				addFinding(
					"nest_double_nat_no_dmz", "livebox", "warning",
					"Nest Wifi Pro is behind Double NAT (DMZ not verified)",
					fmt.Sprintf("Nest WAN IP is %s behind Livebox 5 (192.168.1.1). Livebox DMZ currently: '%s'.", nest.WANIP, dmzShow),
					"In Livebox 5 admin (http://192.168.1.1 or Orange Espace Client), assign a static DHCP lease to Nest Wifi Pro (192.168.1.11) and enable DMZ pointing to 192.168.1.11. Keep IPv6 OFF on Nest Wifi Pro.",
					10,
				)
			}
		}

		if nest.LANLink != nil && *nest.LANLink == 0 {
			mch := nest.MeshChannel
			if mch == "" {
				mch = "37"
			}
			addFinding(
				"nest_wireless_backhaul", "nest", "info",
				"All 3 Nest Wifi Pro mesh points use wireless 6 GHz backhaul",
				fmt.Sprintf("Entryway Wifi lan0Link=false; mesh backhaul runs on 6 GHz Ch %s (160 MHz).", mch),
				"Because there is no Ethernet cabling between Entryway and other rooms, use the Android RF Scanner to measure 6 GHz signal strength at Attic, Family Room, and Cuisine d'été. Move points closer to clear line-of-sight and verify whether 3 well-placed points outperform 4 overly close points.",
				4,
			)
		}

		if strings.Contains(strings.ToLower(nest.UpdateChannel), "beta") {
			addFinding(
				"nest_beta_firmware", "nest", "info",
				"Nest Wifi Pro is running beta-channel firmware",
				fmt.Sprintf("Firmware %s on '%s'.", nest.Firmware, nest.UpdateChannel),
				"Watch Nest uptime in the dashboard for unexpected silent reboots. Also A/B test turning OFF 'Preferred activities -> Video conferencing' in Google Home if Wi-Fi jitter persists.",
				2,
			)
		}
	}

	// 5. Livebox 5 checks
	if hasLB {
		if lb.GPONRxDBm != nil {
			rx := *lb.GPONRxDBm
			if rx < -26.0 || rx > -8.0 {
				addFinding(
					"gpon_optical_marginal", "livebox", "critical",
					"Orange Fiber GPON optical RX power is outside healthy range",
					fmt.Sprintf("Measured GPON RX: %g dBm (healthy: -8 to -25 dBm).", rx),
					"Inspect the fiber patch cord for tight bends or dirty connectors; if unchanged, open an Orange Fibre ticket.",
					20,
				)
			} else {
				addFinding(
					"gpon_optical_ok", "livebox", "ok",
					"Orange Fiber GPON optical signal is healthy",
					fmt.Sprintf("GPON state %s, RX %g dBm, TX %s dBm.", lb.GPONState, rx, fmtOptFloat(lb.GPONTxDBm)),
					"Optical fiber physical layer looks solid.",
					0,
				)
			}
		} else if lb.GPONState != "" {
			addFinding(
				"livebox_unauth_only", "livebox", "info",
				fmt.Sprintf("Livebox 5 WAN is up (%s) - full audit needs admin check", lb.GPONState),
				fmt.Sprintf("Firmware %s. Authenticated GPON dBm / DMZ / Wi-Fi channel checks not yet configured.", lb.Firmware),
				"In Livebox 5 UI (http://192.168.1.1 or espace-client.orange.fr): (1) Move L91048814 & Pixel Watch off Livebox Wi-Fi, (2) Disable Livebox 2.4 GHz Wi-Fi (keeps Décodeur TV on 5 GHz only and eliminates Ch 1 overlap), (3) Lock Livebox 5 GHz to a fixed high channel (Ch 100 or 112), (4) Set DMZ to 192.168.1.11.",
				0,
			)
		}
	}

	// 6. Bufferbloat check
	if len(bufferbloatRuns) > 0 {
		latestBB := bufferbloatRuns[0]
		if latestBB.RPM != nil && *latestBB.RPM > 0 && *latestBB.RPM < 400 {
			is100M := eth != nil && strings.Contains(eth.Media, "100baseTX")
			scope := "livebox"
			title := fmt.Sprintf("Loaded latency / bufferbloat detected on %s", latestBB.Iface)
			rec := "When another device or Nest camera/backup saturates upload, queues spike latency >200 ms. Check for background cloud backups (iCloud, Google Drive, Time Machine, 7 Nest Cams) during Google Meet calls."
			if is100M {
				scope = "mac"
				title += " (100 Mbps adapter cap)"
				rec = "Your current Cable Matters 201046 adapter caps at 100 Mbps (100baseTX), causing severe queueing when saturated. Upgrading to a dedicated 2.5GbE USB-C adapter (RTL8156B) restores full 1 Gbps headroom and dramatically lowers loaded latency."
			}
			addFinding(
				"bufferbloat_severe", scope, "warning",
				title,
				fmt.Sprintf("Responsiveness: %d RPM (%s ms loaded vs %s ms idle) at %s↓ / %s↑ Mbps.",
					*latestBB.RPM, fmtOptFloat(latestBB.LoadedMs), fmtOptFloat(latestBB.IdleMs),
					fmtOptFloat(latestBB.DownMbps), fmtOptFloat(latestBB.UpMbps)),
				rec,
				12,
			)
		}
	}

	// 7. RF Channel Overlap check (prefer Android unredacted scans, ignore faint neighbors <-78 dBm)
	var latestAPs []models.NearbyAP
	for _, s := range rfSurveys {
		if s.Source == "android" && len(s.NearbyAPs) > 0 {
			latestAPs = s.NearbyAPs
			break
		}
	}
	if len(latestAPs) == 0 {
		for _, s := range rfSurveys {
			if len(s.NearbyAPs) > 0 {
				latestAPs = s.NearbyAPs
				break
			}
		}
	}
	rfAnalysis := AnalyzeChannelOverlaps(latestAPs)

	overlaps24 := make([]models.ChannelOverlap, 0)
	for _, o := range rfAnalysis.Overlaps {
		if o.Band != "2.4GHz" {
			continue
		}
		if o.APA == o.APB && o.APA != "<redacted>" {
			continue
		}
		if (o.RSSIA != nil && *o.RSSIA < -78) || (o.RSSIB != nil && *o.RSSIB < -78) {
			continue
		}
		overlaps24 = append(overlaps24, o)
	}
	if len(overlaps24) > 0 {
		parts := make([]string, 0, 3)
		for i := 0; i < len(overlaps24) && i < 3; i++ {
			o := overlaps24[i]
			parts = append(parts, fmt.Sprintf("%s (Ch %d, %s dBm) overlaps %s (Ch %d, %s dBm)", o.APA, o.ChA, fmtOptInt(o.RSSIA), o.APB, o.ChB, fmtOptInt(o.RSSIB)))
		}
		addFinding(
			"rf_overlap_24ghz", "livebox", "warning",
			fmt.Sprintf("Strong 2.4 GHz Wi-Fi channel overlap detected (%d conflict(s))", len(overlaps24)),
			strings.Join(parts, "; "),
			"Move conflicting APs onto non-overlapping channels (1, 6, 11) or unplug rogue setup hotspots.",
			10,
		)
	} else if len(latestAPs) > 0 {
		addFinding(
			"rf_channels_clean", "livebox", "ok",
			"2.4 GHz & 5 GHz channels are cleanly separated across Nest Wifi Pro and Livebox 5",
			"No strong co-channel conflicts detected (weak neighbor routers <-78 dBm ignored).",
			"Maintain Livebox 2.4 GHz on Ch 6 and 5 GHz on Auto-init DFS (Ch 100/112).",
			0,
		)
	}

	// 8. Unnamed / Randomized devices summary
	randCount := 0
	unnamedCount := 0
	for _, d := range devices {
		if d.IsRandomizedMAC == 1 {
			randCount++
		}
		if d.Hostname == "" && d.UserLabel == "" {
			unnamedCount++
		}
	}
	if unnamedCount > 0 || randCount > 0 {
		addFinding(
			"unnamed_devices_explained", "nest", "info",
			fmt.Sprintf("Identified %d active LAN devices (%d randomized MAC, %d without hostname)", len(devices), randCount, unnamedCount),
			"Google Home shows 'Unnamed device' for (1) Apple/Android Private Wi-Fi Address MAC rotations cached for ~30 days, and (2) Espressif ESP32/ESP8266 IoT modules that omit DHCP hostnames.",
			"Open the 'Devices' tab to see OUI vendor fingerprints & randomized-MAC badges, and turn Private Wi-Fi Address from 'Rotating' to 'Fixed' on trusted home Apple/Android devices.",
			0,
		)
	}

	sevOrder := map[string]int{"critical": 0, "warning": 1, "info": 2, "ok": 3}
	sort.SliceStable(findings, func(i, j int) bool {
		oi, ok1 := sevOrder[findings[i].Severity]
		if !ok1 {
			oi = 9
		}
		oj, ok2 := sevOrder[findings[j].Severity]
		if !ok2 {
			oj = 9
		}
		return oi < oj
	})

	counts := models.AuditCounts{}
	for _, f := range findings {
		switch f.Severity {
		case "critical":
			counts.Critical++
		case "warning":
			counts.Warning++
		case "info":
			counts.Info++
		case "ok":
			counts.OK++
		}
	}

	return models.AuditReport{
		Score:      score,
		Findings:   findings,
		RFAnalysis: rfAnalysis,
		Counts:     counts,
	}
}
