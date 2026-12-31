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

package probes

import (
	"context"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alexismp/netshooter/internal/models"
)

var (
	ifconfigHeaderRe = regexp.MustCompile(`^([a-zA-Z0-9]+):\s+flags=`)
	airportChanRe    = regexp.MustCompile(`(\d+)\s*\(([^,]+),\s*(\d+)MHz\)`)
	airportChanNumRe = regexp.MustCompile(`(\d+)`)
	signalNoiseRe    = regexp.MustCompile(`(-?\d+)\s*dBm\s*/\s*(-?\d+)\s*dBm`)
	floatNumRe       = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)`)
	intNumRe         = regexp.MustCompile(`(\d+)`)
)

// IsRandomizedMAC returns true if the IEEE 802 locally-administered bit (0x02) is set on a unicast MAC.
func IsRandomizedMAC(mac string) bool {
	cleaned := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(mac)), "-", ":")
	parts := strings.Split(cleaned, ":")
	if len(parts) != 6 {
		return false
	}
	firstOctet, err := strconv.ParseInt(parts[0], 16, 64)
	if err != nil {
		return false
	}
	return (firstOctet&0x01) == 0 && (firstOctet&0x02) != 0
}

func runCmd(ctx context.Context, timeout time.Duration, name string, args ...string) string {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(cctx, name, args...).Output()
	if err != nil && len(out) == 0 {
		return ""
	}
	return string(out)
}

type IfconfigInfo struct {
	Iface  string
	LinkUp int
	IPv4   string
	IPv6   string
	MAC    string
	Media  string
}

// ParseIfconfig parses macOS `ifconfig -a` output into per-interface metadata.
func ParseIfconfig(output string) map[string]*IfconfigInfo {
	interfaces := make(map[string]*IfconfigInfo)
	var current *IfconfigInfo
	for _, line := range strings.Split(output, "\n") {
		if m := ifconfigHeaderRe.FindStringSubmatch(line); m != nil {
			current = &IfconfigInfo{Iface: m[1]}
			interfaces[m[1]] = current
			continue
		}
		if current == nil {
			continue
		}
		stripped := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(stripped, "ether "):
			if parts := strings.Fields(stripped); len(parts) >= 2 {
				current.MAC = strings.ToLower(parts[1])
			}
		case strings.HasPrefix(stripped, "inet "):
			if parts := strings.Fields(stripped); len(parts) >= 2 && !strings.HasPrefix(parts[1], "169.254.") {
				current.IPv4 = parts[1]
			}
		case strings.HasPrefix(stripped, "inet6 "):
			if parts := strings.Fields(stripped); len(parts) >= 2 {
				addr := strings.SplitN(parts[1], "%", 2)[0]
				if !strings.HasPrefix(addr, "fe80:") && (current.IPv6 == "" || strings.HasPrefix(addr, "2")) {
					current.IPv6 = addr
				}
			}
		case strings.HasPrefix(stripped, "media:"):
			current.Media = strings.TrimSpace(strings.TrimPrefix(stripped, "media:"))
		case strings.HasPrefix(stripped, "status:"):
			if strings.Contains(stripped, "active") {
				current.LinkUp = 1
			} else {
				current.LinkUp = 0
			}
		}
	}
	return interfaces
}

// ParseDefaultRoutes returns interface -> default IPv4 gateway from `netstat -rn`.
func ParseDefaultRoutes(netstatRN string) map[string]string {
	gws := make(map[string]string)
	inInet := false
	for _, line := range strings.Split(netstatRN, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "Internet:" {
			inInet = true
			continue
		}
		if trimmed == "Internet6:" {
			inInet = false
			continue
		}
		if inInet && strings.HasPrefix(line, "default ") {
			parts := strings.Fields(line)
			if len(parts) >= 4 {
				gw, iface := parts[1], parts[3]
				if _, exists := gws[iface]; !exists {
					gws[iface] = gw
				}
			}
		}
	}
	return gws
}

type NetstatCounters struct {
	IPkts int64
	IErrs int64
	OPkts int64
	OErrs int64
}

// ParseNetstatCounters parses `netstat -I <iface> -b` first Link row counters.
func ParseNetstatCounters(output string) NetstatCounters {
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "<Link#") {
			parts := strings.Fields(line)
			if len(parts) >= 10 {
				ipkts, err1 := strconv.ParseInt(parts[4], 10, 64)
				ierrs, err2 := strconv.ParseInt(parts[5], 10, 64)
				opkts, err3 := strconv.ParseInt(parts[7], 10, 64)
				oerrs, err4 := strconv.ParseInt(parts[8], 10, 64)
				if err1 == nil && err2 == nil && err3 == nil && err4 == nil {
					return NetstatCounters{IPkts: ipkts, IErrs: ierrs, OPkts: opkts, OErrs: oerrs}
				}
			}
		}
	}
	return NetstatCounters{}
}

type CurrentWiFiRF struct {
	RSSIDBm    *int     `json:"rssi_dbm"`
	NoiseDBm   *int     `json:"noise_dbm"`
	Channel    string   `json:"channel"`
	ChannelNum *int     `json:"channel_num"`
	Band       string   `json:"band"`
	WidthMHz   *int     `json:"width_mhz"`
	TxRateMbps *float64 `json:"tx_rate_mbps"`
	MCSIndex   *int     `json:"mcs_index"`
	PhyMode    string   `json:"phy_mode"`
	Security   string   `json:"security"`
}

type AirportRFData struct {
	Current   CurrentWiFiRF     `json:"current"`
	NearbyAPs []models.NearbyAP `json:"nearby_aps"`
}

func parseAirportChannel(val string) (*int, string, *int) {
	v := strings.TrimSpace(val)
	if m := airportChanRe.FindStringSubmatch(v); m != nil {
		ch, _ := strconv.Atoi(m[1])
		w, _ := strconv.Atoi(m[3])
		bandRaw := strings.TrimSpace(m[2])
		band := "5GHz"
		if strings.Contains(bandRaw, "2G") {
			band = "2.4GHz"
		} else if strings.Contains(bandRaw, "6G") {
			band = "6GHz"
		}
		return models.IntPtr(ch), band, models.IntPtr(w)
	}
	if m := airportChanNumRe.FindStringSubmatch(v); m != nil {
		ch, _ := strconv.Atoi(m[1])
		return models.IntPtr(ch), "", nil
	}
	return nil, "", nil
}

// ParseAirportProfiler parses `system_profiler SPAirPortDataType` for current Wi-Fi and nearby APs.
func ParseAirportProfiler(output string) AirportRFData {
	res := AirportRFData{
		NearbyAPs: make([]models.NearbyAP, 0),
	}
	section := "none"
	var apBuf *models.NearbyAP

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "awdl0:" {
			break
		}
		if line == "Current Network Information:" {
			section = "current"
			continue
		}
		if line == "Other Local Wi-Fi Networks:" {
			section = "other"
			continue
		}

		switch section {
		case "current":
			switch {
			case strings.HasPrefix(line, "Channel:"):
				val := strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
				ch, band, width := parseAirportChannel(val)
				res.Current.Channel = val
				res.Current.ChannelNum = ch
				res.Current.Band = band
				res.Current.WidthMHz = width
			case strings.HasPrefix(line, "Signal / Noise:"):
				if m := signalNoiseRe.FindStringSubmatch(line); m != nil {
					rssi, _ := strconv.Atoi(m[1])
					noise, _ := strconv.Atoi(m[2])
					res.Current.RSSIDBm = models.IntPtr(rssi)
					res.Current.NoiseDBm = models.IntPtr(noise)
				}
			case strings.HasPrefix(line, "Transmit Rate:"):
				if m := floatNumRe.FindStringSubmatch(line); m != nil {
					rate, _ := strconv.ParseFloat(m[1], 64)
					res.Current.TxRateMbps = models.FloatPtr(rate)
				}
			case strings.HasPrefix(line, "MCS Index:"):
				if m := intNumRe.FindStringSubmatch(line); m != nil {
					mcs, _ := strconv.Atoi(m[1])
					res.Current.MCSIndex = models.IntPtr(mcs)
				}
			case strings.HasPrefix(line, "PHY Mode:"):
				res.Current.PhyMode = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			case strings.HasPrefix(line, "Security:"):
				res.Current.Security = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			}
		case "other":
			if strings.HasPrefix(rawLine, "            ") && !strings.HasPrefix(rawLine, "              ") && strings.HasSuffix(line, ":") {
				if apBuf != nil && apBuf.Channel != nil {
					res.NearbyAPs = append(res.NearbyAPs, *apBuf)
				}
				apBuf = &models.NearbyAP{
					SSID: strings.TrimSpace(strings.TrimSuffix(line, ":")),
				}
			} else if apBuf != nil {
				switch {
				case strings.HasPrefix(line, "PHY Mode:"):
					apBuf.PhyMode = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
				case strings.HasPrefix(line, "Channel:"):
					ch, band, width := parseAirportChannel(strings.SplitN(line, ":", 2)[1])
					apBuf.Channel = ch
					apBuf.Band = band
					apBuf.WidthMHz = width
				case strings.HasPrefix(line, "Security:"):
					apBuf.Security = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
				case strings.HasPrefix(line, "Signal / Noise:"):
					if m := signalNoiseRe.FindStringSubmatch(line); m != nil {
						rssi, _ := strconv.Atoi(m[1])
						noise, _ := strconv.Atoi(m[2])
						apBuf.RSSIDBm = models.IntPtr(rssi)
						apBuf.NoiseDBm = models.IntPtr(noise)
					}
				}
			}
		}
	}

	if apBuf != nil && apBuf.Channel != nil {
		res.NearbyAPs = append(res.NearbyAPs, *apBuf)
	}

	if res.Current.ChannelNum != nil {
		connected := models.NearbyAP{
			SSID:        "Connected (Nest Wifi Pro)",
			PhyMode:     res.Current.PhyMode,
			Channel:     res.Current.ChannelNum,
			Band:        res.Current.Band,
			WidthMHz:    res.Current.WidthMHz,
			Security:    res.Current.Security,
			RSSIDBm:     res.Current.RSSIDBm,
			NoiseDBm:    res.Current.NoiseDBm,
			IsConnected: true,
		}
		res.NearbyAPs = append([]models.NearbyAP{connected}, res.NearbyAPs...)
	}
	return res
}

type MacTelemetryResult struct {
	TS        float64                    `json:"ts"`
	EthIface  string                     `json:"eth_iface"`
	EthIP     string                     `json:"eth_ip"`
	WifiIface string                     `json:"wifi_iface"`
	WifiIP    string                     `json:"wifi_ip"`
	DualHomed bool                       `json:"dual_homed"`
	Snapshots []models.InterfaceSnapshot `json:"snapshots"`
	RF        AirportRFData              `json:"rf"`
}

// CollectMacTelemetry gathers macOS Ethernet + Wi-Fi interface states, routes, dual-homing, and optional RF scan.
func CollectMacTelemetry(ctx context.Context, preferredEth, wifiIface string, includeWifiScan bool) MacTelemetryResult {
	if wifiIface == "" {
		wifiIface = "en0"
	}
	ts := nowSec()

	var ifconfigOut, netstatOut string
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		ifconfigOut = runCmd(ctx, 8*time.Second, "/sbin/ifconfig", "-a")
	}()
	go func() {
		defer wg.Done()
		netstatOut = runCmd(ctx, 8*time.Second, "/usr/sbin/netstat", "-rn")
	}()
	wg.Wait()

	ifaces := ParseIfconfig(ifconfigOut)
	gws := ParseDefaultRoutes(netstatOut)

	ethIface := preferredEth
	if ethIface == "" || ifaces[ethIface] == nil {
		ethIface = ""
		for name, info := range ifaces {
			if strings.HasPrefix(name, "en") && name != wifiIface && info.LinkUp == 1 && info.IPv4 != "" {
				ethIface = name
				break
			}
		}
	}

	wifiInfo := ifaces[wifiIface]
	if wifiInfo == nil {
		wifiInfo = &IfconfigInfo{Iface: wifiIface}
	}
	var ethInfo *IfconfigInfo
	if ethIface != "" {
		ethInfo = ifaces[ethIface]
		if ethInfo == nil {
			ethInfo = &IfconfigInfo{Iface: ethIface}
		}
	}

	dualHomed := ethInfo != nil && ethInfo.LinkUp == 1 && ethInfo.IPv4 != "" && wifiInfo.LinkUp == 1 && wifiInfo.IPv4 != ""
	dualHomedInt := 0
	if dualHomed {
		dualHomedInt = 1
	}

	var ethCntOut, wifiCntOut, airportOut string
	wg.Add(3)
	go func() {
		defer wg.Done()
		if ethIface != "" {
			ethCntOut = runCmd(ctx, 8*time.Second, "/usr/sbin/netstat", "-I", ethIface, "-b")
		}
	}()
	go func() {
		defer wg.Done()
		wifiCntOut = runCmd(ctx, 8*time.Second, "/usr/sbin/netstat", "-I", wifiIface, "-b")
	}()
	go func() {
		defer wg.Done()
		if includeWifiScan && wifiInfo.LinkUp == 1 {
			airportOut = runCmd(ctx, 12*time.Second, "/usr/sbin/system_profiler", "SPAirPortDataType")
		}
	}()
	wg.Wait()

	ethCnt := ParseNetstatCounters(ethCntOut)
	wifiCnt := ParseNetstatCounters(wifiCntOut)
	rfData := AirportRFData{NearbyAPs: make([]models.NearbyAP, 0)}
	if airportOut != "" {
		rfData = ParseAirportProfiler(airportOut)
	}

	snapshots := make([]models.InterfaceSnapshot, 0, 2)
	ethIP := ""
	if ethInfo != nil {
		ethIP = ethInfo.IPv4
		randInt := 0
		if IsRandomizedMAC(ethInfo.MAC) {
			randInt = 1
		}
		snapshots = append(snapshots, models.InterfaceSnapshot{
			TS:              ts,
			Iface:           ethIface,
			Role:            "ethernet",
			LinkUp:          ethInfo.LinkUp,
			IPv4:            ethInfo.IPv4,
			IPv6:            ethInfo.IPv6,
			MAC:             ethInfo.MAC,
			IsRandomizedMAC: randInt,
			DefaultGW:       gws[ethIface],
			Media:           ethInfo.Media,
			IPkts:           ethCnt.IPkts,
			IErrs:           ethCnt.IErrs,
			OPkts:           ethCnt.OPkts,
			OErrs:           ethCnt.OErrs,
			DualHomed:       dualHomedInt,
		})
	}

	wifiRandInt := 0
	if IsRandomizedMAC(wifiInfo.MAC) {
		wifiRandInt = 1
	}
	snapshots = append(snapshots, models.InterfaceSnapshot{
		TS:              ts,
		Iface:           wifiIface,
		Role:            "wifi",
		LinkUp:          wifiInfo.LinkUp,
		IPv4:            wifiInfo.IPv4,
		IPv6:            wifiInfo.IPv6,
		MAC:             wifiInfo.MAC,
		IsRandomizedMAC: wifiRandInt,
		DefaultGW:       gws[wifiIface],
		Media:           wifiInfo.Media,
		RSSIDBm:         rfData.Current.RSSIDBm,
		NoiseDBm:        rfData.Current.NoiseDBm,
		Channel:         rfData.Current.Channel,
		TxRateMbps:      rfData.Current.TxRateMbps,
		MCSIndex:        rfData.Current.MCSIndex,
		IPkts:           wifiCnt.IPkts,
		IErrs:           wifiCnt.IErrs,
		OPkts:           wifiCnt.OPkts,
		OErrs:           wifiCnt.OErrs,
		DualHomed:       dualHomedInt,
	})

	return MacTelemetryResult{
		TS:        ts,
		EthIface:  ethIface,
		EthIP:     ethIP,
		WifiIface: wifiIface,
		WifiIP:    wifiInfo.IPv4,
		DualHomed: dualHomed,
		Snapshots: snapshots,
		RF:        rfData,
	}
}
