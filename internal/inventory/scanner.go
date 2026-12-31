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

package inventory

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alexismp/netshooter/internal/models"
)

var arpLineRe = regexp.MustCompile(`^(\S+)\s+\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)\s+on\s+(\S+)`)

var mdnsServiceTypes = []struct {
	service  string
	friendly string
}{
	{"_googlecast._tcp", "Google Cast / Nest"},
	{"_airplay._tcp", "Apple AirPlay"},
	{"_raop._tcp", "Apple AirPlay Audio"},
	{"_hap._tcp", "Apple HomeKit"},
	{"_matter._tcp", "Matter Smart Home"},
	{"_ipp._tcp", "Network Printer"},
	{"_http._tcp", "Web / IoT Interface"},
	{"_smb._tcp", "File Sharing (Mac/NAS)"},
}

type ScanResult struct {
	TS            float64             `json:"ts"`
	Devices       []models.Device     `json:"devices"`
	MDNSInstances map[string][]string `json:"mdns_instances"`
}

func runCmdTimed(ctx context.Context, timeout time.Duration, name string, args ...string) string {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	_ = cmd.Run()
	return out.String()
}

func populateARPCache(subnets []string) {
	conn, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return
	}
	defer conn.Close()

	payload := []byte{0}
	for _, sub := range subnets {
		for hostID := 1; hostID < 255; hostID++ {
			ip := net.ParseIP(fmt.Sprintf("%s.%d", sub, hostID))
			if ip != nil {
				_, _ = conn.WriteTo(payload, &net.UDPAddr{IP: ip, Port: 9})
			}
		}
	}
	time.Sleep(450 * time.Millisecond)
}

func browseMDNS(ctx context.Context, timeout time.Duration) map[string][]string {
	var mu sync.Mutex
	found := make(map[string][]string)
	var wg sync.WaitGroup

	for _, svc := range mdnsServiceTypes {
		wg.Add(1)
		go func(stype, friendly string) {
			defer wg.Done()
			out := runCmdTimed(ctx, timeout, "/usr/bin/dns-sd", "-B", stype, "local.")
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, " Add ") {
					parts := strings.Fields(line)
					if len(parts) >= 7 {
						inst := strings.TrimSpace(strings.Join(parts[6:], " "))
						if inst != "" {
							mu.Lock()
							found[inst] = append(found[inst], friendly)
							mu.Unlock()
						}
					}
				}
			}
		}(svc.service, svc.friendly)
	}
	wg.Wait()
	return found
}

func reverseDNS(ctx context.Context, ip string) string {
	rctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(rctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

// ScanDevices scans local ARP tables across both subnets, merges Livebox hosts, and resolves OUI + randomized MACs.
func ScanDevices(ctx context.Context, liveboxRaw map[string]any) ScanResult {
	ts := float64(time.Now().UnixNano()) / 1e9
	populateARPCache([]string{"192.168.1", "192.168.86"})

	var arpOut string
	var mdnsMap map[string][]string
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		arpOut = runCmdTimed(ctx, 3*time.Second, "/usr/sbin/arp", "-an")
	}()
	go func() {
		defer wg.Done()
		mdnsMap = browseMDNS(ctx, 2*time.Second)
	}()
	wg.Wait()

	byMAC := make(map[string]*models.Device)
	for _, rawLine := range strings.Split(arpOut, "\n") {
		m := arpLineRe.FindStringSubmatch(strings.TrimSpace(rawLine))
		if m == nil {
			continue
		}
		rawHost, ip, rawMAC := m[1], m[2], m[3]
		lowMAC := strings.ToLower(rawMAC)
		if lowMAC == "ff:ff:ff:ff:ff:ff" || lowMAC == "(incomplete)" {
			continue
		}
		if strings.HasPrefix(ip, "224.") || strings.HasPrefix(ip, "239.") || strings.HasSuffix(ip, ".255") || strings.HasPrefix(ip, "169.254.") {
			continue
		}
		mac := NormalizeMAC(rawMAC)
		if len(mac) >= 2 {
			first, err := strconv.ParseInt(mac[:2], 16, 64)
			if err != nil || (first&0x01) != 0 {
				continue
			}
		}

		vendor, randomized := LookupVendor(mac)
		octets := strings.Split(ip, ".")
		subnet := ""
		if len(octets) >= 3 {
			subnet = strings.Join(octets[:3], ".") + ".0/24"
		}
		hostname := ""
		if rawHost != "?" {
			hostname = rawHost
		}
		if strings.Contains(hostname, "corp.google.com") && ip == "192.168.1.1" {
			hostname = "Orange Livebox 5 (Gateway)"
		} else if ip == "192.168.86.1" && hostname == "" {
			hostname = "Nest Wifi Pro (Entryway Gateway)"
		}
		if hostname == "" {
			if rev := reverseDNS(ctx, ip); rev != "" && !strings.Contains(rev, "corp.google.com") {
				hostname = rev
			}
		}
		randInt := 0
		if randomized {
			randInt = 1
		}
		byMAC[mac] = &models.Device{
			FirstSeen:       ts,
			LastSeen:        ts,
			MAC:             mac,
			IP:              ip,
			Subnet:          subnet,
			Hostname:        hostname,
			Vendor:          vendor,
			IsRandomizedMAC: randInt,
			MDNSServices:    make([]string, 0),
			SeenCount:       1,
		}
	}

	// Merge authenticated Livebox Hosts table if present
	if liveboxRaw != nil {
		if hosts, ok := liveboxRaw["hosts"].([]any); ok {
			for _, item := range hosts {
				h, ok := item.(map[string]any)
				if !ok {
					continue
				}
				phys, _ := h["PhysAddress"].(string)
				if phys == "" {
					continue
				}
				mac := NormalizeMAC(phys)
				vendor, randomized := LookupVendor(mac)
				ip, _ := h["IPAddress"].(string)
				name, _ := h["HostName"].(string)
				if name == "" {
					name, _ = h["Name"].(string)
				}
				if existing, ok := byMAC[mac]; ok {
					if name != "" && existing.Hostname == "" {
						existing.Hostname = name
					}
					if ip != "" && existing.IP == "" {
						existing.IP = ip
					}
				} else {
					subnet := ""
					if strings.HasPrefix(ip, "192.168.1.") {
						subnet = "192.168.1.0/24"
					}
					ifaceType, _ := h["InterfaceType"].(string)
					if ifaceType == "" {
						ifaceType = "LAN"
					}
					randInt := 0
					if randomized {
						randInt = 1
					}
					byMAC[mac] = &models.Device{
						FirstSeen:       ts,
						LastSeen:        ts,
						MAC:             mac,
						IP:              ip,
						Subnet:          subnet,
						Hostname:        name,
						Vendor:          vendor,
						IsRandomizedMAC: randInt,
						MDNSServices:    []string{fmt.Sprintf("Livebox (%s)", ifaceType)},
						SeenCount:       1,
					}
				}
			}
		}
	}

	devices := make([]models.Device, 0, len(byMAC))
	for _, dev := range byMAC {
		set := make(map[string]struct{})
		for _, s := range dev.MDNSServices {
			set[s] = struct{}{}
		}
		hLow := strings.ToLower(dev.Hostname)
		hShort := strings.SplitN(hLow, ".", 2)[0]
		for inst, svcList := range mdnsMap {
			instLow := strings.ToLower(inst)
			if hLow != "" && (strings.Contains(hLow, instLow) || (hShort != "" && strings.Contains(instLow, hShort))) {
				for _, s := range svcList {
					set[fmt.Sprintf("%s: %s", s, inst)] = struct{}{}
				}
			}
		}
		matched := make([]string, 0, len(set))
		for s := range set {
			matched = append(matched, s)
		}
		sort.Strings(matched)
		dev.MDNSServices = matched
		devices = append(devices, *dev)
	}

	return ScanResult{
		TS:            ts,
		Devices:       devices,
		MDNSInstances: mdnsMap,
	}
}
