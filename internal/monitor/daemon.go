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

package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/alexismp/netshooter/internal/config"
	"github.com/alexismp/netshooter/internal/db"
	"github.com/alexismp/netshooter/internal/inventory"
	"github.com/alexismp/netshooter/internal/models"
	"github.com/alexismp/netshooter/internal/probes"
)

// Daemon orchestrates all continuous background telemetry loops and WebSocket fan-out.
type Daemon struct {
	Settings config.Settings
	DB       *db.Database
	Jitter   *probes.JitterTracker

	mu                sync.RWMutex
	ethIface          string
	ethIP             string
	wifiIface         string
	wifiIP            string
	hasIPv6           bool
	lastNestUptime    *int
	lastLiveboxRaw    map[string]any
	latestFastSamples []models.ProbeSample

	wsMu      sync.Mutex
	wsClients map[chan map[string]any]struct{}

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewDaemon(settings config.Settings, store *db.Database) *Daemon {
	return &Daemon{
		Settings:          settings,
		DB:                store,
		Jitter:            probes.NewJitterTracker(),
		ethIface:          settings.EthIface,
		wifiIface:         settings.WifiIface,
		lastLiveboxRaw:    map[string]any{},
		latestFastSamples: make([]models.ProbeSample, 0),
		wsClients:         make(map[chan map[string]any]struct{}),
	}
}

func (d *Daemon) EthIface() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.ethIface
}

func (d *Daemon) LatestFastSamples() []models.ProbeSample {
	d.mu.RLock()
	defer d.mu.RUnlock()
	cp := make([]models.ProbeSample, len(d.latestFastSamples))
	copy(cp, d.latestFastSamples)
	return cp
}

func (d *Daemon) Subscribe() chan map[string]any {
	ch := make(chan map[string]any, 64)
	d.wsMu.Lock()
	d.wsClients[ch] = struct{}{}
	d.wsMu.Unlock()
	return ch
}

func (d *Daemon) Unsubscribe(ch chan map[string]any) {
	d.wsMu.Lock()
	delete(d.wsClients, ch)
	d.wsMu.Unlock()
}

func (d *Daemon) Broadcast(event map[string]any) {
	d.wsMu.Lock()
	defer d.wsMu.Unlock()
	for ch := range d.wsClients {
		select {
		case ch <- event:
		default:
			// Drop oldest so slow browsers never stall background probes.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- event:
			default:
			}
		}
	}
}

func (d *Daemon) GetLiveboxPassword() string {
	if pw := d.DB.GetKV("livebox_password", ""); pw != "" {
		return pw
	}
	return d.Settings.LiveboxPassword
}

// Start runs an initial discovery pass and launches all 5 continuous background loops.
func (d *Daemon) Start(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	d.cancel = cancel

	d.CollectMac(ctx, true)
	d.PollRouters(ctx)
	d.ScanDevices(ctx)

	loops := []struct {
		name string
		fn   func(context.Context)
	}{
		{"fast_probes", d.loopFastProbes},
		{"dns_probes", d.loopDNS},
		{"mac_telemetry", d.loopMac},
		{"router_poll", d.loopRouters},
		{"device_scan", d.loopDevices},
	}
	for _, l := range loops {
		d.wg.Add(1)
		go func(fn func(context.Context)) {
			defer d.wg.Done()
			fn(ctx)
		}(l.fn)
	}
	log.Printf("NetShooter Go daemon started with %d background loops", len(loops))
}

// Stop cancels all background goroutines and waits for clean exit.
func (d *Daemon) Stop() {
	if d.cancel != nil {
		d.cancel()
	}
	d.wg.Wait()
}

func (d *Daemon) CollectMac(ctx context.Context, includeWifiScan bool) probes.MacTelemetryResult {
	info := probes.CollectMacTelemetry(ctx, d.Settings.EthIface, d.Settings.WifiIface, includeWifiScan)

	hasV6 := false
	for _, snap := range info.Snapshots {
		if strings.HasPrefix(snap.IPv6, "2") {
			hasV6 = true
		}
		if err := d.DB.InsertInterfaceSnapshot(snap); err != nil {
			log.Printf("insert interface snapshot error: %v", err)
		}
	}

	d.mu.Lock()
	d.ethIface = info.EthIface
	d.ethIP = info.EthIP
	d.wifiIface = info.WifiIface
	d.wifiIP = info.WifiIP
	d.hasIPv6 = hasV6
	d.mu.Unlock()

	if includeWifiScan && len(info.RF.NearbyAPs) > 0 {
		cur := info.RF.Current
		_, err := d.DB.InsertRFSurvey(models.RFSurvey{
			TS:            info.TS,
			Source:        "mac",
			Room:          "Desk (Mac)",
			DeviceName:    "Mac",
			ConnectedSSID: "Nest Wifi Pro",
			NodeLabel:     "Auto (Mac Wi-Fi)",
			Band:          cur.Band,
			Channel:       cur.ChannelNum,
			WidthMHz:      cur.WidthMHz,
			RSSIDBm:       cur.RSSIDBm,
			NoiseDBm:      cur.NoiseDBm,
			LinkMbps:      cur.TxRateMbps,
			WifiStandard:  cur.PhyMode,
			NearbyAPs:     info.RF.NearbyAPs,
			Notes:         "Automated macOS CoreWLAN spectrum snapshot",
		})
		if err != nil {
			log.Printf("insert mac RF survey error: %v", err)
		}
	}
	return info
}

func (d *Daemon) PollRouters(ctx context.Context) {
	var nest, livebox models.RouterSnapshot
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		nest = probes.PollNestWifi(ctx, d.Settings.NestHost, 3500*time.Millisecond)
	}()
	go func() {
		defer wg.Done()
		livebox = probes.PollLivebox(ctx, d.Settings.LiveboxHost, d.Settings.LiveboxUser, d.GetLiveboxPassword(), 4*time.Second)
	}()
	wg.Wait()

	// Detect silent Nest Wifi Pro reboot
	d.mu.Lock()
	prevUp := d.lastNestUptime
	if nest.UptimeS != nil {
		u := *nest.UptimeS
		d.lastNestUptime = &u
	}
	var lbRaw map[string]any
	if err := json.Unmarshal([]byte(livebox.RawJSON), &lbRaw); err == nil && lbRaw != nil {
		d.lastLiveboxRaw = lbRaw
	}
	d.mu.Unlock()

	if nest.UptimeS != nil && prevUp != nil && *nest.UptimeS < *prevUp-60 {
		note := fmt.Sprintf("Nest Wifi Pro reboot detected (uptime dropped from %ds to %ds)", *prevUp, *nest.UptimeS)
		_, _ = d.DB.InsertIncident(
			"drop", note, "auto", "critical",
			"Primary Nest Wifi Pro router (Entryway Wifi) rebooted or crashed.",
			map[string]any{"nest": nest}, nil,
		)
	}

	_ = d.DB.InsertRouterSnapshot(nest)
	_ = d.DB.InsertRouterSnapshot(livebox)
}

func (d *Daemon) ScanDevices(ctx context.Context) inventory.ScanResult {
	d.mu.RLock()
	lbRaw := d.lastLiveboxRaw
	d.mu.RUnlock()

	res := inventory.ScanDevices(ctx, lbRaw)
	for _, dev := range res.Devices {
		if err := d.DB.UpsertDevice(dev); err != nil {
			log.Printf("upsert device error: %v", err)
		}
	}
	return res
}

func (d *Daemon) loopFastProbes(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		t0 := time.Now()

		d.mu.RLock()
		ethIface, ethIP := d.ethIface, d.ethIP
		wifiIface, wifiIP := d.wifiIface, d.wifiIP
		hasIPv6 := d.hasIPv6
		d.mu.RUnlock()

		ethGW := d.Settings.LiveboxHost
		if strings.HasPrefix(ethIP, "192.168.86.") {
			ethGW = d.Settings.NestHost
		}

		type probeFn func() models.ProbeSample
		tasks := []probeFn{
			func() models.ProbeSample {
				return probes.ProbeICMP(ctx, d.Settings.LiveboxHost, "livebox_lan", 4, ethIP, ethIface, 1200*time.Millisecond)
			},
			func() models.ProbeSample {
				return probes.ProbeICMP(ctx, d.Settings.ISPHopIP, "orange_isp_hop", 4, "", "", 1200*time.Millisecond)
			},
			func() models.ProbeSample {
				return probes.ProbeICMP(ctx, d.Settings.IPv4Target, "internet_ipv4", 4, "", "", 1200*time.Millisecond)
			},
			func() models.ProbeSample {
				return probes.ProbeICMP(ctx, d.Settings.IPv4AltTarget, "internet_ipv4_cf", 4, "", "", 1200*time.Millisecond)
			},
			func() models.ProbeSample {
				return probes.ProbeSTUNUDP(ctx, d.Settings.STUNHost, d.Settings.STUNPort, 1500*time.Millisecond)
			},
		}
		if ethGW == d.Settings.NestHost && ethIP != "" {
			tasks = append(tasks, func() models.ProbeSample {
				return probes.ProbeICMP(ctx, d.Settings.NestHost, "entryway_lan", 4, ethIP, ethIface, 1200*time.Millisecond)
			})
		}
		if wifiIP != "" {
			tasks = append(tasks, func() models.ProbeSample {
				return probes.ProbeICMP(ctx, d.Settings.NestHost, "nest_wifi", 4, wifiIP, wifiIface, 1200*time.Millisecond)
			})
		}
		if hasIPv6 {
			tasks = append(tasks, func() models.ProbeSample {
				return probes.ProbeICMP(ctx, d.Settings.IPv6Target, "internet_ipv6", 6, "", "", 1200*time.Millisecond)
			})
		}

		samples := make([]models.ProbeSample, len(tasks))
		var wg sync.WaitGroup
		for i, fn := range tasks {
			wg.Add(1)
			go func(idx int, run probeFn) {
				defer wg.Done()
				samples[idx] = run()
			}(i, fn)
		}
		wg.Wait()

		d.Jitter.Enrich(samples)
		if err := d.DB.InsertProbeSamples(samples); err != nil {
			log.Printf("insert probe samples error: %v", err)
		}

		d.mu.Lock()
		d.latestFastSamples = samples
		d.mu.Unlock()

		if anomaly := d.Jitter.EvaluateAnomaly(samples, 90.0); anomaly != nil {
			if incID, err := d.DB.InsertIncident(
				anomaly.Category, anomaly.Note, anomaly.Source, anomaly.Severity, anomaly.AutoDiagnosis, anomaly.Snapshot, nil,
			); err == nil {
				d.Broadcast(map[string]any{
					"type":           "incident",
					"id":             incID,
					"category":       anomaly.Category,
					"source":         anomaly.Source,
					"severity":       anomaly.Severity,
					"note":           anomaly.Note,
					"auto_diagnosis": anomaly.AutoDiagnosis,
					"snapshot":       anomaly.Snapshot,
				})
			}
		}

		d.Broadcast(map[string]any{
			"type":    "probes",
			"ts":      float64(time.Now().UnixNano()) / 1e9,
			"samples": samples,
		})

		wait := d.Settings.FastProbeInterval - time.Since(t0)
		if wait < 200*time.Millisecond {
			wait = 200 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (d *Daemon) loopDNS(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		samples := probes.RunDNSProbes(ctx, d.Settings.LiveboxHost)
		d.Jitter.Enrich(samples)
		_ = d.DB.InsertProbeSamples(samples)
		d.Broadcast(map[string]any{
			"type":    "dns",
			"ts":      float64(time.Now().UnixNano()) / 1e9,
			"samples": samples,
		})
		select {
		case <-ctx.Done():
			return
		case <-time.After(d.Settings.DNSProbeInterval):
		}
	}
}

func (d *Daemon) loopMac(ctx context.Context) {
	tick := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(d.Settings.MacTelemetryInterval):
		}
		tick++
		d.CollectMac(ctx, tick%40 == 0)
	}
}

func (d *Daemon) loopRouters(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(d.Settings.RouterPollInterval):
		}
		d.PollRouters(ctx)
	}
}

func (d *Daemon) loopDevices(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(d.Settings.DeviceScanInterval):
		}
		d.ScanDevices(ctx)
	}
}

// CreateUserIncident records a user-triggered incident with automatic hop diagnosis.
func (d *Daemon) CreateUserIncident(category, note string) (map[string]any, error) {
	if category == "" {
		category = "meet_glitch"
	}
	if note == "" {
		note = "Google Meet connectivity warning"
	}

	recent, _ := d.DB.GetRecentProbeSummary(60.0)
	byLabel := make(map[string]models.ProbeSample, len(recent))
	var failing []string
	for _, p := range recent {
		lost := 0
		if p.LossPct > 0.5 {
			failing = append(failing, p.Label)
			lost = 1
		}
		byLabel[p.Label] = models.ProbeSample{Label: p.Label, RTTMs: p.MaxRTT, Lost: lost}
	}
	diagnosis := probes.DiagnoseLayer(byLabel, failing)

	interfaces, _ := d.DB.GetLatestInterfaces()
	for _, iface := range interfaces {
		if iface.DualHomed == 1 {
			diagnosis += " (Note: Mac was dual-homed on Ethernet + Wi-Fi during this incident!)"
			break
		}
	}
	routers, _ := d.DB.GetLatestRouters()
	snapshot := map[string]any{
		"recent_60s":     recent,
		"latest_samples": d.LatestFastSamples(),
		"interfaces":     interfaces,
		"routers":        routers,
	}

	severity := "warning"
	if category == "meet_glitch" || category == "drop" {
		severity = "critical"
	}
	incID, err := d.DB.InsertIncident(category, note, "user", severity, diagnosis, snapshot, nil)
	if err != nil {
		return nil, err
	}

	payload := map[string]any{
		"id":             incID,
		"ts":             float64(time.Now().UnixNano()) / 1e9,
		"category":       category,
		"source":         "user",
		"note":           note,
		"auto_diagnosis": diagnosis,
	}
	bcast := map[string]any{"type": "incident"}
	for k, v := range payload {
		bcast[k] = v
	}
	d.Broadcast(bcast)
	return payload, nil
}
