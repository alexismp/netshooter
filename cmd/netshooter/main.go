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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	netshooter "github.com/alexismp/netshooter"
	"github.com/alexismp/netshooter/internal/api"
	"github.com/alexismp/netshooter/internal/audit"
	"github.com/alexismp/netshooter/internal/config"
	"github.com/alexismp/netshooter/internal/db"
	"github.com/alexismp/netshooter/internal/inventory"
	"github.com/alexismp/netshooter/internal/models"
	"github.com/alexismp/netshooter/internal/monitor"
	"github.com/alexismp/netshooter/internal/probes"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]
	settings := config.Load()

	var code int
	switch sub {
	case "serve":
		code = cmdServe(settings, args)
	case "audit":
		code = cmdAudit(settings)
	case "mark-issue":
		code = cmdMarkIssue(settings, args)
	case "report":
		code = cmdReport(settings, args)
	case "-h", "--help", "help":
		usage()
		code = 0
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", sub)
		usage()
		code = 2
	}
	os.Exit(code)
}

func usage() {
	fmt.Fprintf(os.Stderr, `NetShooter home network troubleshooting & multi-day observability suite

Usage:
  netshooter serve [--host 0.0.0.0] [--port 8765] [--db path] [--web-dir path] [--no-daemon]
  netshooter audit
  netshooter mark-issue [--category meet_glitch|slow_wifi|drop|manual] [note...]
  netshooter report [--hours 24]
`)
}

func cmdServe(settings config.Settings, args []string) int {
	fsFlags := flag.NewFlagSet("serve", flag.ExitOnError)
	host := fsFlags.String("host", settings.ServerHost, "Bind host")
	port := fsFlags.Int("port", settings.ServerPort, "Bind port")
	dbPath := fsFlags.String("db", settings.DBPath, "SQLite database path")
	webDir := fsFlags.String("web-dir", settings.WebDir, "Optional web/ override directory on disk")
	noDaemon := fsFlags.Bool("no-daemon", false, "Serve read-only dashboard without starting background probes")
	_ = fsFlags.Parse(args)

	settings.ServerHost = *host
	settings.ServerPort = *port
	settings.DBPath = *dbPath
	settings.WebDir = *webDir

	store, err := db.Open(settings.DBPath)
	if err != nil {
		log.Fatalf("Failed to open SQLite DB %s: %v", settings.DBPath, err)
	}
	defer store.Close()

	daemon := monitor.NewDaemon(settings, store)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if !*noDaemon {
		daemon.Start(ctx)
		defer daemon.Stop()
	}

	embeddedWeb, err := fs.Sub(netshooter.WebFS, "web")
	if err != nil {
		log.Fatalf("Failed to load embedded web assets: %v", err)
	}
	srv := api.NewServer(settings, store, daemon, embeddedWeb)
	httpSrv := &http.Server{
		Addr:    fmt.Sprintf("%s:%d", settings.ServerHost, settings.ServerPort),
		Handler: srv.Handler(),
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()

	log.Printf("NetShooter listening on http://%s:%d (db=%s)", settings.ServerHost, settings.ServerPort, settings.DBPath)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server error: %v", err)
	}
	return 0
}

func cmdAudit(settings config.Settings) int {
	store, err := db.Open(settings.DBPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to open DB: %v\n", err)
		return 1
	}
	defer store.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	fmt.Println("Running NetShooter live baseline audit (read-only)...")

	var macInfo probes.MacTelemetryResult
	var nest, livebox models.RouterSnapshot
	var dnsRes []models.ProbeSample
	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		macInfo = probes.CollectMacTelemetry(ctx, settings.EthIface, settings.WifiIface, true)
	}()
	go func() {
		defer wg.Done()
		nest = probes.PollNestWifi(ctx, settings.NestHost, 3500*time.Millisecond)
	}()
	go func() {
		defer wg.Done()
		pw := store.GetKV("livebox_password", "")
		if pw == "" {
			pw = settings.LiveboxPassword
		}
		livebox = probes.PollLivebox(ctx, settings.LiveboxHost, settings.LiveboxUser, pw, 4*time.Second)
	}()
	go func() {
		defer wg.Done()
		dnsRes = probes.RunDNSProbes(ctx, settings.LiveboxHost)
	}()
	wg.Wait()

	hasV6 := false
	for _, s := range macInfo.Snapshots {
		if strings.HasPrefix(s.IPv6, "2") {
			hasV6 = true
		}
	}

	probeFns := []func() models.ProbeSample{
		func() models.ProbeSample {
			return probes.ProbeICMP(ctx, settings.LiveboxHost, "livebox_lan", 4, macInfo.EthIP, macInfo.EthIface, 1200*time.Millisecond)
		},
		func() models.ProbeSample {
			return probes.ProbeICMP(ctx, settings.ISPHopIP, "orange_isp_hop", 4, "", "", 1200*time.Millisecond)
		},
		func() models.ProbeSample {
			return probes.ProbeICMP(ctx, settings.IPv4Target, "internet_ipv4", 4, "", "", 1200*time.Millisecond)
		},
		func() models.ProbeSample {
			return probes.ProbeSTUNUDP(ctx, settings.STUNHost, settings.STUNPort, 1500*time.Millisecond)
		},
	}
	if macInfo.WifiIP != "" {
		probeFns = append(probeFns, func() models.ProbeSample {
			return probes.ProbeICMP(ctx, settings.NestHost, "nest_wifi", 4, macInfo.WifiIP, macInfo.WifiIface, 1200*time.Millisecond)
		})
	}
	if hasV6 {
		probeFns = append(probeFns, func() models.ProbeSample {
			return probes.ProbeICMP(ctx, settings.IPv6Target, "internet_ipv6", 6, "", "", 1200*time.Millisecond)
		})
	}

	samples := make([]models.ProbeSample, len(probeFns))
	for i, fn := range probeFns {
		wg.Add(1)
		go func(idx int, run func() models.ProbeSample) {
			defer wg.Done()
			samples[idx] = run()
		}(i, fn)
	}
	wg.Wait()
	samples = append(samples, dnsRes...)

	devRes := inventory.ScanDevices(ctx, livebox.Raw)

	probeSummary := make([]models.ProbeSummary, 0, len(samples))
	for _, p := range samples {
		loss := 0.0
		if p.Lost != 0 {
			loss = 100.0
		}
		probeSummary = append(probeSummary, models.ProbeSummary{
			Label:     p.Label,
			Target:    p.Target,
			AvgRTT:    p.RTTMs,
			MaxRTT:    p.RTTMs,
			AvgJitter: models.FloatPtr(0.0),
			LossPct:   loss,
		})
	}

	bbRuns, _ := store.GetBufferbloatRuns(5)
	rfSurveys := []models.RFSurvey{{Source: "mac", NearbyAPs: macInfo.RF.NearbyAPs}}
	routers := map[string]models.RouterSnapshot{"nest": nest, "livebox": livebox}
	rep := audit.RunHealthAudit(macInfo.Snapshots, routers, probeSummary, bbRuns, rfSurveys, devRes.Devices, nil)

	fmt.Printf("\n=== NetShooter Health Score: %d/100 ===\n", rep.Score)
	for _, f := range rep.Findings {
		fmt.Printf("  [%-8s] (%s) %s\n", strings.ToUpper(f.Severity), f.Scope, f.Title)
		fmt.Printf("             Evidence: %s\n", f.Evidence)
		fmt.Printf("             Action:   %s\n\n", f.Recommendation)
	}
	return 0
}

func cmdMarkIssue(settings config.Settings, args []string) int {
	fsFlags := flag.NewFlagSet("mark-issue", flag.ExitOnError)
	category := fsFlags.String("category", "meet_glitch", "Incident category: meet_glitch|slow_wifi|drop|manual")
	_ = fsFlags.Parse(args)

	note := strings.Join(fsFlags.Args(), " ")
	if strings.TrimSpace(note) == "" {
		note = "Google Meet connectivity warning"
	}

	url := fmt.Sprintf("http://127.0.0.1:%d/api/incidents", settings.ServerPort)
	body, _ := json.Marshal(map[string]string{"category": *category, "note": note})
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode < 400 {
			var data map[string]any
			if json.NewDecoder(resp.Body).Decode(&data) == nil {
				fmt.Printf("Logged incident #%v: %v\n", data["id"], data["note"])
				fmt.Printf("Auto-diagnosis: %v\n", data["auto_diagnosis"])
				return 0
			}
		}
	}

	store, err := db.Open(settings.DBPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to log incident: %v\n", err)
		return 1
	}
	defer store.Close()

	incID, err := store.InsertIncident(*category, note, "user", "warning", "", nil, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to insert incident: %v\n", err)
		return 1
	}
	fmt.Printf("Logged incident #%d directly to SQLite (server offline).\n", incID)
	return 0
}

func cmdReport(settings config.Settings, args []string) int {
	fsFlags := flag.NewFlagSet("report", flag.ExitOnError)
	hours := fsFlags.Float64("hours", 24.0, "Report window in hours")
	_ = fsFlags.Parse(args)

	store, err := db.Open(settings.DBPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to open DB: %v\n", err)
		return 1
	}
	defer store.Close()

	now := float64(time.Now().UnixNano()) / 1e9
	since := now - (*hours)*3600.0
	bucketS := int((*hours) * 15)
	if bucketS < 10 {
		bucketS = 10
	}

	series, _ := store.QueryProbeSeries(since, now, bucketS)
	incidents, _ := store.GetIncidents(since, 100)
	changes, _ := store.GetConfigChanges(since, 100)
	allBB, _ := store.GetBufferbloatRuns(50)
	bb := make([]models.BufferbloatRun, 0)
	for _, r := range allBB {
		if r.TS >= since {
			bb = append(bb, r)
		}
	}
	rf, _ := store.GetRFSurveys(50)

	fmt.Printf("# NetShooter Multi-Day Report (Last %.1fh)\n\n", *hours)
	fmt.Printf("Generated: %s\n\n", time.Now().Format("2006-01-02T15:04:05"))
	fmt.Print("## Probe Summary\n\n")
	fmt.Println("| Probe | Buckets | Avg RTT (ms) | Worst RTT (ms) | Avg Loss (%) |")
	fmt.Println("|---|---:|---:|---:|---:|")

	labels := make([]string, 0, len(series))
	for k := range series {
		labels = append(labels, k)
	}
	sort.Strings(labels)

	for _, label := range labels {
		pts := series[label]
		var sumRTT, maxRTT, sumLoss float64
		var rttCount int
		hasMax := false
		for _, p := range pts {
			if p.AvgRTT != nil {
				sumRTT += *p.AvgRTT
				rttCount++
			}
			if p.MaxRTT != nil && (!hasMax || *p.MaxRTT > maxRTT) {
				maxRTT = *p.MaxRTT
				hasMax = true
			}
			sumLoss += p.LossPct
		}
		avgStr, maxStr, lossStr := "--", "--", "0.00"
		if rttCount > 0 {
			avgStr = fmt.Sprintf("%.2f", sumRTT/float64(rttCount))
		}
		if hasMax {
			maxStr = fmt.Sprintf("%.2f", maxRTT)
		}
		if len(pts) > 0 {
			lossStr = fmt.Sprintf("%.2f", sumLoss/float64(len(pts)))
		}
		fmt.Printf("| `%s` | %d | %s | %s | %s |\n", label, len(pts), avgStr, maxStr, lossStr)
	}

	fmt.Printf("\n## Incidents (%d)\n\n", len(incidents))
	for i, inc := range incidents {
		if i >= 20 {
			break
		}
		tsStr := time.Unix(int64(inc.TS), 0).Format("2006-01-02 15:04:05")
		fmt.Printf("- **%s** [%s/%s]: %s - _%s_\n", tsStr, inc.Source, inc.Category, inc.Note, inc.AutoDiagnosis)
	}

	fmt.Printf("\n## Logged Configuration Changes (%d)\n\n", len(changes))
	for i, ch := range changes {
		if i >= 20 {
			break
		}
		tsStr := time.Unix(int64(ch.TS), 0).Format("2006-01-02 15:04:05")
		fmt.Printf("- **%s** [%s]: %s %s\n", tsStr, ch.Scope, ch.Title, ch.Details)
	}

	if len(bb) > 0 {
		fmt.Printf("\n## Bufferbloat Runs (%d)\n\n", len(bb))
		for i, r := range bb {
			if i >= 10 {
				break
			}
			tsStr := time.Unix(int64(r.TS), 0).Format("2006-01-02 15:04")
			fmt.Printf("- **%s** (%s): %v↓ / %v↑ Mbps, Idle %v ms, Loaded %v ms (%v RPM - %s)\n",
				tsStr, r.Iface, fmtFloatPtr(r.DownMbps), fmtFloatPtr(r.UpMbps),
				fmtFloatPtr(r.IdleMs), fmtFloatPtr(r.LoadedMs), fmtIntPtr(r.RPM), r.Rating)
		}
	}

	if len(rf) > 0 {
		fmt.Printf("\n## Recent Room RF Surveys (%d)\n\n", len(rf))
		for i, s := range rf {
			if i >= 10 {
				break
			}
			fmt.Printf("- **%s** (%s): %s Ch %s (%sMHz), RSSI %s dBm, LAN %s↓/%s↑ Mbps, Jitter %s ms\n",
				s.Room, s.Source, s.Band, fmtIntPtr(s.Channel), fmtIntPtr(s.WidthMHz),
				fmtIntPtr(s.RSSIDBm), fmtFloatPtr(s.LANDownMbps), fmtFloatPtr(s.LANUpMbps), fmtFloatPtr(s.LANJitterMs))
		}
	}
	return 0
}

func fmtFloatPtr(p *float64) string {
	if p == nil {
		return "--"
	}
	return fmt.Sprintf("%g", *p)
}

func fmtIntPtr(p *int) string {
	if p == nil {
		return "--"
	}
	return fmt.Sprintf("%d", *p)
}
