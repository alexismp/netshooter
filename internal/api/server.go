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

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/alexismp/netshooter/internal/audit"
	"github.com/alexismp/netshooter/internal/config"
	"github.com/alexismp/netshooter/internal/db"
	"github.com/alexismp/netshooter/internal/models"
	"github.com/alexismp/netshooter/internal/monitor"
	"github.com/alexismp/netshooter/internal/probes"
	"github.com/coder/websocket"
)

type Server struct {
	Settings config.Settings
	DB       *db.Database
	Daemon   *monitor.Daemon
	WebFS    fs.FS
}

func NewServer(settings config.Settings, store *db.Database, daemon *monitor.Daemon, embeddedWeb fs.FS) *Server {
	webFS := embeddedWeb
	if settings.WebDir != "" {
		webFS = os.DirFS(settings.WebDir)
	}
	return &Server{
		Settings: settings,
		DB:       store,
		Daemon:   daemon,
		WebFS:    webFS,
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Static dashboard UI (embedded via //go:embed or --web-dir override)
	if s.WebFS != nil {
		fileServer := http.FileServer(http.FS(s.WebFS))
		mux.Handle("GET /static/", http.StripPrefix("/static/", fileServer))
		mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			data, err := fs.ReadFile(s.WebFS, "index.html")
			if err != nil {
				http.Error(w, "index.html not found", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(data)
		})
	}

	// REST API
	mux.HandleFunc("GET /api/overview", s.handleOverview)
	mux.HandleFunc("GET /api/timeline", s.handleTimeline)
	mux.HandleFunc("GET /api/audit", s.handleAudit)
	mux.HandleFunc("POST /api/incidents", s.handleCreateIncident)
	mux.HandleFunc("GET /api/incidents", s.handleListIncidents)
	mux.HandleFunc("POST /api/config-changes", s.handleCreateConfigChange)
	mux.HandleFunc("GET /api/config-changes", s.handleListConfigChanges)
	mux.HandleFunc("GET /api/devices", s.handleListDevices)
	mux.HandleFunc("POST /api/devices/scan", s.handleScanDevices)
	mux.HandleFunc("PATCH /api/devices/{mac}", s.handleLabelDevice)
	mux.HandleFunc("GET /api/rf-surveys", s.handleListRFSurveys)
	mux.HandleFunc("POST /api/rf-surveys", s.handleSubmitRFSurvey)
	mux.HandleFunc("POST /api/rf-surveys/mac-scan", s.handleMacRFScan)
	mux.HandleFunc("PUT /api/bssid-labels", s.handleSetBSSIDLabel)
	mux.HandleFunc("POST /api/bufferbloat", s.handleRunBufferbloat)
	mux.HandleFunc("POST /api/settings/livebox", s.handleLiveboxSettings)

	// LAN walk-test endpoints
	mux.HandleFunc("GET /api/walktest/download", s.handleWalktestDownload)
	mux.HandleFunc("POST /api/walktest/upload", s.handleWalktestUpload)

	// WebSockets
	mux.HandleFunc("GET /ws/walktest", s.handleWSWalktest)
	mux.HandleFunc("GET /ws/live", s.handleWSLive)

	return corsMiddleware(mux)
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "*")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func nowSec() float64 {
	return float64(time.Now().UnixNano()) / 1e9
}

func parseFloatQuery(r *http.Request, key string, def float64) float64 {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return def
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return def
	}
	return v
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	interfaces, _ := s.DB.GetLatestInterfaces()
	routers, _ := s.DB.GetLatestRouters()
	probeSum, _ := s.DB.GetRecentProbeSummary(120.0)
	bb, _ := s.DB.GetBufferbloatRuns(10)
	rf, _ := s.DB.GetRFSurveys(400)
	devices, _ := s.DB.GetDevices()
	changes, _ := s.DB.GetConfigChanges(0, 50)
	auditRep := audit.RunHealthAudit(interfaces, routers, probeSum, bb, rf, devices, changes)

	lanURLs := make([]models.LANURL, 0)
	for _, iface := range interfaces {
		if iface.LinkUp == 1 && iface.IPv4 != "" {
			lanURLs = append(lanURLs, models.LANURL{
				Iface: iface.Iface,
				Role:  iface.Role,
				URL:   fmt.Sprintf("http://%s:%d", iface.IPv4, s.Settings.ServerPort),
			})
		}
	}

	incidentsRecent, _ := s.DB.GetIncidents(nowSec()-86400*7, 30)
	changesRecent, _ := s.DB.GetConfigChanges(0, 30)
	lbAuth := false
	if lb, ok := routers["livebox"]; ok {
		if b, ok := lb.Raw["authenticated"].(bool); ok {
			lbAuth = b
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ts":                    nowSec(),
		"lan_urls":              lanURLs,
		"interfaces":            interfaces,
		"routers":               routers,
		"probes_2m":             probeSum,
		"latest_samples":        s.Daemon.LatestFastSamples(),
		"audit":                 auditRep,
		"incidents_recent":      incidentsRecent,
		"config_changes":        changesRecent,
		"bufferbloat_runs":      bb,
		"livebox_authenticated": lbAuth,
	})
}

func (s *Server) handleTimeline(w http.ResponseWriter, r *http.Request) {
	hours := parseFloatQuery(r, "hours", 6.0)
	if hours < 0.1 {
		hours = 0.1
	} else if hours > 720.0 {
		hours = 720.0
	}

	now := nowSec()
	endTS := now
	untilSet := false
	if rawUntil := r.URL.Query().Get("until"); rawUntil != "" {
		if u, err := strconv.ParseFloat(rawUntil, 64); err == nil {
			untilSet = true
			if u < now {
				endTS = u
			}
		}
	}
	since := endTS - hours*3600.0

	bucketS := 0
	if rawB := r.URL.Query().Get("bucket_s"); rawB != "" {
		if b, err := strconv.Atoi(rawB); err == nil && b >= 2 && b <= 3600 {
			bucketS = b
		}
	}
	if bucketS == 0 {
		switch {
		case hours <= 1:
			bucketS = 4
		case hours <= 2:
			bucketS = 8
		case hours <= 6:
			bucketS = 15
		case hours <= 24:
			bucketS = 45
		case hours <= 72:
			bucketS = 120
		default:
			bucketS = 300
		}
	}

	series, _ := s.DB.QueryProbeSeries(since, endTS, bucketS)
	incidents, _ := s.DB.GetIncidents(since, 300)
	changes, _ := s.DB.GetConfigChanges(since, 200)
	allBB, _ := s.DB.GetBufferbloatRuns(100)
	filteredBB := make([]models.BufferbloatRun, 0)
	for _, b := range allBB {
		if b.TS >= since && b.TS <= endTS {
			filteredBB = append(filteredBB, b)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"since":            since,
		"until":            endTS,
		"is_live":          !untilSet || (now-endTS) < 15.0,
		"bucket_s":         bucketS,
		"series":           series,
		"incidents":        incidents,
		"config_changes":   changes,
		"bufferbloat_runs": filteredBB,
	})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	interfaces, _ := s.DB.GetLatestInterfaces()
	routers, _ := s.DB.GetLatestRouters()
	probeSum, _ := s.DB.GetRecentProbeSummary(300.0)
	bb, _ := s.DB.GetBufferbloatRuns(10)
	rf, _ := s.DB.GetRFSurveys(400)
	devices, _ := s.DB.GetDevices()
	changes, _ := s.DB.GetConfigChanges(0, 50)
	writeJSON(w, http.StatusOK, audit.RunHealthAudit(interfaces, routers, probeSum, bb, rf, devices, changes))
}

func (s *Server) handleCreateIncident(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Category string `json:"category"`
		Note     string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	payload, err := s.Daemon.CreateUserIncident(req.Category, req.Note)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	hours := parseFloatQuery(r, "hours", 168.0)
	incidents, _ := s.DB.GetIncidents(nowSec()-hours*3600.0, 300)
	writeJSON(w, http.StatusOK, incidents)
}

func (s *Server) handleCreateConfigChange(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Scope   string `json:"scope"`
		Title   string `json:"title"`
		Details string `json:"details"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.Scope == "" {
		req.Scope = "livebox"
	}
	cid, err := s.DB.InsertConfigChange(req.Scope, req.Title, req.Details, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":      cid,
		"ts":      nowSec(),
		"scope":   req.Scope,
		"title":   req.Title,
		"details": req.Details,
	})
}

func (s *Server) handleListConfigChanges(w http.ResponseWriter, r *http.Request) {
	changes, _ := s.DB.GetConfigChanges(0, 200)
	writeJSON(w, http.StatusOK, changes)
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	devices, _ := s.DB.GetDevices()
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
	writeJSON(w, http.StatusOK, map[string]any{
		"total":            len(devices),
		"randomized_count": randCount,
		"unnamed_count":    unnamedCount,
		"devices":          devices,
	})
}

func (s *Server) handleScanDevices(w http.ResponseWriter, r *http.Request) {
	res := s.Daemon.ScanDevices(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"scanned":    len(res.Devices),
		"mdns_count": len(res.MDNSInstances),
	})
}

func (s *Server) handleLabelDevice(w http.ResponseWriter, r *http.Request) {
	mac := r.PathValue("mac")
	var req struct {
		UserLabel string `json:"user_label"`
		Notes     string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	ok, err := s.DB.UpdateDeviceLabel(mac, req.UserLabel, req.Notes)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "Device MAC not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"mac":        strings.ToLower(mac),
		"user_label": req.UserLabel,
	})
}

func (s *Server) handleListRFSurveys(w http.ResponseWriter, r *http.Request) {
	all, _ := s.DB.GetRFSurveys(400)
	roomSurveys := make([]models.RFSurvey, 0)
	macSurveys := make([]models.RFSurvey, 0)
	for _, sv := range all {
		if sv.Source == "mac" {
			macSurveys = append(macSurveys, sv)
		} else {
			roomSurveys = append(roomSurveys, sv)
		}
	}
	labels, _ := s.DB.GetBSSIDLabels()

	var latestAPs []models.NearbyAP
	for _, sv := range roomSurveys {
		if len(sv.NearbyAPs) > 0 {
			latestAPs = sv.NearbyAPs
			break
		}
	}
	if len(latestAPs) == 0 {
		for _, sv := range macSurveys {
			if len(sv.NearbyAPs) > 0 {
				latestAPs = sv.NearbyAPs
				break
			}
		}
	}

	macTop := macSurveys
	if len(macTop) > 20 {
		macTop = macTop[:20]
	}
	combined := make([]models.RFSurvey, 0, len(roomSurveys)+len(macTop))
	combined = append(combined, roomSurveys...)
	combined = append(combined, macTop...)

	writeJSON(w, http.StatusOK, map[string]any{
		"surveys":          combined,
		"room_surveys":     roomSurveys,
		"mac_surveys":      macTop,
		"bssid_labels":     labels,
		"overlap_analysis": audit.AnalyzeChannelOverlaps(latestAPs),
	})
}

func (s *Server) handleSubmitRFSurvey(w http.ResponseWriter, r *http.Request) {
	var req models.RFSurvey
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.Source == "" {
		req.Source = "android"
	}
	req.Room = strings.TrimSpace(req.Room)
	if req.Room == "" {
		req.Room = "Unknown Room"
	}
	req.ConnectedBSSID = strings.ToLower(strings.TrimSpace(req.ConnectedBSSID))
	labels, _ := s.DB.GetBSSIDLabels()
	if req.NodeLabel == "" && req.ConnectedBSSID != "" {
		if lbl, ok := labels[req.ConnectedBSSID]; ok {
			req.NodeLabel = lbl.Label
		}
	}
	req.TS = nowSec()
	if req.NearbyAPs == nil {
		req.NearbyAPs = make([]models.NearbyAP, 0)
	}

	sid, err := s.DB.InsertRFSurvey(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":               sid,
		"ts":               req.TS,
		"overlap_analysis": audit.AnalyzeChannelOverlaps(req.NearbyAPs),
	})
}

func (s *Server) handleMacRFScan(w http.ResponseWriter, r *http.Request) {
	info := s.Daemon.CollectMac(r.Context(), true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ts":               info.TS,
		"rf":               info.RF,
		"overlap_analysis": audit.AnalyzeChannelOverlaps(info.RF.NearbyAPs),
	})
}

func (s *Server) handleSetBSSIDLabel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BSSID    string `json:"bssid"`
		Label    string `json:"label"`
		NodeType string `json:"node_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := s.DB.UpsertBSSIDLabel(req.BSSID, req.Label, req.NodeType); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"bssid": strings.ToLower(req.BSSID),
		"label": req.Label,
	})
}

func (s *Server) handleRunBufferbloat(w http.ResponseWriter, r *http.Request) {
	targetIface := r.URL.Query().Get("iface")
	if targetIface == "" {
		targetIface = s.Daemon.EthIface()
	}
	if targetIface == "" {
		targetIface = "en8"
	}
	res := probes.RunBufferbloatTest(r.Context(), targetIface, 45*time.Second)
	if res == nil {
		http.Error(w, fmt.Sprintf("networkQuality failed on %s", targetIface), http.StatusInternalServerError)
		return
	}
	rid, err := s.DB.InsertBufferbloatRun(*res)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	res.ID = rid
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLiveboxSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
		Username string `json:"username"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	_ = s.DB.SetKV("livebox_password", req.Password)
	s.Daemon.PollRouters(r.Context())
	routers, _ := s.DB.GetLatestRouters()
	lb := routers["livebox"]
	auth, _ := lb.Raw["authenticated"].(bool)
	authErr, _ := lb.Raw["auth_error"].(string)
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated":   auth,
		"gpon_rx_dbm":     lb.GPONRxDBm,
		"wifi_24_channel": lb.Wifi24Channel,
		"wifi_5_channel":  lb.Wifi5Channel,
		"dmz_ip":          lb.DMZIP,
		"auth_error":      authErr,
	})
}

func (s *Server) handleWalktestDownload(w http.ResponseWriter, r *http.Request) {
	mb := 12
	if raw := r.URL.Query().Get("mb"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil {
			if v < 1 {
				v = 1
			} else if v > 64 {
				v = 64
			}
			mb = v
		}
	}
	const chunkSize = 256 * 1024
	totalChunks := mb * 4
	chunk := bytes.Repeat([]byte{'N'}, chunkSize)

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(chunkSize*totalChunks))
	w.WriteHeader(http.StatusOK)

	for i := 0; i < totalChunks; i++ {
		if _, err := w.Write(chunk); err != nil {
			return
		}
	}
}

func (s *Server) handleWalktestUpload(w http.ResponseWriter, r *http.Request) {
	t0 := time.Now()
	totalBytes, _ := io.Copy(io.Discard, r.Body)
	elapsed := time.Since(t0).Seconds()
	if elapsed < 0.001 {
		elapsed = 0.001
	}
	mbps := models.Round2((float64(totalBytes) * 8.0) / (elapsed * 1_000_000.0))
	writeJSON(w, http.StatusOK, map[string]any{
		"bytes":     totalBytes,
		"elapsed_s": models.Round3(elapsed),
		"mbps":      mbps,
	})
}

func (s *Server) handleWSWalktest(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()

	ctx := r.Context()
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		if err := conn.Write(ctx, typ, data); err != nil {
			return
		}
	}
}

func (s *Server) handleWSLive(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()

	ctx := conn.CloseRead(r.Context())
	ch := s.Daemon.Subscribe()
	defer s.Daemon.Unsubscribe(ch)

	for {
		select {
		case <-ctx.Done():
			return
		case event := <-ch:
			b, err := json.Marshal(event)
			if err != nil {
				continue
			}
			wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err = conn.Write(wctx, websocket.MessageText, b)
			cancel()
			if err != nil {
				return
			}
		}
	}
}
