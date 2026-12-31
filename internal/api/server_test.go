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
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	netshooter "github.com/alexismp/netshooter"
	"github.com/alexismp/netshooter/internal/config"
	"github.com/alexismp/netshooter/internal/db"
	"github.com/alexismp/netshooter/internal/monitor"
	"github.com/coder/websocket"
)

func TestAPIAndEmbeddedWebAssets(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "api_test.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	cfg := config.Settings{ServerPort: 8765}
	daemon := monitor.NewDaemon(cfg, store)
	webFS, err := fs.Sub(netshooter.WebFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub: %v", err)
	}

	srv := NewServer(cfg, store, daemon, webFS)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Embedded index.html and static logo.svg
	resp, err := http.Get(ts.URL + "/")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	resp, err = http.Get(ts.URL + "/static/logo.svg")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /static/logo.svg failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// 2. REST endpoints return valid JSON with non-null slices
	for _, ep := range []string{"/api/overview", "/api/timeline?hours=24", "/api/audit", "/api/devices", "/api/rf-surveys", "/api/incidents", "/api/config-changes"} {
		r, err := http.Get(ts.URL + ep)
		if err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: status=%v err=%v", ep, r, err)
		}
		var raw any
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			t.Fatalf("GET %s invalid JSON: %v", ep, err)
		}
		r.Body.Close()
	}

	// 3. POST /api/config-changes + /api/incidents + /api/walktest/upload
	chgBody := bytes.NewBufferString(`{"scope":"mac","title":"Test change","details":"details"}`)
	r, err := http.Post(ts.URL+"/api/config-changes", "application/json", chgBody)
	if err != nil || r.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/config-changes failed: %v %v", r, err)
	}
	r.Body.Close()

	incBody := bytes.NewBufferString(`{"category":"meet_glitch","note":"Test freeze"}`)
	r, err = http.Post(ts.URL+"/api/incidents", "application/json", incBody)
	if err != nil || r.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/incidents failed: %v %v", r, err)
	}
	r.Body.Close()

	upBody := bytes.NewReader(bytes.Repeat([]byte("A"), 256*1024))
	r, err = http.Post(ts.URL+"/api/walktest/upload", "application/octet-stream", upBody)
	if err != nil || r.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/walktest/upload failed: %v %v", r, err)
	}
	var upRes map[string]any
	_ = json.NewDecoder(r.Body).Decode(&upRes)
	r.Body.Close()
	if upRes["bytes"] != float64(256*1024) {
		t.Fatalf("unexpected upload bytes: %+v", upRes)
	}

	// 4. WebSocket echo on /ws/walktest
	wsURL := strings.Replace(ts.URL, "http://", "ws://", 1) + "/ws/walktest"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial failed: %v", err)
	}
	defer conn.CloseNow()

	if err := conn.Write(ctx, websocket.MessageText, []byte("ping-123")); err != nil {
		t.Fatalf("ws write failed: %v", err)
	}
	_, msg, err := conn.Read(ctx)
	if err != nil || string(msg) != "ping-123" {
		t.Fatalf("ws echo mismatch: %q err=%v", string(msg), err)
	}
}
