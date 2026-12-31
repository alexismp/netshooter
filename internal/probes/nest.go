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
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/alexismp/netshooter/internal/models"
)

// PollNestWifi fetches unauthenticated local status JSON from the primary Nest Wifi Pro router.
func PollNestWifi(ctx context.Context, host string, timeout time.Duration) models.RouterSnapshot {
	if host == "" {
		host = "192.168.86.1"
	}
	if timeout <= 0 {
		timeout = 3500 * time.Millisecond
	}
	ts := nowSec()
	url := fmt.Sprintf("http://%s/api/v1/status", host)

	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return unreachableNest(ts, url, err.Error())
	}
	resp, err := client.Do(req)
	if err != nil {
		return unreachableNest(ts, url, err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return unreachableNest(ts, url, fmt.Sprintf("http %d", resp.StatusCode))
	}

	var data map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return unreachableNest(ts, url, err.Error())
	}

	system := asMap(data["system"])
	software := asMap(data["software"])
	wan := asMap(data["wan"])
	mesh := asMap(data["meshInfo"])

	online := 0
	if b, ok := wan["online"].(bool); ok && b {
		online = 1
	}
	var uptimeS *int
	if u, ok := asFloat(system["uptime"]); ok {
		uptimeS = models.IntPtr(int(u))
	}
	lanLink := 0
	if b, ok := system["lan0Link"].(bool); ok && b {
		lanLink = 1
	}

	rb, _ := json.Marshal(data)
	return models.RouterSnapshot{
		TS:            ts,
		Source:        "nest",
		Online:        online,
		UptimeS:       uptimeS,
		Firmware:      asString(software["softwareVersion"]),
		UpdateChannel: asString(software["updateChannel"]),
		WANIP:         asString(wan["localIpAddress"]),
		LANLink:       models.IntPtr(lanLink),
		MeshChannel:   asString(mesh["mesh-channel"]),
		RawJSON:       string(rb),
		Raw:           data,
	}
}

func unreachableNest(ts float64, url, errMsg string) models.RouterSnapshot {
	raw := map[string]any{"error": errMsg, "url": url}
	rb, _ := json.Marshal(raw)
	return models.RouterSnapshot{
		TS:      ts,
		Source:  "nest",
		Online:  0,
		RawJSON: string(rb),
		Raw:     raw,
	}
}
