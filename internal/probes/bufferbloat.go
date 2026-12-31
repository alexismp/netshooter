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
	"math"
	"os/exec"
	"strings"
	"time"

	"github.com/alexismp/netshooter/internal/models"
)

// RunBufferbloatTest runs macOS `networkQuality -c [-I <iface>]` and parses throughput + responsiveness.
func RunBufferbloatTest(ctx context.Context, iface string, timeout time.Duration) *models.BufferbloatRun {
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	ts := nowSec()
	args := []string{"-c"}
	if iface != "" {
		args = append(args, "-I", iface)
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out, err := exec.CommandContext(cctx, "/usr/bin/networkQuality", args...).Output()
	rawText := strings.TrimSpace(string(out))
	if err != nil && rawText == "" {
		return nil
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(rawText), &data); err != nil {
		return nil
	}

	var downMbps, upMbps, idleMs, loadedMs *float64
	var rpmInt *int
	rating := "Unknown"

	if dl, ok := asFloat(data["dl_throughput"]); ok {
		downMbps = models.FloatPtr(models.Round2(dl / 1_000_000.0))
	}
	if ul, ok := asFloat(data["ul_throughput"]); ok {
		upMbps = models.FloatPtr(models.Round2(ul / 1_000_000.0))
	}
	if base, ok := asFloat(data["base_rtt"]); ok {
		idleMs = models.FloatPtr(models.Round2(base))
	}
	if rpm, ok := asFloat(data["responsiveness"]); ok {
		rpmInt = models.IntPtr(int(math.Round(rpm)))
		if rpm > 0 {
			loadedMs = models.FloatPtr(models.Round2(60000.0 / rpm))
		}
		switch {
		case rpm >= 1000:
			rating = "High"
		case rpm >= 300:
			rating = "Medium"
		default:
			rating = "Low"
		}
	}

	usedIface := iface
	if usedIface == "" {
		usedIface = asString(data["interface_name"])
		if usedIface == "" {
			usedIface = "default"
		}
	}

	rb, _ := json.Marshal(data)
	return &models.BufferbloatRun{
		TS:       ts,
		Iface:    usedIface,
		DownMbps: downMbps,
		UpMbps:   upMbps,
		IdleMs:   idleMs,
		LoadedMs: loadedMs,
		RPM:      rpmInt,
		Rating:   rating,
		RawJSON:  string(rb),
		Raw:      data,
	}
}
