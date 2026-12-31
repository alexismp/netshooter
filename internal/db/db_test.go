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

package db

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/alexismp/netshooter/internal/models"
)

func TestDBProbesIncidentsAndDevices(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer store.Close()

	now := float64(time.Now().Unix())
	err = store.InsertProbeSamples([]models.ProbeSample{
		{
			TS:        now - 4,
			Target:    "192.168.1.1",
			Label:     "livebox_lan",
			Protocol:  "icmp",
			Iface:     "en8",
			IPVersion: 4,
			RTTMs:     models.FloatPtr(0.8),
			JitterMs:  models.FloatPtr(0.1),
			Lost:      0,
		},
		{
			TS:        now - 2,
			Target:    "stun.l.google.com:19302",
			Label:     "meet_stun_udp",
			Protocol:  "udp_stun",
			Iface:     "default",
			IPVersion: 4,
			RTTMs:     models.FloatPtr(14.5),
			JitterMs:  models.FloatPtr(1.2),
			Lost:      0,
		},
	})
	if err != nil {
		t.Fatalf("InsertProbeSamples failed: %v", err)
	}

	series, err := store.QueryProbeSeries(now-60, now+10, 10)
	if err != nil {
		t.Fatalf("QueryProbeSeries failed: %v", err)
	}
	if len(series["livebox_lan"]) != 1 || series["livebox_lan"][0].AvgRTT == nil || *series["livebox_lan"][0].AvgRTT != 0.8 {
		t.Fatalf("unexpected livebox_lan series: %+v", series["livebox_lan"])
	}
	if len(series["meet_stun_udp"]) != 1 {
		t.Fatalf("expected meet_stun_udp series")
	}

	incID, err := store.InsertIncident("meet_glitch", "Meet froze", "user", "critical", "STUN spike", nil, nil)
	if err != nil || incID <= 0 {
		t.Fatalf("InsertIncident failed: id=%d err=%v", incID, err)
	}
	incidents, err := store.GetIncidents(now-60, 200)
	if err != nil || len(incidents) != 1 || incidents[0].Note != "Meet froze" {
		t.Fatalf("unexpected incidents: %+v err=%v", incidents, err)
	}

	chgID, err := store.InsertConfigChange("mac", "Disabled Wi-Fi while docked", "", nil)
	if err != nil || chgID <= 0 {
		t.Fatalf("InsertConfigChange failed: id=%d err=%v", chgID, err)
	}
	changes, err := store.GetConfigChanges(0, 200)
	if err != nil || len(changes) != 1 {
		t.Fatalf("unexpected config changes: %+v err=%v", changes, err)
	}

	err = store.UpsertDevice(models.Device{
		MAC:             "64:e8:33:e9:23:8c",
		LastSeen:        now,
		IP:              "192.168.86.37",
		Subnet:          "192.168.86.0/24",
		Vendor:          "Espressif Inc.",
		IsRandomizedMAC: 0,
		MDNSServices:    []string{"Web / IoT Interface"},
	})
	if err != nil {
		t.Fatalf("UpsertDevice failed: %v", err)
	}
	ok, err := store.UpdateDeviceLabel("64:e8:33:e9:23:8c", "Kitchen Smart Plug", "")
	if err != nil || !ok {
		t.Fatalf("UpdateDeviceLabel failed: ok=%v err=%v", ok, err)
	}
	devs, err := store.GetDevices()
	if err != nil || len(devs) != 1 || devs[0].UserLabel != "Kitchen Smart Plug" {
		t.Fatalf("unexpected devices: %+v err=%v", devs, err)
	}
}
