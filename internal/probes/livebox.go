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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"time"

	"github.com/alexismp/netshooter/internal/models"
)

const sahContentType = "application/x-sah-ws-4-call+json"

func liveboxWSCall(ctx context.Context, client *http.Client, url, service, method string, params map[string]any, contextID string) (map[string]any, error) {
	if params == nil {
		params = map[string]any{}
	}
	bodyBytes, err := json.Marshal(map[string]any{
		"service":    service,
		"method":     method,
		"parameters": params,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", sahContentType)
	if contextID != "" {
		req.Header.Set("X-Context", contextID)
		req.Header.Set("Authorization", "X-Sah "+contextID)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

func asFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	}
	return 0, false
}

// PollLivebox polls Orange Livebox 5 unauthenticated WAN/DeviceInfo and optional authenticated GPON/Wi-Fi/DMZ/Hosts.
func PollLivebox(ctx context.Context, host, username, password string, timeout time.Duration) models.RouterSnapshot {
	if host == "" {
		host = "192.168.1.1"
	}
	if username == "" {
		username = "admin"
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}

	ts := nowSec()
	url := fmt.Sprintf("http://%s/ws", host)
	raw := map[string]any{"authenticated": false}

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: timeout, Jar: jar}

	devInfo, err1 := liveboxWSCall(ctx, client, url, "DeviceInfo", "get", nil, "")
	wanStatus, err2 := liveboxWSCall(ctx, client, url, "NMC", "getWANStatus", nil, "")
	if err1 != nil || err2 != nil {
		errMsg := ""
		if err1 != nil {
			errMsg = err1.Error()
		} else {
			errMsg = err2.Error()
		}
		errRaw := map[string]any{"error": errMsg, "url": url}
		rb, _ := json.Marshal(errRaw)
		return models.RouterSnapshot{
			TS:        ts,
			Source:    "livebox",
			Online:    0,
			GPONState: "unreachable",
			RawJSON:   string(rb),
			Raw:       errRaw,
		}
	}

	raw["device_info"] = asMap(devInfo["status"])
	raw["wan_status"] = asMap(wanStatus["data"])

	var gponRx, gponTx *float64
	var uptimeS *int
	var wifi24, wifi5, dmzIP string

	if password != "" {
		loginBody, _ := json.Marshal(map[string]any{
			"service": "sah.Device.Information",
			"method":  "createContext",
			"parameters": map[string]any{
				"applicationName": "netshooter",
				"username":        username,
				"password":        password,
			},
		})
		if req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(loginBody)); err == nil {
			req.Header.Set("Content-Type", sahContentType)
			req.Header.Set("Authorization", "X-Sah-Login")
			if resp, err := client.Do(req); err == nil {
				var loginData map[string]any
				_ = json.NewDecoder(resp.Body).Decode(&loginData)
				_ = resp.Body.Close()

				ctxID := asString(asMap(loginData["data"])["contextID"])
				if ctxID != "" {
					raw["authenticated"] = true

					if fullDev, err := liveboxWSCall(ctx, client, url, "DeviceInfo", "get", nil, ctxID); err == nil {
						fullStatus := asMap(fullDev["status"])
						raw["device_info"] = fullStatus
						if u, ok := asFloat(fullStatus["UpTime"]); ok {
							uptimeS = models.IntPtr(int(u))
						}
					}

					if ont, err := liveboxWSCall(ctx, client, url, "NeMo.Intf.veip0", "getMIBs", map[string]any{"mibs": "gpon"}, ctxID); err == nil {
						raw["gpon"] = ont
						for _, v := range asMap(asMap(ont["status"])["gpon"]) {
							m := asMap(v)
							if rx, ok := asFloat(m["SignalRxPower"]); ok {
								if math.Abs(rx) > 100 {
									rx = models.Round2(rx / 1000.0)
								}
								gponRx = models.FloatPtr(rx)
							}
							if tx, ok := asFloat(m["SignalTxPower"]); ok {
								if math.Abs(tx) > 100 {
									tx = models.Round2(tx / 1000.0)
								}
								gponTx = models.FloatPtr(tx)
							}
						}
					} else {
						raw["gpon_error"] = err.Error()
					}

					if wifiMibs, err := liveboxWSCall(ctx, client, url, "NeMo.Intf.lan", "getMIBs", map[string]any{"mibs": "wlanradio"}, ctxID); err == nil {
						raw["wifi_radios"] = wifiMibs
						for _, v := range asMap(asMap(wifiMibs["status"])["wlanradio"]) {
							rdata := asMap(v)
							band := asString(rdata["OperatingFrequencyBand"])
							ch := asString(rdata["Channel"])
							enabled := true
							if e, ok := rdata["Enable"].(bool); ok {
								enabled = e
							}
							lbl := "OFF"
							if enabled {
								lbl = "Ch " + ch
							}
							if strings.Contains(band, "2.4") {
								wifi24 = lbl
							} else if strings.Contains(band, "5") {
								wifi5 = lbl
							}
						}
					} else {
						raw["wifi_error"] = err.Error()
					}

					if dmz, err := liveboxWSCall(ctx, client, url, "Firewall", "getDMZ", nil, ctxID); err == nil {
						raw["dmz"] = dmz
						for _, v := range asMap(dmz["status"]) {
							entry := asMap(v)
							if en, ok := entry["Enable"].(bool); ok && en {
								dmzIP = asString(entry["DestinationIPAddress"])
							}
						}
					} else {
						raw["dmz_error"] = err.Error()
					}

					if hosts, err := liveboxWSCall(ctx, client, url, "Hosts", "getDevices", nil, ctxID); err == nil {
						raw["hosts"] = hosts["status"]
					} else {
						raw["hosts_error"] = err.Error()
					}
				} else {
					raw["auth_error"] = "Invalid Livebox credentials"
				}
			} else {
				raw["auth_error"] = err.Error()
			}
		}
	}

	wanD := asMap(raw["wan_status"])
	devD := asMap(raw["device_info"])
	online := 0
	if asString(wanD["WanState"]) == "up" {
		online = 1
	}
	lanLink := 0
	if asString(wanD["LinkState"]) == "up" {
		lanLink = 1
	}
	productClass := asString(devD["ProductClass"])
	if productClass == "" {
		productClass = "Livebox 5"
	}

	rb, _ := json.Marshal(raw)
	return models.RouterSnapshot{
		TS:            ts,
		Source:        "livebox",
		Online:        online,
		UptimeS:       uptimeS,
		Firmware:      asString(devD["SoftwareVersion"]),
		UpdateChannel: productClass,
		WANIP:         asString(wanD["IPAddress"]),
		LANLink:       models.IntPtr(lanLink),
		GPONState:     asString(wanD["GponState"]),
		GPONRxDBm:     gponRx,
		GPONTxDBm:     gponTx,
		Wifi24Channel: wifi24,
		Wifi5Channel:  wifi5,
		DMZIP:         dmzIP,
		RawJSON:       string(rb),
		Raw:           raw,
	}
}
