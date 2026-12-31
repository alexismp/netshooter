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

package config

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Settings holds runtime configuration for NetShooter.
type Settings struct {
	ProjectRoot string
	DataDir     string
	DBPath      string
	WebDir      string // Optional disk override for web assets (empty = use embedded web/)

	LiveboxHost     string
	LiveboxUser     string
	LiveboxPassword string

	NestHost string

	ServerHost string
	ServerPort int

	EthIface  string
	WifiIface string

	ISPHopIP      string
	IPv4Target    string
	IPv4AltTarget string
	IPv6Target    string
	STUNHost      string
	STUNPort      int

	FastProbeInterval    time.Duration
	DNSProbeInterval     time.Duration
	MacTelemetryInterval time.Duration
	RouterPollInterval   time.Duration
	DeviceScanInterval   time.Duration
	BufferbloatInterval  time.Duration
}

// Load loads .env (if present in cwd) and environment overrides into Settings.
func Load() Settings {
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}
	loadDotEnv(filepath.Join(cwd, ".env"))

	dataDir := filepath.Join(cwd, "data")
	dbPath := envOr("NETSHOOTER_DB", filepath.Join(dataDir, "netshooter.db"))

	port := 8765
	if v := os.Getenv("NETSHOOTER_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil && p > 0 {
			port = p
		}
	}

	s := Settings{
		ProjectRoot:          cwd,
		DataDir:              dataDir,
		DBPath:               dbPath,
		WebDir:               os.Getenv("NETSHOOTER_WEB_DIR"),
		LiveboxHost:          envOr("LIVEBOX_HOST", "192.168.1.1"),
		LiveboxUser:          envOr("LIVEBOX_USER", "admin"),
		LiveboxPassword:      os.Getenv("LIVEBOX_PASSWORD"),
		NestHost:             envOr("NEST_HOST", "192.168.86.1"),
		ServerHost:           envOr("NETSHOOTER_HOST", "0.0.0.0"),
		ServerPort:           port,
		EthIface:             os.Getenv("NETSHOOTER_ETH_IFACE"),
		WifiIface:            envOr("NETSHOOTER_WIFI_IFACE", "en0"),
		ISPHopIP:             envOr("NETSHOOTER_ISP_HOP", "80.15.225.17"),
		IPv4Target:           "8.8.8.8",
		IPv4AltTarget:        "1.1.1.1",
		IPv6Target:           "2001:4860:4860::8888",
		STUNHost:             "stun.l.google.com",
		STUNPort:             19302,
		FastProbeInterval:    2 * time.Second,
		DNSProbeInterval:     15 * time.Second,
		MacTelemetryInterval: 15 * time.Second,
		RouterPollInterval:   30 * time.Second,
		DeviceScanInterval:   180 * time.Second,
		BufferbloatInterval:  1800 * time.Second,
	}
	_ = s.EnsureDirs()
	return s
}

// EnsureDirs creates the parent directory for the SQLite database.
func (s Settings) EnsureDirs() error {
	return os.MkdirAll(filepath.Dir(s.DBPath), 0o755)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// loadDotEnv reads KEY=VALUE lines from path without overriding already-set env vars.
func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if k != "" && os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
}
