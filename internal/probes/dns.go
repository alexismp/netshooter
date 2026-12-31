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
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/alexismp/netshooter/internal/models"
)

func buildDNSQuery(domain string) ([]byte, uint16) {
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	txID := binary.BigEndian.Uint16(idBytes[:])

	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, txID)
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x0100)) // Standard query, RD=1
	_ = binary.Write(&buf, binary.BigEndian, uint16(1))      // QDCOUNT=1
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))      // ANCOUNT
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))      // NSCOUNT
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))      // ARCOUNT

	for _, part := range strings.Split(domain, ".") {
		buf.WriteByte(byte(len(part)))
		buf.WriteString(part)
	}
	buf.WriteByte(0)
	_ = binary.Write(&buf, binary.BigEndian, uint16(1)) // Type A
	_ = binary.Write(&buf, binary.BigEndian, uint16(1)) // Class IN
	return buf.Bytes(), txID
}

// ProbeDNSServer times a single raw UDP DNS A-record query to isolate resolver stalls.
func ProbeDNSServer(ctx context.Context, serverIP, label, domain string, timeout time.Duration) models.ProbeSample {
	if domain == "" {
		domain = "meet.google.com"
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}

	ipVersion := 4
	network := "udp4"
	if strings.Contains(serverIP, ":") {
		ipVersion = 6
		network = "udp6"
	}

	sample := models.ProbeSample{
		TS:        nowSec(),
		Target:    serverIP,
		Label:     label,
		Protocol:  "dns",
		Iface:     "default",
		IPVersion: ipVersion,
		Lost:      1,
	}

	pkt, txID := buildDNSQuery(domain)
	addr := net.JoinHostPort(serverIP, "53")
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		sample.Error = err.Error()
		return sample
	}
	defer conn.Close()

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	t0 := time.Now()
	if _, err := conn.Write(pkt); err != nil {
		sample.Error = err.Error()
		return sample
	}

	resp := make([]byte, 512)
	n, err := conn.Read(resp)
	elapsedMs := float64(time.Since(t0).Nanoseconds()) / 1e6
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			sample.Error = "timeout"
		} else {
			sample.Error = err.Error()
		}
		return sample
	}

	if n >= 12 && binary.BigEndian.Uint16(resp[0:2]) == txID {
		rcode := resp[3] & 0x0F
		sample.RTTMs = models.FloatPtr(models.Round2(elapsedMs))
		sample.Lost = 0
		if rcode != 0 {
			sample.Error = fmt.Sprintf("dns_rcode_%d", rcode)
		}
		return sample
	}
	sample.Error = "tx_id_mismatch"
	return sample
}

// RunDNSProbes probes local ::1, Livebox, Google DNS, and Cloudflare concurrently.
func RunDNSProbes(ctx context.Context, liveboxHost string) []models.ProbeSample {
	if liveboxHost == "" {
		liveboxHost = "192.168.1.1"
	}
	targets := []struct {
		ip    string
		label string
	}{
		{"::1", "dns_local_v6"},
		{liveboxHost, "dns_livebox"},
		{"8.8.8.8", "dns_google"},
		{"1.1.1.1", "dns_cloudflare"},
	}

	results := make([]models.ProbeSample, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(idx int, ip, lbl string) {
			defer wg.Done()
			results[idx] = ProbeDNSServer(ctx, ip, lbl, "meet.google.com", 1500*time.Millisecond)
		}(i, t.ip, t.label)
	}
	wg.Wait()
	return results
}
