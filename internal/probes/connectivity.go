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
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alexismp/netshooter/internal/models"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const (
	protocolICMP     = 1
	protocolIPv6ICMP = 58
)

var icmpSeq atomic.Uint32

func nowSec() float64 {
	return float64(time.Now().UnixNano()) / 1e9
}

// ProbeSTUNUDP sends an RFC 5389 STUN Binding Request (20 bytes) over UDP to time WebRTC/Meet transport RTT.
func ProbeSTUNUDP(ctx context.Context, host string, port int, timeout time.Duration) models.ProbeSample {
	if host == "" {
		host = "stun.l.google.com"
	}
	if port <= 0 {
		port = 19302
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}

	ts := nowSec()
	sample := models.ProbeSample{
		TS:        ts,
		Target:    fmt.Sprintf("%s:%d", host, port),
		Label:     "meet_stun_udp",
		Protocol:  "udp_stun",
		Iface:     "default",
		IPVersion: 4,
		Lost:      1,
	}

	// Resolve host before starting RTT timer so DNS resolution is measured separately.
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		if err != nil {
			sample.Error = err.Error()
		} else {
			sample.Error = "no_ipv4_address"
		}
		return sample
	}

	var req [20]byte
	binary.BigEndian.PutUint16(req[0:2], 0x0001)     // Binding Request
	binary.BigEndian.PutUint16(req[2:4], 0)          // Message Length
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442) // Magic Cookie
	_, _ = rand.Read(req[8:20])                      // 12-byte Transaction ID

	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ips[0], Port: port})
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
	if _, err := conn.Write(req[:]); err != nil {
		sample.Error = err.Error()
		return sample
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	elapsedMs := float64(time.Since(t0).Nanoseconds()) / 1e6
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			sample.Error = "timeout"
		} else {
			sample.Error = err.Error()
		}
		return sample
	}
	if n >= 20 && bytes.Equal(buf[8:20], req[8:20]) {
		sample.RTTMs = models.FloatPtr(models.Round2(elapsedMs))
		sample.Lost = 0
		return sample
	}
	sample.Error = "invalid_stun_response"
	return sample
}

// ProbeICMP sends a single native ICMP Echo Request using golang.org/x/net/icmp.
// Uses unprivileged datagram ICMP sockets ("udp4"/"udp6") on macOS/Linux, with
// source IP pinning for dual-homed Ethernet vs Wi-Fi isolation and raw fallback if needed.
func ProbeICMP(ctx context.Context, target, label string, ipVersion int, sourceIP, iface string, timeout time.Duration) models.ProbeSample {
	if ipVersion != 6 {
		ipVersion = 4
	}
	if timeout <= 0 {
		timeout = 1200 * time.Millisecond
	}
	ifaceLabel := iface
	if ifaceLabel == "" {
		ifaceLabel = "default"
	}

	sample := models.ProbeSample{
		TS:        nowSec(),
		Target:    target,
		Label:     label,
		Protocol:  "icmp",
		Iface:     ifaceLabel,
		IPVersion: ipVersion,
		Lost:      1,
	}

	// Resolve target IP
	dstIP := net.ParseIP(target)
	if dstIP == nil {
		netType := "ip4"
		if ipVersion == 6 {
			netType = "ip6"
		}
		ips, err := net.DefaultResolver.LookupIP(ctx, netType, target)
		if err != nil || len(ips) == 0 {
			if err != nil {
				sample.Error = err.Error()
			} else {
				sample.Error = "resolve_failed"
			}
			return sample
		}
		dstIP = ips[0]
	}

	var network, fallbackNet, bindAddr string
	var proto int
	var reqType icmp.Type
	if ipVersion == 6 {
		network = "udp6"
		fallbackNet = "ip6:ipv6-icmp"
		bindAddr = "::"
		if sourceIP != "" {
			bindAddr = sourceIP
		}
		proto = protocolIPv6ICMP
		reqType = ipv6.ICMPTypeEchoRequest
	} else {
		network = "udp4"
		fallbackNet = "ip4:icmp"
		bindAddr = "0.0.0.0"
		if sourceIP != "" {
			bindAddr = sourceIP
		}
		proto = protocolICMP
		reqType = ipv4.ICMPTypeEcho
	}

	useUDP := true
	conn, err := icmp.ListenPacket(network, bindAddr)
	if err != nil {
		// Fallback to raw ICMP socket (e.g., Linux without ping_group_range when running with CAP_NET_RAW)
		useUDP = false
		conn, err = icmp.ListenPacket(fallbackNet, bindAddr)
		if err != nil {
			sample.Error = err.Error()
			return sample
		}
	}
	defer conn.Close()

	seq := int(icmpSeq.Add(1) & 0xffff)
	id := os.Getpid() & 0xffff
	nonce := make([]byte, 12)
	copy(nonce[0:4], []byte("NSHR"))
	_, _ = rand.Read(nonce[4:12])

	msg := icmp.Message{
		Type: reqType,
		Code: 0,
		Body: &icmp.Echo{
			ID:   id,
			Seq:  seq,
			Data: nonce,
		},
	}
	wire, err := msg.Marshal(nil)
	if err != nil {
		sample.Error = err.Error()
		return sample
	}

	var dst net.Addr
	if useUDP {
		dst = &net.UDPAddr{IP: dstIP}
	} else {
		dst = &net.IPAddr{IP: dstIP}
	}

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	t0 := time.Now()
	if _, err := conn.WriteTo(wire, dst); err != nil {
		sample.Error = err.Error()
		return sample
	}

	buf := make([]byte, 1500)
	for {
		n, _, err := conn.ReadFrom(buf)
		elapsedMs := float64(time.Since(t0).Nanoseconds()) / 1e6
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				sample.Error = "timeout"
			} else if errors.Is(ctx.Err(), context.Canceled) {
				sample.Error = "canceled"
			} else {
				sample.Error = err.Error()
			}
			return sample
		}
		rm, err := icmp.ParseMessage(proto, buf[:n])
		if err != nil {
			continue
		}
		isReply := (ipVersion == 4 && rm.Type == ipv4.ICMPTypeEchoReply) ||
			(ipVersion == 6 && rm.Type == ipv6.ICMPTypeEchoReply)
		if !isReply {
			continue
		}
		echo, ok := rm.Body.(*icmp.Echo)
		if !ok {
			continue
		}
		// Match on unique payload nonce + sequence (Darwin udp4 sockets may rewrite Echo ID).
		if echo.Seq == seq && bytes.Equal(echo.Data, nonce) {
			sample.RTTMs = models.FloatPtr(models.Round2(elapsedMs))
			sample.Lost = 0
			return sample
		}
	}
}

// AnomalyEvent represents an auto-detected connectivity anomaly.
type AnomalyEvent struct {
	Category      string
	Source        string
	Severity      string
	Note          string
	AutoDiagnosis string
	Snapshot      map[string]any
}

// JitterTracker computes inter-sample jitter |RTT_n - RTT_{n-1}| and detects anomalous bursts.
type JitterTracker struct {
	mu                 sync.Mutex
	lastRTT            map[string]float64
	recentLoss         map[string][]int
	lastAutoIncidentTS float64
	lastTickTS         float64
	wakeCooldownUntil  float64
}

func NewJitterTracker() *JitterTracker {
	return &JitterTracker{
		lastRTT:    make(map[string]float64),
		recentLoss: make(map[string][]int),
	}
}

// Enrich mutates samples in place to fill JitterMs and updates loss windows.
func (j *JitterTracker) Enrich(samples []models.ProbeSample) []models.ProbeSample {
	j.mu.Lock()
	defer j.mu.Unlock()

	now := nowSec()
	// Suppress false anomalies immediately after macOS wakes from sleep (gap > 15s)
	if j.lastTickTS > 0 && (now-j.lastTickTS) > 15.0 {
		j.wakeCooldownUntil = now + 12.0
		j.recentLoss = make(map[string][]int)
	}
	j.lastTickTS = now

	for i := range samples {
		s := &samples[i]
		if s.RTTMs != nil {
			if prev, ok := j.lastRTT[s.Label]; ok {
				s.JitterMs = models.FloatPtr(models.Round2(math.Abs(*s.RTTMs - prev)))
			} else {
				s.JitterMs = models.FloatPtr(0.0)
			}
			j.lastRTT[s.Label] = *s.RTTMs
		} else {
			s.JitterMs = nil
		}

		hist := append(j.recentLoss[s.Label], s.Lost)
		if len(hist) > 10 {
			hist = hist[len(hist)-10:]
		}
		j.recentLoss[s.Label] = hist
	}
	return samples
}

// EvaluateAnomaly checks for correlated packet loss or severe latency spikes.
func (j *JitterTracker) EvaluateAnomaly(samples []models.ProbeSample, cooldownS float64) *AnomalyEvent {
	if cooldownS <= 0 {
		cooldownS = 90.0
	}
	j.mu.Lock()
	defer j.mu.Unlock()

	now := nowSec()
	if now < j.wakeCooldownUntil {
		return nil
	}
	if now-j.lastAutoIncidentTS < cooldownS {
		return nil
	}

	byLabel := make(map[string]models.ProbeSample, len(samples))
	for _, s := range samples {
		byLabel[s.Label] = s
	}

	var failing []string
	for label, hist := range j.recentLoss {
		if len(hist) >= 3 {
			start := len(hist) - 5
			if start < 0 {
				start = 0
			}
			sum := 0
			for _, v := range hist[start:] {
				sum += v
			}
			if sum >= 3 {
				failing = append(failing, label)
			}
		}
	}

	stun, hasStun := byLabel["meet_stun_udp"]
	ew, hasEW := byLabel["entryway_lan"]
	lb, hasLB := byLabel["livebox_lan"]
	highJitter := (hasStun && stun.RTTMs != nil && *stun.RTTMs > 100.0) ||
		(hasEW && ew.RTTMs != nil && *ew.RTTMs > 25.0) ||
		(hasLB && lb.RTTMs != nil && *lb.RTTMs > 80.0)

	if len(failing) == 0 && !highJitter {
		return nil
	}

	diagnosis := DiagnoseLayer(byLabel, failing)
	j.lastAutoIncidentTS = now
	severity := "warning"
	note := "Auto-detected anomaly: high latency/jitter spike"
	if len(failing) > 0 {
		severity = "critical"
		note = "Auto-detected anomaly: " + strings.Join(failing, ", ")
	}
	return &AnomalyEvent{
		Category:      "auto_anomaly",
		Source:        "auto",
		Severity:      severity,
		Note:          note,
		AutoDiagnosis: diagnosis,
		Snapshot: map[string]any{
			"samples":        samples,
			"failing_labels": failing,
		},
	}
}

// DiagnoseLayer attributes connectivity issues to the exact hop along the network path.
func DiagnoseLayer(byLabel map[string]models.ProbeSample, failing []string) string {
	hasFail := func(name string) bool {
		for _, f := range failing {
			if f == name {
				return true
			}
		}
		return false
	}

	ew, hasEW := byLabel["entryway_lan"]
	lb, hasLB := byLabel["livebox_lan"]
	stun, hasStun := byLabel["meet_stun_udp"]

	ewBad := hasFail("entryway_lan") || (hasEW && ew.RTTMs != nil && *ew.RTTMs > 25.0)
	lbBad := hasFail("livebox_lan") || (hasLB && lb.RTTMs != nil && *lb.RTTMs > 80.0)
	nestBad := hasFail("nest_wifi")
	ispBad := hasFail("orange_isp_hop")
	v4Bad := hasFail("internet_ipv4")
	v6Bad := hasFail("internet_ipv6")
	stunBad := hasFail("meet_stun_udp") || (hasStun && stun.RTTMs != nil && *stun.RTTMs > 100.0)

	switch {
	case ewBad:
		return "Local Ethernet hop to Entryway Wifi (192.168.86.1) degraded. Check Mac Ethernet adapter, cable, or saturation on the 100 Mbps link."
	case lbBad:
		return "Livebox 5 hop (192.168.1.1) spiked >80 ms while Entryway LAN stayed clean. Likely Livebox 5 upload queue / bufferbloat or CPU burst."
	case ispBad && v4Bad:
		return "Local Livebox 5 LAN stayed healthy, but Orange first-hop (80.15.225.17) and internet dropped. Issue is on the Orange GPON fiber line, ONT, or Livebox 5 WAN."
	case v6Bad && !v4Bad:
		return "IPv6 internet (2001:4860:4860::8888) failed while IPv4 stayed healthy. Orange IPv6 routing/RA glitch; this causes intermittent pauses in dual-stack apps like Chrome/Meet."
	case stunBad && !v4Bad:
		return "Google Meet STUN UDP path (stun.l.google.com:19302) degraded while ICMP stayed clean. Likely UDP NAT/firewall hiccup, bufferbloat, or dual-homed ICE candidate switching (en8 + en0)."
	case nestBad && !lbBad:
		return "Nest Wifi Pro wireless hop (192.168.86.1) dropped while wired Livebox 5 stayed healthy. Issue is isolated to Wi-Fi RF interference, 6 GHz mesh backhaul, or Nest Wifi Pro node."
	case v4Bad:
		return "Upstream internet reachability degraded beyond Livebox 5 LAN."
	default:
		return "Transient latency/jitter anomaly recorded; inspect surrounding samples on the timeline."
	}
}
