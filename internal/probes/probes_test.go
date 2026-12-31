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
	"testing"
	"time"
)

func TestIsRandomizedMAC(t *testing.T) {
	if !IsRandomizedMAC("22:b6:1a:ad:86:7f") {
		t.Fatalf("expected randomized MAC to be true")
	}
	if IsRandomizedMAC("30:93:bc:2c:fd:b0") {
		t.Fatalf("expected hardware MAC to be false")
	}
}

func TestParseIfconfigAndRoutes(t *testing.T) {
	ifOut := `en8: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	ether a0:ce:c8:11:22:33
	inet 192.168.86.193 netmask 0xffffff00 broadcast 192.168.86.255
	media: autoselect (1000baseT <full-duplex>)
	status: active
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	ether 22:b6:1a:ad:86:7f
	inet 192.168.86.169 netmask 0xffffff00 broadcast 192.168.86.255
	status: active
`
	ifaces := ParseIfconfig(ifOut)
	if ifaces["en8"] == nil || ifaces["en8"].IPv4 != "192.168.86.193" || ifaces["en8"].LinkUp != 1 {
		t.Fatalf("unexpected en8 parse: %+v", ifaces["en8"])
	}
	if ifaces["en0"] == nil || !IsRandomizedMAC(ifaces["en0"].MAC) {
		t.Fatalf("unexpected en0 parse: %+v", ifaces["en0"])
	}

	routeOut := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.86.1       UGScg                 en8
default            192.168.86.1       UGScIg                en0

Internet6:
default            fe80::1%en8        UGcg                  en8
`
	gws := ParseDefaultRoutes(routeOut)
	if gws["en8"] != "192.168.86.1" || gws["en0"] != "192.168.86.1" {
		t.Fatalf("unexpected gateways: %+v", gws)
	}
}

func TestNativeICMPLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	sample := ProbeICMP(ctx, "127.0.0.1", "loopback", 4, "", "lo0", 1200*time.Millisecond)
	if sample.Lost != 0 && sample.Error != "" {
		// Inside restricted sandboxes ICMP socket creation can be blocked; log instead of failing unit tests.
		t.Logf("ICMP loopback note (likely sandboxed): lost=%d err=%s", sample.Lost, sample.Error)
		return
	}
	if sample.RTTMs == nil || *sample.RTTMs < 0 {
		t.Fatalf("expected valid RTT on loopback, got: %+v", sample)
	}
}
