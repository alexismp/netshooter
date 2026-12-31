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

package inventory

import (
	"strings"
	"testing"

	"github.com/alexismp/netshooter/internal/probes"
)

func TestRandomizedMACAndOUIFingerprinting(t *testing.T) {
	if !probes.IsRandomizedMAC("22:b6:1a:ad:86:7f") {
		t.Fatalf("expected randomized MAC")
	}
	vendor, rand := LookupVendor("22:b6:1a:ad:86:7f")
	if !rand || !strings.Contains(vendor, "Randomized") {
		t.Fatalf("unexpected randomized vendor: %q rand=%v", vendor, rand)
	}

	for _, hw := range []string{"30:93:bc:2c:fd:b0", "64:e8:33:e9:23:8c", "90:e5:b1:47:28:38"} {
		if probes.IsRandomizedMAC(hw) {
			t.Fatalf("expected non-randomized hardware MAC for %s", hw)
		}
	}

	v1, r1 := LookupVendor("64:e8:33:e9:23:8c")
	if r1 || !strings.Contains(v1, "Espressif") {
		t.Fatalf("expected Espressif, got %q", v1)
	}
	v2, r2 := LookupVendor("68:5e:dd:7c:ce:58")
	if r2 || !strings.Contains(v2, "Apple") {
		t.Fatalf("expected Apple, got %q", v2)
	}
	if got := NormalizeMAC("a:b:c:d:e:f"); got != "0a:0b:0c:0d:0e:0f" {
		t.Fatalf("NormalizeMAC got %q", got)
	}
}
