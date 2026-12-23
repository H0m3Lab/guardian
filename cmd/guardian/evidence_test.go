// Tests for provenBMC (drdaemon.go): which BMC readings may count as proof that the other server is off.

package main

import (
	"testing"

	"github.com/H0m3Lab/guardian/internal/config"
)

// "Its BMC says off" may support an emergency promote only when the answer surely came from that BMC.
func TestOnlyProvenBMCCountsAsOff(t *testing.T) {
	pin := "aa"
	for _, c := range []struct {
		t    config.Target
		want bool
	}{
		// Redfish: only https with a pinned certificate. IPMI: the password proves both sides. Another target's id never counts.
		{config.Target{ID: "x", Type: "redfish", URL: "https://192.0.2.5"}, false},
		{config.Target{ID: "x", Type: "redfish", URL: "http://192.0.2.5", TLSSHA256: pin}, false},
		{config.Target{ID: "x", Type: "redfish", URL: "https://192.0.2.5", TLSSHA256: pin}, true},
		{config.Target{ID: "x", Type: "ipmi-lan", Host: "192.0.2.5"}, true},
		{config.Target{ID: "other", Type: "ipmi-lan", Host: "192.0.2.5"}, false},
	} {
		if got := provenBMC(&config.Config{Targets: []config.Target{c.t}}, "x"); got != c.want {
			t.Errorf("%+v: %v", c.t, got)
		}
	}
}
