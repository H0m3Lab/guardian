// Tests for the state rules: old data is never healthy, critical problems come first, unknown items do not count.

package poller

import (
	"testing"
	"time"

	"github.com/H0m3Lab/guardian/internal/model"
)

// t0 is the fixed "now" of these tests.
var t0 = time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

func TestStaleAndUnreachableNeverOK(t *testing.T) {
	limit := 15 * time.Minute
	cases := []struct {
		name string
		in   model.TargetStatus
		want model.State
	}{
		{"fresh ok", model.TargetStatus{State: model.OK, LastSuccess: t0.Add(-time.Minute)}, model.OK},
		{"old ok is stale", model.TargetStatus{State: model.OK, LastSuccess: t0.Add(-16 * time.Minute)}, model.Stale},
		{"old warning is stale", model.TargetStatus{State: model.Warning, LastSuccess: t0.Add(-2 * time.Hour)}, model.Stale},
		{"unreachable stays unreachable", model.TargetStatus{State: model.Unreachable, LastSuccess: t0.Add(-time.Minute)}, model.Unreachable},
		{"never read", model.TargetStatus{State: model.Unknown}, model.Unknown},
		{"never reached", model.TargetStatus{State: model.Unreachable}, model.Unreachable},
	}
	for _, c := range cases {
		if got := ApplyStaleness(c.in, t0, limit); got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}

func TestSummaryPutsCriticalFirstAndHidesStalePower(t *testing.T) {
	w := 200.0
	ts := []model.TargetStatus{
		{TargetID: "a", State: model.Stale, LastSuccess: t0.Add(-time.Hour), Items: []model.Item{{Kind: "power", Name: "Power draw", State: model.OK, Value: &w, Unit: "W"}}},
		{TargetID: "b", State: model.Critical, LastSuccess: t0, Items: []model.Item{{Kind: "temp", Name: "CPU1", State: model.Warning, Value: &w, Unit: "°C"}, {Kind: "psu", Name: "PS2", State: model.Critical, Text: "Failed"}}},
	}
	s := Summarise("srv", ts, t0)
	if s.State != model.Critical {
		t.Fatalf("state %s", s.State)
	}
	if s.Summary[:8] != "CRITICAL" {
		t.Errorf("summary should lead with the critical item: %q", s.Summary)
	}
	if s.PowerW != nil {
		t.Error("power from a stale target must not be shown as current")
	}
}

func TestRollUpIgnoresNotReportedAndPowerPrefersTotal(t *testing.T) {
	psu, total := 126.0, 266.0
	items := []model.Item{
		{Kind: "storage", Name: "AHCI", State: model.Unknown},
		{Kind: "power", Name: "PSU1_Input", State: model.OK, Value: &psu},
		{Kind: "power", Name: "Power draw", State: model.OK, Value: &total},
	}
	if RollUp(items) != model.OK {
		t.Fatalf("rollup %s", RollUp(items))
	}
	if w := PowerDraw(items); w == nil || *w != 266 {
		t.Fatalf("power draw %v", w)
	}
}

func TestWorstOrder(t *testing.T) {
	if model.Worst(model.OK, model.Stale) != model.Stale || model.Worst(model.Critical, model.Unreachable) != model.Critical {
		t.Fatal("rollup order wrong")
	}
}
