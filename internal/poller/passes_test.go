// Tests for the slower passes: gaps are reported, their items survive a restart, and one poll counts once.

package poller

import (
	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/model"
	"strings"
	"testing"
	"time"
)

// Covers fresh, old and never-read passes, the first minutes after a start, and which passes each target type has.
func TestSlowPassGapsAreVisible(t *testing.T) {
	ev, inv := 15*time.Minute, 24*time.Hour
	fresh := passTimes{events: t0.Add(-10 * time.Minute), storage: t0.Add(-10 * time.Minute), inventory: t0.Add(-time.Hour)}
	if n := passNotes("redfish", fresh, t0, t0.Add(-48*time.Hour), ev, inv); len(n) != 0 {
		t.Fatalf("fresh passes produced notes: %v", n)
	}
	old := fresh
	old.storage = t0.Add(-2 * time.Hour)
	n := passNotes("redfish", old, t0, t0.Add(-48*time.Hour), ev, inv)
	if len(n) != 1 || !strings.HasPrefix(n[0], "Storage not read since") {
		t.Fatalf("stale storage not reported: %v", n)
	}
	never := passNotes("redfish", passTimes{}, t0, t0.Add(-4*24*time.Hour), ev, inv)
	if len(never) != 3 || !strings.Contains(never[0], "not read yet") {
		t.Fatalf("never-read passes: %v", never)
	}
	if n := passNotes("redfish", passTimes{}, t0, t0.Add(-5*time.Minute), ev, inv); len(n) != 0 {
		t.Fatalf("a first read still running right after start is not a gap: %v", n)
	}
	if n := passNotes("ipmi-lan", passTimes{}, t0, t0.Add(-48*time.Hour), ev, inv); len(n) != 1 || !strings.Contains(n[0], "Event log") {
		t.Fatalf("ipmi notes: %v", n)
	}
	if n := passNotes("host", passTimes{}, t0, t0.Add(-48*time.Hour), ev, inv); len(n) != 0 {
		t.Fatalf("host has no slow passes: %v", n)
	}
}

// The same poll is stored twice (early, then complete); only the first may add a power sample.
func TestRestoreKeepsSlowPassItemsAndEarlyPublishRecordsPowerOnce(t *testing.T) {
	cfg := &config.Config{ThisServer: "a", StaleFactor: 3, Intervals: config.Intervals{SensorsSec: 300}}
	var samples int
	p := New(cfg, "", func(string, model.PowerSample) { samples++ })
	p.now = func() time.Time { return t0 }
	p.Restore([]model.TargetStatus{{TargetID: "bmc", Kind: "redfish", LastSuccess: t0.Add(-time.Hour), Items: []model.Item{
		{Kind: "fan", Name: "Fan1"}, {Kind: "disk", Name: "Disk 0"}, {Kind: "firmware", Name: "BIOS"}}}})
	if len(p.slow["bmc"]) != 1 || len(p.inv["bmc"]) != 1 {
		t.Fatalf("restore lost slow-pass items: slow=%v inv=%v", p.slow["bmc"], p.inv["bmc"])
	}
	w := 180.0
	items := []model.Item{{Kind: "power", Name: "Power draw", State: model.OK, Value: &w}}
	st := model.TargetStatus{TargetID: "bmc", Kind: "redfish", LastAttempt: t0}
	tg := config.Target{ID: "bmc", Type: "redfish"}
	p.store("srv", tg, st, items, nil, 0, nil) // early publish
	p.store("srv", tg, st, items, nil, 0, nil) // final store of the same poll
	if samples != 1 {
		t.Fatalf("power recorded %d times for one poll", samples)
	}
}

// IPMI has no storage pass, so only the event log's own interval counts; before, the log was read at every poll.
func TestIPMIEventLogFollowsItsInterval(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	read := passTimes{events: now.Add(-5 * time.Minute)}
	for _, c := range []struct {
		kind string
		ok   passTimes
		want bool
	}{
		{"ipmi-lan", passTimes{}, true}, {"ipmi-lan", read, false}, {"ipmi-local", passTimes{events: now.Add(-15 * time.Minute)}, true},
		{"redfish", read, true}, {"redfish", passTimes{events: read.events, storage: read.events}, false},
	} {
		if got := eventsDue(c.kind, c.ok, now, 15*time.Minute); got != c.want {
			t.Errorf("%s %+v: %v", c.kind, c.ok, got)
		}
	}
}

// BIOS settings that could not be read: read again after an hour, not after a day, and the last known ones stay.
func TestInventoryWithAGapIsReadAgainSoon(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	old := []model.Item{{Kind: "bios", Name: "BootMode", State: model.OK, Text: "Uefi"}, {Kind: "firmware", Name: "Gone", State: model.OK}}
	gap := []model.Item{{Kind: "firmware", Name: "BIOS", State: model.OK}, {Kind: "bios", Name: "BIOS settings", State: model.Unknown}}
	if next := inventoryTime(now, day, gap).Add(day); next != now.Add(time.Hour) {
		t.Errorf("next read at %v", next)
	}
	if next := inventoryTime(now, day, old).Add(day); next != now.Add(day) {
		t.Errorf("complete inventory: next read at %v", next)
	}
	got := fillGaps(gap, old)
	if len(got) != 3 || got[2].Name != "BootMode" {
		t.Errorf("kept %+v", got)
	}
	if got := fillGaps(old, gap); len(got) != 2 {
		t.Errorf("a complete inventory takes nothing from before: %+v", got)
	}
}
