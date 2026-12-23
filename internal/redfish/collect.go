// Turns Redfish answers into status items. Three passes, from frequent to rare: CollectSensors, then CollectStorage and
// CollectEvents, then CollectInventory. The poller decides when each one runs and keeps the last complete result.
// The BMC's answers are untrusted: names and texts are passed on as plain data and escaped by the pages.

package redfish

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/H0m3Lab/guardian/internal/model"
)

// Paths found by discovery (cached per target; works for iDRAC8 and generic Redfish services).
type Paths struct {
	System  string
	Chassis string
	Manager string
}

// Discover walks the service root collections once.
// It takes the first member of each list; an empty list or a failed read is an error.
func Discover(ctx context.Context, c *Client) (Paths, error) {
	var p Paths
	first := func(coll string) (string, error) {
		var col Collection
		if err := c.Get(ctx, coll, &col); err != nil {
			return "", err
		}
		if len(col.Members) == 0 {
			return "", fmt.Errorf("redfish: %s is empty", coll)
		}
		return col.Members[0].ID, nil
	}
	var err error
	if p.System, err = first("/redfish/v1/Systems"); err != nil {
		return p, err
	}
	if p.Chassis, err = first("/redfish/v1/Chassis"); err != nil {
		return p, err
	}
	if p.Manager, err = first("/redfish/v1/Managers"); err != nil {
		return p, err
	}
	return p, nil
}

// healthState maps the vendor's health word. A missing or unknown word is Unknown, never OK.
func healthState(s Status) model.State {
	h := s.Health
	if h == "" {
		h = s.HealthRollup
	}
	switch strings.ToLower(h) {
	case "ok":
		return model.OK
	case "warning":
		return model.Warning
	case "critical":
		return model.Critical
	}
	return model.Unknown
}

// absent: an empty slot or bay, not a fault by itself.
func absent(s Status) bool { return strings.EqualFold(s.State, "Absent") }

func f64(v float64) *float64 { return &v }

// optF copies an optional number; nil means the BMC did not report it.
func optF(v *float64) *float64 {
	if v == nil {
		return nil
	}
	return f64(*v)
}

// --- Frequent pass: system, fans, temperatures, power ---------------------------------------------------------

// SystemInfo is the result of the sensor pass's system read.
type SystemInfo struct {
	Model   string
	PowerOn *bool
}

// CollectSensors reads system health, thermal and power (the frequent pass).
// All three reads must work: on an error the poller drops the partial list and keeps the previous one.
func CollectSensors(ctx context.Context, c *Client, p Paths, src string, now time.Time) (SystemInfo, []model.Item, error) {
	var info SystemInfo
	var items []model.Item

	// system summary
	var sys struct {
		Model         string `json:"Model"`
		PowerState    string `json:"PowerState"`
		BiosVersion   string `json:"BiosVersion"`
		Status        Status `json:"Status"`
		MemorySummary struct {
			TotalSystemMemoryGiB float64 `json:"TotalSystemMemoryGiB"`
			Status               Status  `json:"Status"`
		} `json:"MemorySummary"`
		ProcessorSummary struct {
			Count  int    `json:"Count"`
			Model  string `json:"Model"`
			Status Status `json:"Status"`
		} `json:"ProcessorSummary"`
	}
	if err := c.Get(ctx, p.System, &sys); err != nil {
		return info, nil, err
	}
	info.Model = sys.Model
	on := strings.EqualFold(sys.PowerState, "On")
	if sys.PowerState != "" {
		info.PowerOn = &on
	}
	// "Overall health" uses the roll-up first (the fields are swapped on purpose): Health can say OK while a part of
	// the server is critical. Proven: client_test.go TestCollectSensorsIDRAC8Shapes
	items = append(items,
		model.Item{Kind: "system", Name: "Overall health", State: healthState(Status{Health: sys.Status.HealthRollup, HealthRollup: sys.Status.Health}), Text: "Power " + sys.PowerState, Observed: now, Source: src},
		model.Item{Kind: "memory", Name: "Memory", State: healthState(sys.MemorySummary.Status), Text: fmt.Sprintf("%.0f GiB", sys.MemorySummary.TotalSystemMemoryGiB), Observed: now, Source: src},
		model.Item{Kind: "cpu", Name: "Processors", State: healthState(sys.ProcessorSummary.Status), Text: fmt.Sprintf("%d x %s", sys.ProcessorSummary.Count, strings.TrimSpace(sys.ProcessorSummary.Model)), Observed: now, Source: src},
	)

	// fans and temperatures
	var th struct {
		Fans []struct {
			Name                      string   `json:"Name"`
			FanName                   string   `json:"FanName"`
			Reading                   *float64 `json:"Reading"`
			ReadingUnits              string   `json:"ReadingUnits"`
			LowerThresholdCritical    *float64 `json:"LowerThresholdCritical"`
			LowerThresholdNonCritical *float64 `json:"LowerThresholdNonCritical"`
			Status                    Status   `json:"Status"`
		} `json:"Fans"`
		Temperatures []struct {
			Name                      string   `json:"Name"`
			ReadingCelsius            *float64 `json:"ReadingCelsius"`
			UpperThresholdCritical    *float64 `json:"UpperThresholdCritical"`
			UpperThresholdNonCritical *float64 `json:"UpperThresholdNonCritical"`
			LowerThresholdCritical    *float64 `json:"LowerThresholdCritical"`
			Status                    Status   `json:"Status"`
		} `json:"Temperatures"`
	}
	if err := c.Get(ctx, p.Chassis+"/Thermal", &th); err != nil {
		return info, items, err
	}
	for _, f := range th.Fans {
		if absent(f.Status) {
			continue
		}
		name := f.Name
		if name == "" {
			name = f.FanName
		}
		unit := f.ReadingUnits
		if unit == "" {
			unit = "RPM"
		}
		items = append(items, model.Item{Kind: "fan", Name: name, State: healthState(f.Status), Value: optF(f.Reading), Unit: unit,
			CritLow: optF(f.LowerThresholdCritical), WarnLow: optF(f.LowerThresholdNonCritical), Observed: now, Source: src})
	}
	for _, t := range th.Temperatures {
		if absent(t.Status) {
			continue
		}
		items = append(items, model.Item{Kind: "temp", Name: t.Name, State: healthState(t.Status), Value: optF(t.ReadingCelsius), Unit: "°C",
			CritHigh: optF(t.UpperThresholdCritical), WarnHigh: optF(t.UpperThresholdNonCritical), CritLow: optF(t.LowerThresholdCritical), Observed: now, Source: src})
	}

	// power draw and power supplies
	var pw struct {
		PowerControl []struct {
			Name               string   `json:"Name"`
			PowerConsumedWatts *float64 `json:"PowerConsumedWatts"`
			PowerMetrics       struct {
				AverageConsumedWatts *float64 `json:"AverageConsumedWatts"`
			} `json:"PowerMetrics"`
		} `json:"PowerControl"`
		PowerSupplies []struct {
			Name               string   `json:"Name"`
			LineInputVoltage   *float64 `json:"LineInputVoltage"`
			PowerCapacityWatts *float64 `json:"PowerCapacityWatts"`
			Status             Status   `json:"Status"`
		} `json:"PowerSupplies"`
		Redundancy []struct {
			Name   string `json:"Name"`
			Mode   string `json:"Mode"`
			Status Status `json:"Status"`
		} `json:"Redundancy"`
	}
	if err := c.Get(ctx, p.Chassis+"/Power", &pw); err != nil {
		return info, items, err
	}
	// the first entry with a reading is taken as the draw of the whole server
	for _, pc := range pw.PowerControl {
		if pc.PowerConsumedWatts != nil {
			items = append(items, model.Item{Kind: "power", Name: "Power draw", State: model.OK, Value: optF(pc.PowerConsumedWatts), Unit: "W", Observed: now, Source: src})
			break
		}
	}
	for _, ps := range pw.PowerSupplies {
		// unlike an empty fan slot, a missing power supply is worth a warning: there is no spare
		if absent(ps.Status) {
			items = append(items, model.Item{Kind: "psu", Name: ps.Name, State: model.Warning, Text: "Absent", Observed: now, Source: src})
			continue
		}
		txt := ps.Status.State
		if ps.LineInputVoltage != nil {
			txt = fmt.Sprintf("%s, input %.0f V", txt, *ps.LineInputVoltage)
		}
		items = append(items, model.Item{Kind: "psu", Name: ps.Name, State: healthState(ps.Status), Text: txt, Observed: now, Source: src})
	}
	for _, r := range pw.Redundancy {
		items = append(items, model.Item{Kind: "psu", Name: "PSU redundancy", State: healthState(r.Status), Text: r.Mode, Observed: now, Source: src})
	}
	return info, items, nil
}

// --- Slower pass: storage and event log -----------------------------------------------------------------------

// maxMembers caps how many linked items one pass follows, so a broken or hostile BMC cannot keep it busy for ever.
// Proven for storage controllers and firmware: client_test.go TestEndlessListsAndFailedFirmwareAreNotSilent
const maxMembers = 256

// capped refuses a list that is too long. It never cuts one short: a shortened list would look complete.
func capped(l []Link, what string) ([]Link, error) {
	if len(l) > maxMembers {
		return nil, fmt.Errorf("redfish: %d %s listed, more than %d", len(l), what, maxMembers)
	}
	return l, nil
}

// notFound: the BMC says this item does not exist (a real answer, unlike a failed read).
func notFound(err error) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.Code == 404
}

// CollectStorage reads storage controllers and their drives (the slower pass).
// One failed read fails the whole pass, so the poller keeps the last complete list instead of a list with holes.
func CollectStorage(ctx context.Context, c *Client, p Paths, src string, now time.Time) ([]model.Item, error) {
	var col Collection
	if err := c.Get(ctx, p.System+"/Storage", &col); err != nil {
		return nil, err
	}
	var items []model.Item
	if _, err := capped(col.Members, "storage controllers"); err != nil {
		return nil, err
	}
	for _, m := range col.Members {
		var st struct {
			Name   string `json:"Name"`
			ID     string `json:"Id"`
			Status Status `json:"Status"`
			Drives []Link `json:"Drives"`
		}
		if err := c.Get(ctx, m.ID, &st); err != nil {
			return items, err
		}
		name := st.Name
		if name == "" {
			name = st.ID
		}
		items = append(items, model.Item{Kind: "storage", Name: name, State: healthState(st.Status), Text: fmt.Sprintf("%d drive(s)", len(st.Drives)), Observed: now, Source: src})
		if _, err := capped(st.Drives, "drives"); err != nil {
			return items, err
		}
		for _, d := range st.Drives {
			var dr struct {
				Name             string `json:"Name"`
				Model            string `json:"Model"`
				Status           Status `json:"Status"`
				FailurePredicted bool   `json:"FailurePredicted"`
			}
			if err := c.Get(ctx, d.ID, &dr); err != nil {
				return items, err
			}
			if absent(dr.Status) {
				continue
			}
			s := healthState(dr.Status)
			txt := strings.TrimSpace(dr.Model)
			// a drive can still report OK while it predicts its own failure
			if dr.FailurePredicted {
				s = model.Worst(s, model.Warning)
				txt += " (failure predicted)"
			}
			items = append(items, model.Item{Kind: "disk", Name: dr.Name, State: s, Text: txt, Observed: now, Source: src})
		}
	}
	return items, nil
}

// CollectEvents reads the newest hardware event-log entries (SEL), newest first, at most max.
// The int is the number of entries in the answer, before the cut to max.
func CollectEvents(ctx context.Context, c *Client, p Paths, src string, max int) ([]model.Event, int, error) {
	var ls Collection
	if err := c.Get(ctx, p.Manager+"/LogServices", &ls); err != nil {
		return nil, 0, err
	}
	// prefer the hardware log ("sel"); without one, use the first log the BMC offers
	var selPath string
	for _, m := range ls.Members {
		if strings.HasSuffix(strings.ToLower(m.ID), "/sel") {
			selPath = m.ID
		}
	}
	if selPath == "" {
		if len(ls.Members) == 0 {
			return nil, 0, nil
		}
		selPath = ls.Members[0].ID
	}
	var ent struct {
		Members []struct {
			ID       string `json:"Id"`
			Created  string `json:"Created"`
			Severity string `json:"Severity"`
			Message  string `json:"Message"`
		} `json:"Members"`
	}
	if err := c.Get(ctx, selPath+"/Entries", &ent); err != nil {
		return nil, 0, err
	}
	var out []model.Event
	for _, e := range ent.Members {
		// an unreadable time stays empty (the pages show a dash); the entry itself is kept
		t, _ := time.Parse(time.RFC3339, e.Created)
		sev := strings.ToLower(e.Severity)
		if sev == "" {
			sev = "info"
		}
		out = append(out, model.Event{ID: e.ID, Time: t, Severity: sev, Message: e.Message, Source: src})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	total := len(out)
	if len(out) > max {
		out = out[:max]
	}
	return out, total, nil
}

// --- Daily pass: firmware and BIOS ----------------------------------------------------------------------------

// CollectInventory reads firmware versions and selected BIOS attributes (the daily pass).
// A failed firmware list or running out of time fails the pass, so the previous inventory stays.
// Proven: inventory_test.go TestInventoryFailsInsteadOfReturningEmpty and TestInventoryTimeoutIsAFailure
func CollectInventory(ctx context.Context, c *Client, p Paths, src string, now time.Time, biosKeys []string) ([]model.Item, error) {
	var items []model.Item
	var col Collection
	if err := c.Get(ctx, "/redfish/v1/UpdateService/FirmwareInventory", &col); err != nil {
		return nil, err // a missing list is a failed pass, not an empty inventory
	}
	{
		seen := map[string]bool{}
		if _, err := capped(col.Members, "firmware entries"); err != nil {
			return nil, err
		}
		failed := 0
		for _, m := range col.Members {
			// iDRAC lists "Installed-" and "Previous-"/"Available-" copies; only installed versions matter.
			low := strings.ToLower(m.ID)
			if strings.Contains(low, "previous") || strings.Contains(low, "available") {
				continue
			}
			var fw struct {
				Name    string `json:"Name"`
				Version string `json:"Version"`
			}
			if err := c.Get(ctx, m.ID, &fw); err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err() // out of time: keep the previous complete inventory
				}
				if !notFound(err) {
					failed++
				}
				continue
			}
			if fw.Name == "" || seen[fw.Name] {
				continue
			}
			seen[fw.Name] = true
			items = append(items, model.Item{Kind: "firmware", Name: fw.Name, State: model.OK, Text: fw.Version, Observed: now, Source: src})
		}
		if failed > 0 { // a gap is shown, never hidden
			items = append(items, model.Item{Kind: "firmware", Name: "Firmware list", State: model.Unknown, Text: fmt.Sprintf("%d entries could not be read", failed), Observed: now, Source: src})
		}
	}
	// BIOS settings are optional: a BMC without them (404) is fine. Any other failure leaves a visible gap; the firmware
	// list is still good. Proven: inventory_test.go TestFailedBIOSReadIsShown
	if len(biosKeys) > 0 {
		var bios struct {
			Attributes map[string]any `json:"Attributes"`
		}
		if err := c.Get(ctx, p.System+"/Bios", &bios); err == nil {
			for _, k := range biosKeys {
				if v, ok := bios.Attributes[k]; ok {
					items = append(items, model.Item{Kind: "bios", Name: k, State: model.OK, Text: fmt.Sprint(v), Observed: now, Source: src})
				}
			}
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		} else if !notFound(err) {
			items = append(items, model.Item{Kind: "bios", Name: "BIOS settings", State: model.Unknown, Text: "could not be read", Observed: now, Source: src})
		}
	}
	return items, nil
}

// Gap returns the kinds ("firmware", "bios") of which this inventory lacks a part that could not be read.
func Gap(items []model.Item) map[string]bool {
	g := map[string]bool{}
	for _, it := range items {
		if it.State == model.Unknown && (it.Name == "BIOS settings" || it.Name == "Firmware list") {
			g[it.Kind] = true
		}
	}
	return g
}
