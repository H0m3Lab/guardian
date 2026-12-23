// Package poller runs one loop per hardware target this instance polls, keeps the latest status in memory,
// and derives stale/unreachable states. It never retries aggressively (BMCs are slow and lock out on errors).
//
// Started by the daemon (a new Poller after every settings change) and by `guardian poll-once`. Reads the BMCs, this
// host's own disks and pools, and the .cred files; writes nothing to disk itself (the daemon saves Snapshot).
package poller

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/host"
	"github.com/H0m3Lab/guardian/internal/ipmi"
	"github.com/H0m3Lab/guardian/internal/model"
	"github.com/H0m3Lab/guardian/internal/redfish"
)

// --- Types and start-up ---------------------------------------------------------------------------------------

// BIOS attributes compared between servers (drift). Missing ones are skipped.
var BiosKeys = []string{"SysProfile", "BootMode", "BootSeqRetry", "ProcCStates", "ProcC1E", "LogicalProc", "ProcVirtualization", "SriovGlobalEnable", "MemOpMode", "AcPwrRcvry", "InternalSdCard", "Usb3Setting"}

// PowerSink receives one power reading per successful poll; the daemon adds it to the power history.
type PowerSink func(server string, s model.PowerSample)

// Poller holds the latest state of every target. mu guards the four maps; cfg never changes after New.
type Poller struct {
	cfg     *config.Config
	credDir string
	onPower PowerSink
	now     func() time.Time

	mu      sync.RWMutex
	targets map[string]*model.TargetStatus // by target id
	server  map[string]string              // target id -> server name
	slow    map[string][]model.Item        // storage items from the slower pass
	inv     map[string][]model.Item        // firmware/bios from the daily pass
}

// New prepares a poller; nothing is read until Run or PollOnce. onPower may be nil.
func New(cfg *config.Config, credDir string, onPower PowerSink) *Poller {
	return &Poller{cfg: cfg, credDir: credDir, onPower: onPower, now: time.Now,
		targets: map[string]*model.TargetStatus{}, server: map[string]string{},
		slow: map[string][]model.Item{}, inv: map[string][]model.Item{}}
}

// Restore seeds the in-memory state from the last saved snapshot (so a restart shows "stale", not "unknown").
// Proven: passes_test.go TestRestoreKeepsSlowPassItemsAndEarlyPublishRecordsPowerOnce
func (p *Poller) Restore(ts []model.TargetStatus) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range ts {
		t := ts[i]
		p.targets[t.TargetID] = &t
		if t.Kind != "redfish" {
			continue
		}
		// keep the slower passes' last results visible (with their own observed times) until they are re-read
		for _, it := range t.Items {
			switch it.Kind {
			case "storage", "disk":
				p.slow[t.TargetID] = append(p.slow[t.TargetID], it)
			case "firmware", "bios":
				p.inv[t.TargetID] = append(p.inv[t.TargetID], it)
			}
		}
	}
}

// Run starts one loop per target and returns when ctx has ended and every loop has stopped. One loop per target means
// a slow BMC never delays the others.
func (p *Poller) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, t := range p.cfg.Targets {
		t := t
		p.mu.Lock()
		p.server[t.ID] = t.Server
		if _, ok := p.targets[t.ID]; !ok {
			p.targets[t.ID] = &model.TargetStatus{TargetID: t.ID, Kind: t.Type, PolledBy: p.cfg.ThisServer, State: model.Unknown}
		}
		p.mu.Unlock()
		wg.Add(1)
		go func() { defer wg.Done(); p.loop(ctx, t.Server, t) }()
	}
	wg.Wait()
}

// --- One target's loop ----------------------------------------------------------------------------------------

// passTimes remembers when each slower pass last SUCCEEDED (zero = never).
type passTimes struct{ events, storage, inventory time.Time }

// passResult reports which slower passes succeeded in one poll.
type passResult struct{ events, storage, inventory bool }

// loop polls one target until ctx ends. Sensors are read every time; the slower passes only when they are due.
func (p *Poller) loop(ctx context.Context, server string, t config.Target) {
	sensorsEvery := p.cfg.Interval("sensors")
	eventsEvery := p.cfg.Interval("events")
	invEvery := p.cfg.Interval("inventory")
	var ok passTimes
	// kept between polls: discovered Redfish paths, last event record read (IPMI), event list, sensor names
	var paths *redfish.Paths
	var selFrom uint16
	var events []model.Event
	var eventsTotal int
	var names map[uint8]string
	started := p.now()
	p.mu.RLock()
	if prev := p.targets[t.ID]; prev != nil { // restored snapshot: keep its event log until the next read
		events, eventsTotal = prev.Events, prev.EventsTotal
	}
	p.mu.RUnlock()

	for {
		start := p.now()
		doEvents := eventsDue(t.Type, ok, start, eventsEvery)
		doInv := start.Sub(ok.inventory) >= invEvery
		st := model.TargetStatus{TargetID: t.ID, Kind: t.Type, PolledBy: p.cfg.ThisServer, LastAttempt: start}
		var items []model.Item
		var res passResult
		var err error

		switch t.Type {
		case "redfish":
			// publish the sensor pass at once; storage/events/inventory can take minutes on an iDRAC8
			early := func(sensorItems []model.Item) {
				e := st
				e.Notes = passNotes(t.Type, ok, start, started, eventsEvery, invEvery)
				p.store(server, t, e, sensorItems, events, eventsTotal, nil)
			}
			items, res, err = p.pollRedfish(ctx, t, &paths, &st, doEvents, doInv, &events, &eventsTotal, early)
		case "ipmi-local", "ipmi-lan":
			items, res, err = p.pollIPMI(ctx, server, t, &st, doEvents, &selFrom, &events, &eventsTotal, &names)
		case "host":
			hctx, cancel := context.WithTimeout(ctx, 60*time.Second)
			items, err = host.Collect(hctx, t.ID, start)
			cancel()
		}
		if ctx.Err() != nil {
			return // shutting down: an interrupted poll is not a hardware failure, record nothing
		}
		// only a pass that worked moves its time forward
		if res.events {
			ok.events = start
		}
		if res.storage {
			ok.storage = start
		}
		if res.inventory {
			ok.inventory = inventoryTime(start, invEvery, items)
		}
		// a failed poll keeps the notes of the last good one (see store)
		if err == nil {
			st.Notes = passNotes(t.Type, ok, start, started, eventsEvery, invEvery)
		}
		p.store(server, t, st, items, events, eventsTotal, err)

		// the next poll is due one interval after this one started, or at once when this one took longer
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(start.Add(sensorsEvery))):
		}
	}
}

// eventsDue: storage and event log are read together, as soon as either is due. A failed pass keeps its old time, so it is
// tried again at the next poll. IPMI targets have no storage pass, so only their event log counts.
// Proven: passes_test.go TestIPMIEventLogFollowsItsInterval
func eventsDue(kind string, ok passTimes, now time.Time, every time.Duration) bool {
	return now.Sub(ok.events) >= every || kind == "redfish" && now.Sub(ok.storage) >= every
}

// inventoryRetry is when an inventory with a gap is read again: not at the next poll (a slow BMC needs minutes for it),
// and not only after a day.
const inventoryRetry = time.Hour

// inventoryTime is the time to remember for an inventory that was read at now: earlier when a part is missing, so that the
// next one comes after inventoryRetry. Proven: passes_test.go TestInventoryWithAGapIsReadAgainSoon
func inventoryTime(now time.Time, every time.Duration, items []model.Item) time.Time {
	if len(redfish.Gap(items)) > 0 && every > inventoryRetry {
		return now.Add(inventoryRetry - every)
	}
	return now
}

// fillGaps adds the previous items of a kind that could not be read completely now; they keep their own observed time.
// Proven: passes_test.go TestInventoryWithAGapIsReadAgainSoon
func fillGaps(now, before []model.Item) []model.Item {
	gap, have := redfish.Gap(now), map[string]bool{}
	for _, it := range now {
		have[it.Kind+"/"+it.Name] = true
	}
	for _, it := range before {
		if gap[it.Kind] && it.State != model.Unknown && !have[it.Kind+"/"+it.Name] {
			now = append(now, it)
		}
	}
	return now
}

// passNotes: a slower pass that has not succeeded for 3 of its intervals is a visible gap, never silent.
// A pass never read since the daemon started counts from the start (its first read may still be running).
// Proven: passes_test.go TestSlowPassGapsAreVisible
func passNotes(kind string, ok passTimes, now, started time.Time, eventsEvery, invEvery time.Duration) []string {
	var n []string
	check := func(what string, last time.Time, every time.Duration) {
		ref := last
		if ref.IsZero() {
			ref = started
		}
		if now.Sub(ref) > 3*every {
			if last.IsZero() {
				n = append(n, what+" not read yet")
			} else {
				n = append(n, what+" not read since "+last.Format("2006-01-02 15:04"))
			}
		}
	}
	switch kind {
	case "redfish":
		check("Storage", ok.storage, eventsEvery)
		check("Event log", ok.events, eventsEvery)
		check("Firmware/BIOS inventory", ok.inventory, invEvery)
	case "ipmi-local", "ipmi-lan":
		check("Event log", ok.events, eventsEvery)
	}
	return n
}

// --- One-off poll and access for the daemon -------------------------------------------------------------------

// PollOnce runs every pass (sensors, events, storage, inventory) for one target once and returns the result.
// Used by `guardian poll-once` to compare readings against vendor tools.
func (p *Poller) PollOnce(ctx context.Context, targetID string) (model.TargetStatus, error) {
	for _, t := range p.cfg.Targets {
		if t.ID != targetID {
			continue
		}
		p.server[t.ID] = t.Server
		st := model.TargetStatus{TargetID: t.ID, Kind: t.Type, PolledBy: p.cfg.ThisServer, LastAttempt: p.now()}
		var items []model.Item
		var err error
		var events []model.Event
		var total int
		switch t.Type {
		case "redfish":
			var paths *redfish.Paths
			items, _, err = p.pollRedfish(ctx, t, &paths, &st, true, true, &events, &total, nil)
		case "ipmi-local", "ipmi-lan":
			var from uint16
			var names map[uint8]string
			items, _, err = p.pollIPMI(ctx, t.Server, t, &st, true, &from, &events, &total, &names)
		case "host":
			items, err = host.Collect(ctx, t.ID, st.LastAttempt)
		}
		p.store(t.Server, t, st, items, events, total, err)
		return *p.targets[t.ID], err
	}
	return model.TargetStatus{}, fmt.Errorf("no target %q in config", targetID)
}

// Snapshot returns every stored target state as recorded (no staleness applied), for saving and for handing over
// to a new poller after a settings change.
func (p *Poller) Snapshot() []model.TargetStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]model.TargetStatus, 0, len(p.targets))
	for id, t := range p.targets {
		if p.server[id] == "" {
			continue // no longer configured
		}
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TargetID < out[j].TargetID })
	return out
}

// Server returns the server name a target id belongs to ("" if not configured here).
func (p *Poller) Server(targetID string) string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.server[targetID]
}

// --- Redfish poll ---------------------------------------------------------------------------------------------

// Per-pass time limits: iDRAC8 answers in 3-6 s per request, so the passes get room of their own and a slow
// storage or inventory read can never eat the sensor pass (or silently count as done).
const (
	sensorsBudget   = 120 * time.Second
	slowPassBudget  = 240 * time.Second
	inventoryBudget = 600 * time.Second
)

// pollRedfish runs the sensor pass and, when asked, the slower passes. Only a failed sensor pass is an error; a failed
// slower pass is logged, keeps its previous items and is reported through passResult. early (may be nil) gets the
// sensor items, plus the previous slower items, before the slower passes start.
func (p *Poller) pollRedfish(ctx context.Context, t config.Target, paths **redfish.Paths, st *model.TargetStatus,
	doEvents, doInv bool, events *[]model.Event, total *int, early func([]model.Item)) ([]model.Item, passResult, error) {
	var res passResult
	// the password is read again at every poll and is not kept in the Poller
	cr, err := config.LoadCredential(p.credDir, t.Credential)
	if err != nil {
		return nil, res, err
	}
	c, err := redfish.New(t.URL, cr.User, cr.Password(), config.NormalizeFingerprint(t.TLSSHA256))
	if err != nil {
		return nil, res, err
	}
	sctx, cancel := context.WithTimeout(ctx, sensorsBudget)
	defer cancel()
	// the paths are looked up once and then reused: every request to an old BMC costs seconds
	if *paths == nil {
		pp, err := redfish.Discover(sctx, c)
		if err != nil {
			return nil, res, err
		}
		*paths = &pp
	}
	now := p.now()
	info, items, err := redfish.CollectSensors(sctx, c, **paths, t.ID, now)
	if err != nil {
		return nil, res, err
	}
	st.Model, st.PowerOn = info.Model, info.PowerOn
	if early != nil && (doEvents || doInv) {
		p.mu.RLock()
		pre := append(append(append([]model.Item{}, items...), p.slow[t.ID]...), p.inv[t.ID]...)
		p.mu.RUnlock()
		early(pre)
	}
	// storage and event log, each with its own time limit
	if doEvents {
		ectx, ecancel := context.WithTimeout(ctx, slowPassBudget)
		if s, err := redfish.CollectStorage(ectx, c, **paths, t.ID, now); err == nil {
			p.mu.Lock()
			p.slow[t.ID] = s
			p.mu.Unlock()
			res.storage = true
		} else {
			log.Printf("target %s: storage read failed: %v", t.ID, err)
		}
		ecancel()
		ectx, ecancel = context.WithTimeout(ctx, slowPassBudget)
		if ev, n, err := redfish.CollectEvents(ectx, c, **paths, t.ID, 50); err == nil {
			*events, *total = ev, n
			res.events = true
		} else {
			log.Printf("target %s: event log read failed: %v", t.ID, err)
		}
		ecancel()
	}
	// firmware and BIOS
	if doInv {
		ictx, icancel := context.WithTimeout(ctx, inventoryBudget)
		if inv, err := redfish.CollectInventory(ictx, c, **paths, t.ID, now, BiosKeys); err == nil {
			p.mu.Lock()
			p.inv[t.ID] = fillGaps(inv, p.inv[t.ID])
			p.mu.Unlock()
			res.inventory = true
		} else {
			log.Printf("target %s: inventory read failed: %v", t.ID, err)
		}
		icancel()
	}
	p.mu.RLock()
	items = append(items, p.slow[t.ID]...)
	items = append(items, p.inv[t.ID]...)
	p.mu.RUnlock()
	return items, res, nil
}

// pollIPMI reads one IPMI target over the local device or the network. Only a failed connection or sensor read is an
// error; power state, power draw and event log are extras that may be missing.
func (p *Poller) pollIPMI(ctx context.Context, server string, t config.Target, st *model.TargetStatus, doEvents bool,
	selFrom *uint16, events *[]model.Event, total *int, names *map[uint8]string) ([]model.Item, passResult, error) {
	var res passResult
	sctx, cancel := context.WithTimeout(ctx, sensorsBudget)
	defer cancel()
	var k *ipmi.Conn
	var err error
	if t.Type == "ipmi-local" {
		k, err = ipmi.OpenLocal(sctx, t.ID)
	} else {
		cr, cerr := config.LoadCredential(p.credDir, t.Credential)
		if cerr != nil {
			return nil, res, cerr
		}
		k, err = ipmi.OpenLAN(sctx, t.Host, t.Port, t.Cipher, cr.User, cr.Password(), t.ID)
	}
	if err != nil {
		return nil, res, err
	}
	defer k.Close(context.Background())
	now := p.now()
	items, nm, err := k.Sensors(sctx, now)
	if err != nil {
		return nil, res, err
	}
	*names = nm
	// chassis power state, and an item when the chassis reports a power fault
	if on, extra, err := k.PowerOn(sctx); err == nil {
		st.PowerOn = on
		for i := range extra {
			extra[i].Observed = now
		}
		items = append(items, extra...)
	}
	if w, ok := k.Power(sctx); ok {
		items = append(items, model.Item{Kind: "power", Name: "Power draw", State: model.OK, Value: &w, Unit: "W", Observed: now, Source: t.ID})
	}
	if doEvents {
		ectx, ecancel := context.WithTimeout(ctx, slowPassBudget)
		// only records from the last one seen are read; mergeEvents joins them with the list kept so far
		ev, last, n, err := k.Events(ectx, *selFrom, *names)
		ecancel()
		if err == nil {
			*total = n
			if n < len(*events) || (n > 0 && last < *selFrom) { // log was cleared: start over
				*events = nil
			}
			*events = mergeEvents(ev, *events, 50)
			*selFrom = last
			res.events = true
		} else {
			log.Printf("target %s: SEL read failed: %v", t.ID, err)
			// the saved record may no longer exist (log cleared or wrapped): read from the start next time
			*selFrom, *events = 0, nil
		}
	}
	return items, res, nil
}

// mergeEvents joins two event lists without doubles (by record id), newest first, at most max entries.
func mergeEvents(newer, older []model.Event, max int) []model.Event {
	seen := map[string]bool{}
	var out []model.Event
	for _, e := range append(append([]model.Event{}, newer...), older...) {
		if seen[e.ID] {
			continue
		}
		seen[e.ID] = true
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// --- Storing a result -----------------------------------------------------------------------------------------

// store records one poll. On failure the previous items are kept (shown as unreachable/stale, never ok).
func (p *Poller) store(server string, t config.Target, st model.TargetStatus, items []model.Item, events []model.Event, total int, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	prev := p.targets[t.ID]
	if err != nil {
		st.Error = err.Error()
		st.State = model.Unreachable
		if prev != nil {
			st.LastSuccess, st.Items, st.Model, st.Events, st.EventsTotal = prev.LastSuccess, prev.Items, prev.Model, prev.Events, prev.EventsTotal
			st.PowerOn = prev.PowerOn
			st.Notes = prev.Notes
		}
		log.Printf("target %s: poll failed: %v", t.ID, err)
	} else {
		st.LastSuccess = st.LastAttempt
		st.Items, st.Events, st.EventsTotal = items, events, total
		st.State = RollUp(items)
		if len(st.Notes) > 0 {
			st.State = model.Worst(st.State, model.Warning) // a data gap is never shown as healthy
		}
		published := prev != nil && prev.LastSuccess.Equal(st.LastAttempt) // early publish of this same poll
		if w := PowerDraw(items); w != nil && p.onPower != nil && !published {
			p.onPower(server, model.PowerSample{T: st.LastAttempt, Watts: *w})
		}
	}
	p.targets[t.ID] = &st
}

// --- Rules for states and summaries ---------------------------------------------------------------------------

// RollUp is the worst item state. Items the vendor reports without any health value (Unknown) are shown
// as "not reported" but do not drag the target down: only ok/warning/critical count.
// Proven: poller_test.go TestRollUpIgnoresNotReportedAndPowerPrefersTotal
func RollUp(items []model.Item) model.State {
	s := model.OK
	for _, it := range items {
		if it.State == model.Unknown {
			continue
		}
		s = model.Worst(s, it.State)
	}
	return s
}

// PowerDraw returns the whole-system power reading: the item named "Power draw" (Redfish PowerControl /
// IPMI DCMI), never a single PSU input sensor; falls back to nil.
// Proven: poller_test.go TestRollUpIgnoresNotReportedAndPowerPrefersTotal
func PowerDraw(items []model.Item) *float64 {
	for _, it := range items {
		if it.Kind == "power" && it.Name == "Power draw" && it.Value != nil {
			w := *it.Value
			return &w
		}
	}
	return nil
}

// Targets returns a copy of the current target states with staleness applied at read time.
// The result is grouped by server name. Targets that are no longer in the settings are left out.
func (p *Poller) Targets() map[string][]model.TargetStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := p.now()
	limit := time.Duration(p.cfg.StaleFactor) * p.cfg.Interval("sensors")
	out := map[string][]model.TargetStatus{}
	for id, t := range p.targets {
		srv := p.server[id]
		if srv == "" {
			continue
		}
		c := *t
		c.State = ApplyStaleness(c, now, limit)
		out[srv] = append(out[srv], c)
	}
	return out
}

// ApplyStaleness: a target whose last good read is too old is STALE even if its last data looked fine.
// Proven: poller_test.go TestStaleAndUnreachableNeverOK
func ApplyStaleness(t model.TargetStatus, now time.Time, limit time.Duration) model.State {
	if t.LastSuccess.IsZero() {
		if t.State == model.Unreachable {
			return model.Unreachable
		}
		return model.Unknown
	}
	if t.State == model.Unreachable {
		return model.Unreachable
	}
	if now.Sub(t.LastSuccess) > limit {
		return model.Stale
	}
	return t.State
}

// Summarise builds the per-server status from its targets.
// The summary line names the most important problem (critical ones first) and counts the rest. Power from a target that
// is stale or unreachable is not used. Proven for stale: poller_test.go TestSummaryPutsCriticalFirstAndHidesStalePower
func Summarise(server string, ts []model.TargetStatus, now time.Time) model.ServerStatus {
	s := model.ServerStatus{Server: server, State: model.OK, UpdatedAt: now, Targets: ts}
	if len(ts) == 0 {
		s.State, s.Summary = model.Unknown, "No hardware targets"
		return s
	}
	var problems []string
	for _, t := range ts {
		s.State = model.Worst(s.State, t.State)
		switch t.State {
		case model.Unreachable:
			problems = append(problems, fmt.Sprintf("%s unreachable (last good %s)", t.TargetID, ago(t.LastSuccess, now)))
		case model.Stale:
			problems = append(problems, fmt.Sprintf("%s data is stale (last good %s)", t.TargetID, ago(t.LastSuccess, now)))
		case model.Unknown:
			problems = append(problems, t.TargetID+" not read yet")
		}
		for _, n := range t.Notes {
			problems = append(problems, t.TargetID+": "+n)
		}
		for _, it := range t.Items {
			if it.State == model.Critical || it.State == model.Warning {
				d := it.Text
				if it.Value != nil {
					d = fmt.Sprintf("%g %s", *it.Value, it.Unit)
				}
				problems = append(problems, fmt.Sprintf("%s %s: %s", strings.ToUpper(string(it.State)), it.Name, d))
			}
		}
		if s.PowerW == nil && t.State != model.Unreachable && t.State != model.Stale {
			s.PowerW = PowerDraw(t.Items)
		}
	}
	sort.SliceStable(problems, func(i, j int) bool {
		return strings.HasPrefix(problems[i], "CRITICAL") && !strings.HasPrefix(problems[j], "CRITICAL")
	})
	if len(problems) == 0 {
		s.Summary = "Healthy"
	} else {
		s.Summary = problems[0]
		if len(problems) > 1 {
			s.Summary += fmt.Sprintf(" (+%d more)", len(problems)-1)
		}
	}
	return s
}

// ago writes the age of a time in words, for the summary line.
func ago(t, now time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := now.Sub(t).Round(time.Minute)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%.0f h ago", d.Hours())
	}
	return fmt.Sprintf("%.0f days ago", d.Hours()/24)
}
