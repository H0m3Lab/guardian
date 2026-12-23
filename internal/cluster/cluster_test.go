// cluster_test.go: tests the checks on a peer's report, the combined view, and pulling peers.
// Peers, clocks and the network are made up.

package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/drobs"
	"github.com/H0m3Lab/guardian/internal/model"
)

var t0 = time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

// --- Test data ---

// report is a valid report of server with these readings; the server part of a target id is the text before the "-".
func report(server string, gen time.Time, ts ...model.TargetStatus) Report {
	r := Report{Schema: ReportSchema, Server: server, Version: "t", GeneratedAt: gen, Targets: ts, Peers: []PeerLink{},
		Config: PublicConfig{Addresses: []string{}, Targets: []PublicTarget{}, Peers: []string{}, StaleFactor: 3,
			Intervals: config.Intervals{SensorsSec: 300}}}
	for _, t := range ts {
		srv := strings.SplitN(t.TargetID, "-", 2)[0]
		r.Config.Targets = append(r.Config.Targets, PublicTarget{ID: t.TargetID, Server: srv, Type: t.Kind})
	}
	return r
}

// ts is one reading of target id, collected by "by".
func ts(id, by string, st model.State, last time.Time) model.TargetStatus {
	return model.TargetStatus{TargetID: id, Kind: "host", PolledBy: by, State: st, LastSuccess: last, LastAttempt: last, Items: []model.Item{}}
}

// --- A peer's report is checked and cleaned ---

func TestDecodeReportRejectsAndCleans(t *testing.T) {
	ok := report("b", t0, ts("b-host", "b", model.OK, t0))
	ok.Targets[0].Error = "boom\x1b[31m<img src=x onerror=alert(1)> " + strings.Repeat("x", 2000)
	b, _ := json.Marshal(ok)
	r, err := DecodeReport(b, "b")
	if err != nil {
		t.Fatal(err)
	}
	e := r.Targets[0].Error
	if strings.ContainsAny(e, "\x1b ") || len([]rune(e)) > maxText+1 {
		t.Fatalf("not cleaned: %q", e[:40])
	}
	if !strings.Contains(e, "<img") {
		t.Fatal("text changed beyond control characters (escaping is the page's job)")
	}
	if _, err := DecodeReport(b, "c"); err == nil {
		t.Fatal("report from the wrong server accepted (moved IP)")
	}
	newer := strings.Replace(string(b), `"schema":1`, `"schema":2`, 1)
	if _, err := DecodeReport([]byte(newer), "b"); !errors.Is(err, ErrNewer) {
		t.Fatalf("newer schema: %v", err)
	}
	unknown := strings.Replace(string(b), `"schema":1`, `"schema":1,"surprise":true`, 1)
	if _, err := DecodeReport([]byte(unknown), "b"); err == nil {
		t.Fatal("unknown field accepted")
	}
	forged := report("b", t0, ts("x-host", "a", model.OK, t0)) // claims a reading collected by someone else
	fb, _ := json.Marshal(forged)
	if _, err := DecodeReport(fb, "b"); err == nil {
		t.Fatal("reading attributed to another collector accepted")
	}
	badName := report("b", t0, ts("b host\"><script>", "b", model.OK, t0))
	bb, _ := json.Marshal(badName)
	if _, err := DecodeReport(bb, "b"); err == nil {
		t.Fatal("invalid target name accepted")
	}
}

// --- The combined view ---

// selfOf is this instance's own data with these readings.
func selfOf(name string, targets ...model.TargetStatus) Self {
	pc := PublicConfig{Addresses: []string{}, Targets: []PublicTarget{}}
	for _, t := range targets {
		pc.Targets = append(pc.Targets, PublicTarget{ID: t.TargetID, Server: strings.SplitN(t.TargetID, "-", 2)[0]})
	}
	return Self{Name: name, Config: pc, Targets: targets, StaleLimit: 15 * time.Minute}
}

// find returns one server's card.
func find(v View, server string) ServerView {
	for _, s := range v.Servers {
		if s.Server == server {
			return s
		}
	}
	return ServerView{}
}

// Each reading keeps its collector and age, and one per target is marked best: this server's own when it is good.
func TestEveryReadingNamesItsCollectorAndAge(t *testing.T) {
	self := selfOf("a", ts("a-host", "a", model.OK, t0.Add(-time.Minute)), ts("c-bmc", "a", model.OK, t0.Add(-2*time.Minute)))
	rb := report("b", t0.Add(-30*time.Second), ts("b-host", "b", model.OK, t0.Add(-90*time.Second)), ts("c-bmc", "b", model.OK, t0.Add(-60*time.Second)))
	peers := []PeerState{{Name: "b", Status: "ok", LastOK: t0.Add(-30 * time.Second), FetchedAt: t0.Add(-30 * time.Second), Report: &rb}}
	v := Build(self, peers, t0)
	n := 0
	for _, s := range v.Servers {
		for _, r := range s.Readings {
			n++
			if r.Collector == "" || r.AgeS < 0 || r.PolledBy != r.Collector || r.Server != s.Server {
				t.Errorf("reading %s/%s: collector %q age %d", s.Server, r.TargetID, r.Collector, r.AgeS)
			}
		}
	}
	if n != 4 {
		t.Fatalf("readings: %d", n)
	}
	c := find(v, "c")
	best := 0
	for _, r := range c.Readings {
		if r.Best {
			best++
			if r.Collector != "a" { // b's is fresher, but a peer never covers up what this server measured itself
				t.Errorf("this server's own good reading should win: %s", r.Collector)
			}
		}
	}
	if best != 1 {
		t.Fatalf("best readings for one target: %d", best)
	}
}

func TestUnreachablePeerIsNeverCurrent(t *testing.T) {
	self := selfOf("a", ts("a-host", "a", model.OK, t0.Add(-time.Minute)))
	// b's report is only 2 minutes old, but b is unreachable now: its readings must not look current
	rb := report("b", t0.Add(-2*time.Minute), ts("b-host", "b", model.OK, t0.Add(-2*time.Minute)))
	peers := []PeerState{{Name: "b", Status: "unreachable", LastOK: t0.Add(-2 * time.Minute), FetchedAt: t0.Add(-2 * time.Minute), Report: &rb}}
	v := Build(self, peers, t0)
	b := find(v, "b")
	r := b.Readings[0]
	if r.Current || r.State != model.Stale || !strings.Contains(r.Note, "not current") {
		t.Fatalf("unreachable peer reading: current=%v state=%s note=%q", r.Current, r.State, r.Note)
	}
	if b.State == model.OK || !strings.Contains(b.Summary, "not reachable") {
		t.Fatalf("server card: %s %q", b.State, b.Summary)
	}
	// stale limit boundary on a reachable peer: limit-1s ok, limit ok, limit+1s stale
	for _, c := range []struct {
		age  time.Duration
		want model.State
	}{{15*time.Minute - time.Second, model.OK}, {15 * time.Minute, model.OK}, {15*time.Minute + time.Second, model.Stale}} {
		rb := report("b", t0, ts("b-host", "b", model.OK, t0.Add(-c.age)))
		v := Build(self, []PeerState{{Name: "b", Status: "ok", LastOK: t0, FetchedAt: t0, Report: &rb}}, t0)
		if got := find(v, "b").Readings[0].State; got != c.want {
			t.Errorf("age %v: %s want %s", c.age, got, c.want)
		}
	}
}

// The peer's clock may be ten minutes off either way; the age stays right.
func TestClockSkewDoesNotChangeAges(t *testing.T) {
	self := selfOf("a")
	for _, skew := range []time.Duration{-10 * time.Minute, 0, 10 * time.Minute} {
		// b's clock is off by skew; its reading is 1 minute old on its own clock
		rb := report("b", t0.Add(skew), ts("b-host", "b", model.OK, t0.Add(skew-time.Minute)))
		v := Build(self, []PeerState{{Name: "b", Status: "ok", LastOK: t0, FetchedAt: t0, Report: &rb}}, t0)
		r := find(v, "b").Readings[0]
		if r.AgeS != 60 || r.State != model.OK {
			t.Errorf("skew %v: age %d state %s", skew, r.AgeS, r.State)
		}
		if in := v.Instances[1]; in.SkewS != int64(skew.Seconds()) {
			t.Errorf("skew not shown: %d", in.SkewS)
		}
	}
}

func TestDaemonDownIsItsOwnState(t *testing.T) {
	self := selfOf("a")
	v := Build(self, []PeerState{{Name: "b", Status: "daemon-down", LastOK: t0.Add(-time.Hour)}}, t0)
	if s := find(v, "b"); !strings.Contains(s.Summary, "daemon") || s.State == model.OK {
		t.Fatalf("%s %q", s.State, s.Summary)
	}
}

// --- Pulling ---

// fakeSaver keeps saved states in memory.
type fakeSaver struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (f *fakeSaver) WriteJSON(n string, v any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, _ := json.Marshal(v)
	f.m[n] = b
	return nil
}
func (f *fakeSaver) ReadJSON(n string, v any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.m[n]
	if !ok {
		return errors.New("none")
	}
	return json.Unmarshal(b, v)
}

func TestSlowPeerDoesNotDelayOthersAndAddressFailover(t *testing.T) {
	var mu sync.Mutex
	calls := map[string][]string{}
	fetch := func(ctx context.Context, name string, addrs []string, budget time.Duration) ([]byte, string, []string, error) {
		mu.Lock()
		calls[name] = append(calls[name], strings.Join(addrs, ","))
		mu.Unlock()
		if name == "slow" {
			<-ctx.Done() // hangs on every address until the budget ends
			return nil, "", []string{"x: timed out"}, errors.New("timed out")
		}
		// the first address now belongs to another server (host key mismatch): the second one answers
		r := report("fast", time.Now())
		b, _ := json.Marshal(r)
		var tried []string
		for _, a := range addrs {
			if a == "192.0.2.15" {
				tried = append(tried, a+": wrong host")
				continue
			}
			return b, a, tried, nil
		}
		return nil, "", tried, errors.New("no address")
	}
	p := NewPuller(fetch, &fakeSaver{m: map[string][]byte{}})
	p.Every, p.Budget = 20*time.Millisecond, 200*time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	p.Run(ctx, []config.Peer{{Name: "slow", Addresses: []string{"192.0.2.1"}}, {Name: "fast", Addresses: []string{"192.0.2.15", "192.0.2.17"}}})
	mu.Lock()
	defer mu.Unlock()
	if len(calls["fast"]) < 3 {
		t.Fatalf("fast peer pulled %d times while the slow one hung", len(calls["fast"]))
	}
	if calls["fast"][1] != "192.0.2.17,192.0.2.15" {
		t.Fatalf("last good address not tried first: %v", calls["fast"])
	}
	for _, s := range p.States() {
		if s.Name == "fast" && (s.Status != "ok" || s.Address != "192.0.2.17") {
			t.Fatalf("fast: %+v", s)
		}
	}
}

// --- A hostile peer ---

func TestPeerCannotCoverUpOwnReading(t *testing.T) {
	self := selfOf("a", ts("a-host", "a", model.Critical, t0.Add(-5*time.Minute)))
	rb := report("b", t0, ts("a-host", "b", model.OK, t0)) // hostile: "all fine", age 0
	v := Build(self, []PeerState{{Name: "b", Status: "ok", LastOK: t0, FetchedAt: t0, Report: &rb}}, t0)
	if s := find(v, "a").State; s != model.Critical {
		t.Fatalf("a peer hid this server's critical state: %s", s)
	}
}

// A third server that claims to be primary and to own the standby's address does not get into the pair.
func TestPairNotHijacked(t *testing.T) {
	facts := func(role, peer string, allow ...string) *drobs.Facts {
		return &drobs.Facts{Role: role, PeerAddress: peer, AllowStandbyContainers: allow}
	}
	self := selfOf("p")
	self.Config.Addresses = []string{"192.0.2.1"}
	self.DR = facts("primary", "192.0.2.2")
	self.PairPeer = "s"
	self.PeerAddresses = map[string][]string{"s": {"192.0.2.2"}, "a": {"192.0.2.9"}}
	evil := report("a", t0) // sorts first, claims to be a primary and to own the standby's address
	evil.Config.Addresses = []string{"192.0.2.2"}
	evil.DR = facts("primary", "192.0.2.2")
	good := report("s", t0)
	good.DR = facts("standby", "192.0.2.1")
	peers := []PeerState{{Name: "a", Status: "ok", LastOK: t0, FetchedAt: t0, Report: &evil}, {Name: "s", Status: "ok", LastOK: t0, FetchedAt: t0, Report: &good}}
	m := map[string]drobs.Member{"p": {Server: "p", Facts: self.DR}, "a": {Server: "a", Facts: evil.DR}, "s": {Server: "s", Facts: good.DR}}
	if pr := pairOf(self, m); len(pr) != 2 || pr[0].Server != "p" || pr[1].Server != "s" {
		t.Fatalf("pair taken over: %+v", pr)
	}
	if v := Build(self, peers, t0); v.Pair == nil {
		t.Fatal("no pair in the view")
	}
}

// Bad links and container patterns are removed; the rest of the report stays usable.
func TestReportWithBadLinkOrPatternIsCleaned(t *testing.T) {
	for _, u := range []string{"javascript:alert(1)", "data:text/html,x", "https://user:pw@192.0.2.1"} {
		r := report("b", t0)
		r.Config.WebURL = u
		r.DR = &drobs.Facts{Role: "standby", AllowStandbyContainers: []string{"qa-*", "$(id)"}}
		b, _ := json.Marshal(r)
		got, err := DecodeReport(b, "b")
		if err != nil {
			t.Fatal(err)
		}
		if got.Config.WebURL != "" || len(got.DR.AllowStandbyContainers) != 1 {
			t.Errorf("%s: kept %q %v", u, got.Config.WebURL, got.DR.AllowStandbyContainers)
		}
	}
}
