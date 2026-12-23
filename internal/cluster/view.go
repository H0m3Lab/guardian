// view.go: the combined view of all servers: who measured what, how old it is, and the state of the DR pair.
// Build is called by the daemon (cmd/guardian) for the page and the status file. Works in memory only. Untrusted: the
// peers' reports (already checked by DecodeReport); a peer never outranks a good reading this server took itself.

package cluster

import (
	"sort"
	"time"

	"github.com/H0m3Lab/guardian/internal/drobs"
	"github.com/H0m3Lab/guardian/internal/model"
	"github.com/H0m3Lab/guardian/internal/poller"
)

// --- What the view is made of ---

// PeerState is what this instance knows about one paired peer.
type PeerState struct {
	Name        string    `json:"name"`
	Addresses   []string  `json:"addresses"`
	Status      string    `json:"status"` // ok | unreachable | daemon-down | newer | invalid | never
	LastAttempt time.Time `json:"last_attempt,omitempty"`
	LastOK      time.Time `json:"last_ok,omitempty"` // our clock
	Address     string    `json:"address,omitempty"` // last address that worked
	Error       string    `json:"error,omitempty"`
	Tried       []string  `json:"tried,omitempty"`
	FetchedAt   time.Time `json:"fetched_at,omitempty"` // our clock, when Report arrived
	Report      *Report   `json:"report,omitempty"`     // last good report (kept when the peer is unreachable)
}

// Reading is one target's status as collected by one instance, with its freshness on OUR clock.
type Reading struct {
	model.TargetStatus
	Server      string    `json:"server"`
	Collector   string    `json:"collector"`
	Current     bool      `json:"current"`        // the collector is reachable now (or is us)
	AsOf        time.Time `json:"as_of"`          // when the collector produced this (our clock)
	AgeS        int64     `json:"age_s"`          // seconds since its last good read (-1 = never)
	StaleLimitS int64     `json:"stale_limit_s"`  //
	Best        bool      `json:"best"`           // the reading the server card uses for this target
	Note        string    `json:"note,omitempty"` // e.g. "not current: srv-b not reachable since 14:02"
}

// Instance is one Guardian (this one or a peer) and the state of the link to it.
type Instance struct {
	Name        string    `json:"name"`
	Self        bool      `json:"self"`
	Status      string    `json:"status"`
	Version     string    `json:"version,omitempty"`
	LastOK      time.Time `json:"last_ok,omitempty"`
	LastAttempt time.Time `json:"last_attempt,omitempty"`
	Address     string    `json:"address,omitempty"`
	Error       string    `json:"error,omitempty"`
	Tried       []string  `json:"tried,omitempty"`
	SkewS       int64     `json:"clock_skew_s"`
	WebURL      string    `json:"web_url,omitempty"`
	// how this instance's own peers see their links (from its last report)
	Links []PeerLink `json:"links,omitempty"`
}

// ServerView is one server's card: its readings from every collector and the state they add up to.
type ServerView struct {
	Server    string        `json:"server"`
	State     model.State   `json:"state"`
	Summary   string        `json:"summary"`
	PowerW    *float64      `json:"power_w,omitempty"`
	PowerFrom string        `json:"power_from,omitempty"`
	Readings  []Reading     `json:"readings"`
	Instance  *Instance     `json:"instance,omitempty"`
	Config    *PublicConfig `json:"config,omitempty"` // this server's own settings section (when it runs Guardian)
}

// View is everything the page shows.
type View struct {
	ThisServer  string          `json:"this_server"`
	GeneratedAt time.Time       `json:"generated_at"`
	Servers     []ServerView    `json:"servers"`
	Instances   []Instance      `json:"instances"`
	Pair        *drobs.PairView `json:"pair,omitempty"`
	DR          map[string]bool `json:"dr_reporting"` // which instances sent DR facts
}

// PeerAddresses and PairPeer in Self are this server's own trusted settings (written at pairing / by the admin): the DR
// pair is found with them, never with addresses a peer claims for itself. Proven: cluster_test.go TestPairNotHijacked.

// Self is this instance's own live data.
type Self struct {
	Name                   string
	Version                string
	Config                 PublicConfig
	Targets                []model.TargetStatus // raw (no staleness applied)
	StaleLimit             time.Duration
	DR                     *drobs.Facts
	AllowStandbyContainers []string
	PairPeer               string              // DR partner of this server ("" on a server that only watches)
	PeerAddresses          map[string][]string // paired servers: addresses confirmed at pairing
}

// --- Building the view ---

// Build combines own data with every peer's last report.
// A peer's times are moved to this server's clock first. Proven: cluster_test.go TestClockSkewDoesNotChangeAges.
func Build(self Self, peers []PeerState, now time.Time) View {
	v := View{ThisServer: self.Name, GeneratedAt: now, DR: map[string]bool{}}
	byServer := map[string][]Reading{}
	instances := map[string]*Instance{}
	configs := map[string]*PublicConfig{}

	// --- This server's own data ---
	me := &Instance{Name: self.Name, Self: true, Status: "ok", Version: self.Version, LastOK: now, WebURL: self.Config.WebURL}
	instances[self.Name] = me
	sc := self.Config
	configs[self.Name] = &sc
	for _, t := range self.Targets {
		r := reading(t, self.Name, true, now, 0, self.StaleLimit, now)
		r.Server = serverOf(self.Config, t.TargetID, self.Name)
		byServer[r.Server] = append(byServer[r.Server], r)
	}
	members := map[string]drobs.Member{}
	if self.DR != nil {
		members[self.Name] = drobs.Member{Server: self.Name, Facts: self.DR, Reachable: true, GeneratedAt: now, FetchedAt: now}
		v.DR[self.Name] = true
	}
	// --- Peers: their last reports, marked not current when the link is down ---
	for _, p := range peers {
		in := &Instance{Name: p.Name, Status: p.Status, LastOK: p.LastOK, LastAttempt: p.LastAttempt, Address: p.Address,
			Error: p.Error, Tried: p.Tried}
		instances[p.Name] = in
		if p.Report == nil {
			continue
		}
		rep := p.Report
		in.Version, in.WebURL, in.Links = rep.Version, rep.Config.WebURL, rep.Peers
		in.SkewS = int64(rep.GeneratedAt.Sub(p.FetchedAt).Seconds())
		pc := rep.Config
		configs[p.Name] = &pc
		current := p.Status == "ok"
		offset := p.FetchedAt.Sub(rep.GeneratedAt) // peer clock -> our clock
		limit := time.Duration(rep.Config.StaleFactor*rep.Config.Intervals.SensorsSec) * time.Second
		for _, t := range rep.Targets {
			r := reading(t, p.Name, current, now, offset, limit, p.FetchedAt)
			if !current {
				r.Note = "not current: Guardian on " + p.Name + " not reachable since " + p.LastOK.Local().Format("Jan 2 15:04")
				if p.LastOK.IsZero() {
					r.Note = "not current: Guardian on " + p.Name + " not reachable"
				}
			}
			r.Server = serverOf(rep.Config, t.TargetID, p.Name)
			byServer[r.Server] = append(byServer[r.Server], r)
		}
		if rep.DR != nil {
			members[p.Name] = drobs.Member{Server: p.Name, Facts: rep.DR, Reachable: current, GeneratedAt: rep.GeneratedAt, FetchedAt: p.FetchedAt}
			v.DR[p.Name] = true
		}
	}

	// --- One card per server ---
	names := map[string]bool{}
	for s := range byServer {
		names[s] = true
	}
	for s := range instances {
		names[s] = true
	}
	var order []string
	for s := range names {
		order = append(order, s)
	}
	sort.Strings(order)
	for _, s := range order {
		sv := ServerView{Server: s, Readings: byServer[s], Instance: instances[s], Config: configs[s]}
		if sv.Readings == nil {
			sv.Readings = []Reading{}
		}
		sort.Slice(sv.Readings, func(i, j int) bool {
			if sv.Readings[i].TargetID != sv.Readings[j].TargetID {
				return sv.Readings[i].TargetID < sv.Readings[j].TargetID
			}
			return sv.Readings[i].Collector < sv.Readings[j].Collector
		})
		pickBest(sv.Readings, self.Name)
		var best []model.TargetStatus
		for _, r := range sv.Readings {
			if r.Best {
				best = append(best, r.TargetStatus)
			}
		}
		sum := poller.Summarise(s, best, now)
		sv.State, sv.Summary, sv.PowerW = sum.State, sum.Summary, sum.PowerW
		if sv.PowerW != nil {
			for _, r := range sv.Readings {
				if r.Best && poller.PowerDraw(r.Items) != nil && r.State != model.Stale && r.State != model.Unreachable {
					sv.PowerFrom = r.Collector
					break
				}
			}
		}
		// A server whose Guardian does not answer is never plain healthy. Proven: cluster_test.go
		// TestUnreachablePeerIsNeverCurrent, TestDaemonDownIsItsOwnState.
		if in := instances[s]; in != nil && !in.Self && in.Status != "ok" {
			sv.State = model.Worst(sv.State, model.Warning)
			msg := "Guardian on " + s + " not reachable"
			if in.Status == "daemon-down" {
				msg = "Guardian daemon on " + s + " is not running"
			} else if in.Status == "newer" {
				msg = "Guardian on " + s + " is newer; update this server"
			}
			if sum.Summary == "Healthy" || sum.Summary == "No hardware targets" {
				sv.Summary = msg
			} else {
				sv.Summary = msg + "; " + sv.Summary
			}
		}
		v.Servers = append(v.Servers, sv)
	}
	for _, s := range order {
		if in := instances[s]; in != nil {
			v.Instances = append(v.Instances, *in)
		}
	}
	// --- The DR pair ---
	if pr := pairOf(self, members); pr != nil {
		// the pair's own settings decide (never the viewing server's), so every server shows the same verdict
		for i := range pr { // a member without DR facts: reachable or not is the instance's own link state
			if pr[i].Facts == nil {
				in := instances[pr[i].Server]
				pr[i].Reachable = in != nil && (in.Self || in.Status == "ok")
			}
		}
		// the primary's list decides; the standby must not be able to excuse its own containers (its list is used only
		// while the primary reports nothing)
		var allow []string
		if pr[0].Facts != nil {
			allow = pr[0].Facts.AllowStandbyContainers
		} else if pr[1].Facts != nil {
			allow = pr[1].Facts.AllowStandbyContainers
		}
		pv := drobs.ComparePair(pr[0], pr[1], allow, now)
		v.Pair = &pv
	}
	return v
}

// serverOf returns the server a target belongs to, from its collector's own settings.
func serverOf(c PublicConfig, targetID, fallback string) string {
	for _, t := range c.Targets {
		if t.ID == targetID {
			return t.Server
		}
	}
	return fallback
}

// reading converts a collector's raw status to our clock and applies staleness + "not current".
// Proven: cluster_test.go TestUnreachablePeerIsNeverCurrent, TestClockSkewDoesNotChangeAges.
func reading(t model.TargetStatus, collector string, current bool, now time.Time, offset, limit time.Duration, asOf time.Time) Reading {
	if !t.LastSuccess.IsZero() {
		t.LastSuccess = t.LastSuccess.Add(offset)
	}
	if !t.LastAttempt.IsZero() {
		t.LastAttempt = t.LastAttempt.Add(offset)
	}
	t.State = poller.ApplyStaleness(t, now, limit)
	if !current && t.State != model.Unreachable && t.State != model.Critical {
		t.State = model.Worst(t.State, model.Stale) // a reading we cannot refresh is never shown as current
	}
	r := Reading{TargetStatus: t, Collector: collector, Current: current, AsOf: asOf, AgeS: -1, StaleLimitS: int64(limit.Seconds())}
	if !t.LastSuccess.IsZero() {
		r.AgeS = int64(now.Sub(t.LastSuccess).Seconds())
	}
	return r
}

// pickBest marks, per target id, the reading the server card uses: this server's own current reading first (a peer
// cannot cover it up), then current and good, then freshest.
// Proven: cluster_test.go TestPeerCannotCoverUpOwnReading, TestEveryReadingNamesItsCollectorAndAge.
func pickBest(rs []Reading, self string) {
	score := func(r Reading) int {
		switch {
		case r.Collector == self && r.State != model.Stale && r.State != model.Unreachable && r.State != model.Unknown:
			return 4
		case r.Current && r.State != model.Stale && r.State != model.Unreachable && r.State != model.Unknown:
			return 3
		case r.State == model.Stale && r.AgeS >= 0:
			return 2
		case r.State == model.Unreachable:
			return 1
		}
		return 0
	}
	best := map[string]int{}
	for i, r := range rs {
		j, ok := best[r.TargetID]
		if !ok {
			best[r.TargetID] = i
			continue
		}
		b := rs[j]
		if score(r) > score(b) || score(r) == score(b) && r.AgeS >= 0 && (b.AgeS < 0 || r.AgeS < b.AgeS) {
			best[r.TargetID] = i
		}
	}
	for _, i := range best {
		rs[i].Best = true
	}
}

// pairOf finds the DR pair as [primary, standby]: a member that says it is primary and the owner of its peer address
// or, when nobody says so, a standby and the owner of its peer address. nil when there is no pair.
// Owners are looked up in this server's own settings. A server with a DR partner looks at itself and that partner
// only, so other peers cannot take the pair over. Proven: cluster_test.go TestPairNotHijacked. A server that only
// watches has to believe the roles its peers report.
func pairOf(self Self, m map[string]drobs.Member) []drobs.Member {
	owner := func(addr string) string {
		for _, a := range self.Config.Addresses {
			if a == addr {
				return self.Name
			}
		}
		for name, as := range self.PeerAddresses {
			for _, a := range as {
				if a == addr {
					return name
				}
			}
		}
		return ""
	}
	if self.PairPeer != "" { // a pair member knows its partner: other servers' claims do not count
		mine := map[string]drobs.Member{}
		for _, n := range []string{self.Name, self.PairPeer} {
			if x, ok := m[n]; ok {
				mine[n] = x
			}
		}
		m = mine
	}
	var names []string
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		a := m[n]
		if a.Facts == nil || a.Facts.Role != "primary" {
			continue
		}
		if b, ok := m[owner(a.Facts.PeerAddress)]; ok && b.Server != a.Server {
			return []drobs.Member{a, b}
		}
		if other := owner(a.Facts.PeerAddress); other != "" {
			return []drobs.Member{a, {Server: other}}
		}
	}
	for _, n := range names { // no primary reported (it may be down): build from the standby's side
		b := m[n]
		if b.Facts == nil || b.Facts.Role != "standby" {
			continue
		}
		if a, ok := m[owner(b.Facts.PeerAddress)]; ok && a.Server != b.Server {
			return []drobs.Member{a, b}
		}
		if other := owner(b.Facts.PeerAddress); other != "" {
			return []drobs.Member{{Server: other}, b}
		}
	}
	return nil
}
