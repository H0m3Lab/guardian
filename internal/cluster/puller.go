// puller.go: reads every paired peer's report once a minute and remembers the last good one.
// Run by the daemon (cmd/guardian). Fetches over ssh through the peer package and saves peer states through Saver.
// Untrusted: every reply, which goes through DecodeReport first.

package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/H0m3Lab/guardian/internal/config"
)

// --- What the puller works with ---

// FetchFunc gets one peer's raw report (the peer package's ssh client in production, a fake in tests).
type FetchFunc func(ctx context.Context, peer string, addrs []string, budget time.Duration) (body []byte, addr string, tried []string, err error)

// Saver persists peer states (telemetry: data dir or RAM, never the flash).
type Saver interface {
	WriteJSON(name string, v any) error
	ReadJSON(name string, v any) error
}

// Puller reads every paired peer once a minute, one goroutine per peer (a slow peer never delays another,
// and a pull never overlaps the previous one for the same peer).
type Puller struct {
	Every  time.Duration
	Budget time.Duration
	Fetch  FetchFunc
	Save   Saver
	Now    func() time.Time

	mu    sync.RWMutex
	state map[string]*PeerState
	pulls map[string]int
}

// NewPuller sets the normal times: a pull every minute, at most 25 seconds each.
func NewPuller(fetch FetchFunc, save Saver) *Puller {
	return &Puller{Every: time.Minute, Budget: 25 * time.Second, Fetch: fetch, Save: save, Now: time.Now, state: map[string]*PeerState{}, pulls: map[string]int{}}
}

// --- State kept across a restart or a settings change ---

// Restore loads saved peer states so a restart still shows each peer's last report (marked not current).
func (p *Puller) Restore(peers []config.Peer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pe := range peers {
		var st PeerState
		if p.Save != nil && p.Save.ReadJSON("peers/"+pe.Name+".json", &st) == nil && st.Name == pe.Name {
			st.Status = "unreachable"
			if st.Error == "" {
				st.Error = "not read since Guardian started"
			}
		} else {
			st = PeerState{Name: pe.Name, Status: "never"}
		}
		st.Addresses = pe.Addresses
		p.state[pe.Name] = &st
	}
}

// Seed carries over a peer's known state (after a settings change); ignored for peers no longer configured.
func (p *Puller) Seed(s PeerState) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cur, ok := p.state[s.Name]; ok {
		s.Addresses = cur.Addresses
		p.state[s.Name] = &s
	}
}

// --- Pulling ---

// Run pulls all peers until ctx ends; each peer's next pull starts after its last one is done. Proven:
// cluster_test.go TestSlowPeerDoesNotDelayOthersAndAddressFailover.
func (p *Puller) Run(ctx context.Context, peers []config.Peer) {
	var wg sync.WaitGroup
	for _, pe := range peers {
		pe := pe
		p.mu.Lock()
		if p.state[pe.Name] == nil {
			p.state[pe.Name] = &PeerState{Name: pe.Name, Addresses: pe.Addresses, Status: "never"}
		}
		p.mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				p.PullOnce(ctx, pe)
				select {
				case <-ctx.Done():
					return
				case <-time.After(p.Every):
				}
			}
		}()
	}
	wg.Wait()
}

// PullOnce reads one peer now (last good address first).
// Proven (address order): cluster_test.go TestSlowPeerDoesNotDelayOthersAndAddressFailover.
func (p *Puller) PullOnce(ctx context.Context, pe config.Peer) {
	p.mu.RLock()
	prev := p.state[pe.Name]
	var last string
	if prev != nil {
		last = prev.Address
	}
	p.mu.RUnlock()
	p.mu.Lock()
	p.pulls[pe.Name]++
	if p.pulls[pe.Name]%10 == 0 {
		last = "" // every 10th pull: configured order again, so a preferred address (e.g. a direct link) comes back
	}
	p.mu.Unlock()
	addrs := ordered(pe.Addresses, last)
	start := p.Now()
	body, addr, tried, err := p.Fetch(ctx, pe.Name, addrs, p.Budget)
	// A stop or a settings change cut the pull off: that says nothing about the peer.
	if ctx.Err() != nil {
		return
	}
	now := p.Now()
	// What did the peer answer? A reply that fails DecodeReport is never used.
	var rep *Report
	status := "ok"
	if err == nil {
		rep, err = DecodeReport(body, pe.Name)
		switch {
		case errors.Is(err, ErrNewer):
			status = "newer"
		case err != nil:
			status = "invalid"
		case rep.DaemonDown:
			status, err, rep = "daemon-down", errors.New("the link works but the Guardian daemon there is not running"), nil
		}
	} else {
		status = "unreachable"
	}
	p.mu.Lock()
	st := p.state[pe.Name]
	if st == nil {
		st = &PeerState{Name: pe.Name}
		p.state[pe.Name] = st
	}
	changed := st.Status != status
	st.Addresses, st.LastAttempt, st.Status, st.Tried = pe.Addresses, start, status, tried
	// A failed pull keeps the last good report; its status tells the view that it is not current.
	if err == nil {
		st.LastOK, st.Address, st.Error, st.Report, st.FetchedAt = now, addr, "", rep, now
	} else {
		st.Error = err.Error()
	}
	cp := *st
	p.mu.Unlock()
	if changed { // log state changes only (a peer down for hours must not flood the log)
		if err != nil {
			log.Printf("peer %s: %s (%v)", pe.Name, status, err)
		} else {
			log.Printf("peer %s: ok via %s", pe.Name, addr)
		}
	}
	if err == nil && p.Save != nil {
		if werr := p.Save.WriteJSON("peers/"+pe.Name+".json", cp); werr != nil {
			log.Printf("peer %s: cache: %v", pe.Name, werr)
		}
	}
}

// ordered puts the address that worked last in front.
func ordered(addrs []string, first string) []string {
	if first == "" || !contains(addrs, first) {
		return addrs // nothing worked yet, or the last good address is no longer configured
	}
	out := []string{first}
	for _, a := range addrs {
		if a != first {
			out = append(out, a)
		}
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// --- What others may read ---

// States returns copies of every peer state.
func (p *Puller) States() []PeerState {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []PeerState
	for _, s := range p.state {
		c := *s
		out = append(out, c)
	}
	return out
}

// Links is this instance's view of its peers, as told to other peers.
func (p *Puller) Links() []PeerLink {
	var out []PeerLink
	for _, s := range p.States() {
		out = append(out, PeerLink{Name: s.Name, Status: s.Status, LastOK: s.LastOK, Address: s.Address})
	}
	if out == nil {
		out = []PeerLink{}
	}
	return out
}

// marshal helper for tests
func toJSON(v any) []byte { b, _ := json.Marshal(v); return b }
